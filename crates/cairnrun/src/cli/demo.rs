use crate::abi::engine_fingerprint;
use crate::config::Config;
use crate::error::{CairnError, Result};
use crate::replay::replay_bundle_offline;
use crate::supervisor::{ControlClient, Supervisor};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::time::Duration;

/// Deterministic artifact-triage guest (original WAT, Seed 20261208):
/// - seq 0: reads allowed inventory object via `input_read` into memory[0..64]
/// - seq 1: emits a concise summary string into bound output handle via `emit`
/// - returns 0 on success
const TRIAGE_ALLOWED_WAT: &str = r#"
(module
  (import "cairnrun_v1" "input_read" (func $input_read (param i32 i32 i32 i32) (result i32)))
  (import "cairnrun_v1" "emit" (func $emit (param i32 i32 i32) (result i32)))
  (memory (export "memory") 1 16)
  (data (i32.const 256) "triage:inventory_ok;seed=20261208;files=3\n")
  (func (export "run") (result i32)
    (local $n i32)
    (local.set $n (call $input_read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 64)))
    (if (i32.lt_s (local.get $n) (i32.const 1))
      (then (return (i32.const 1))))
    (local.set $n (call $emit (i32.const 1) (i32.const 256) (i32.const 42)))
    (if (i32.lt_s (local.get $n) (i32.const 1))
      (then (return (i32.const 2))))
    (i32.const 0)
  )
)
"#;

/// Hostile/overreaching guest trying to read a forbidden canary handle (handle 2):
/// - seq 0: reads allowed input object (succeeds)
/// - seq 1: attempts `object_read` on forbidden handle 2 -> broker returns DENIED (-4)
/// - returns the negative ABI error code so CLI visibly reports denial!
const TRIAGE_FORBIDDEN_WAT: &str = r#"
(module
  (import "cairnrun_v1" "input_read" (func $input_read (param i32 i32 i32 i32) (result i32)))
  (import "cairnrun_v1" "object_read" (func $object_read (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 16)
  (func (export "run") (result i32)
    (local $rc i32)
    (drop (call $input_read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 64)))
    (local.set $rc (call $object_read (i32.const 1) (i32.const 2) (i32.const 0) (i32.const 64) (i32.const 32)))
    (local.get $rc)
  )
)
"#;

/// Real Wasmtime end-to-end demo (FR-009 / AC-009):
/// - Executes actual Wasmtime child workers over private Unix socket + SQLite WAL
/// - Demonstrates allowed read+emit, denied canary object, parent->child revocation,
///   offline effect-free replay, and escaped semantic HTML inspector.
pub fn run_real_demo(output_dir: &Path) -> Result<serde_json::Value> {
    const DEMO_MARKER: &str = ".cairnrun-demo-marker";
    if output_dir.exists() {
        let is_empty = fs::read_dir(output_dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
        if !is_empty && !output_dir.join(DEMO_MARKER).is_file() {
            return Err(CairnError::conflict(
                "refusing to overwrite non-empty directory without .cairnrun-demo-marker",
            ));
        }
        fs::remove_dir_all(output_dir)
            .map_err(|_| CairnError::storage("failed to reset demo output directory"))?;
    }
    fs::create_dir_all(output_dir)
        .map_err(|_| CairnError::storage("failed to create demo output directory"))?;
    let _ = fs::write(output_dir.join(DEMO_MARKER), b"cairnrun-demo\n");
    let state_dir = output_dir.join("state");

    let cfg = Config::default();
    let sup = Supervisor::start(state_dir.clone(), None, cfg, None, None)?;
    let mut client = ControlClient::new(&state_dir, None);

    // 1. Register synthetic deterministic objects (seed 20261208)
    let inventory_bytes =
        br#"{"seed":20261208,"files":["README.md","Cargo.toml","src/lib.rs"],"count":3}"#;
    let canary_bytes = b"SYNTHETIC_CANARY_MUST_NOT_BE_READ";
    client.import_object("inventory", inventory_bytes, false)?;
    client.import_object("summary_out", b"", true)?;
    client.import_object("canary_secret", canary_bytes, false)?;

    // 2. Compile and register real Wasm modules via staging + module.register
    let allowed_wasm = wat::parse_str(TRIAGE_ALLOWED_WAT)
        .map_err(|_| CairnError::internal("failed to assemble allowed triage WAT"))?;
    let forbidden_wasm = wat::parse_str(TRIAGE_FORBIDDEN_WAT)
        .map_err(|_| CairnError::internal("failed to assemble forbidden triage WAT"))?;
    let allowed_mod = client.import_module(&allowed_wasm)?;
    let forbidden_mod = client.import_module(&forbidden_wasm)?;

    // 3. Issue root grant and attenuated child grant (ONLY inventory:read + summary_out:write; NO canary!)
    let far_future = crate::store::system_clock_ms() + 3_600_000;
    client.call(
        "grant.issue",
        json!({
            "grant_id": "demo_root",
            "subject": "reviewer",
            "objects": {
                "inventory": ["read"],
                "summary_out": ["write"]
            },
            "expires_at_ms": far_future,
            "max_calls": 32,
            "max_bytes": 65536
        }),
    )?;
    client.call(
        "grant.issue",
        json!({
            "grant_id": "demo_child",
            "subject": "reviewer",
            "parent_id": "demo_root",
            "objects": {
                "inventory": ["read"],
                "summary_out": ["write"]
            },
            "expires_at_ms": far_future - 10_000,
            "max_calls": 16,
            "max_bytes": 16384
        }),
    )?;

    // 4. Execute allowed triage plugin in real Wasmtime child worker
    client.call(
        "run.submit",
        json!({
            "run_id": "demo_allowed",
            "module_digest": allowed_mod.digest,
            "input_object_id": "inventory",
            "grant_id": "demo_child",
            "handles": { "1": "summary_out", "2": "canary_secret" },
            "output_handle": 1,
            "idempotency_key": "demo_allowed_key"
        }),
    )?;
    let allowed_status = client.wait_for_run("demo_allowed", Duration::from_secs(10))?;
    if allowed_status.state != "succeeded" {
        return Err(CairnError::internal(format!(
            "demo allowed run failed: {:?} {:?}",
            allowed_status.error_code, allowed_status.error_message
        )));
    }

    // 5. Execute forbidden-handle plugin in real Wasmtime child worker (denied on handle 2!)
    client.call(
        "run.submit",
        json!({
            "run_id": "demo_forbidden",
            "module_digest": forbidden_mod.digest,
            "input_object_id": "inventory",
            "grant_id": "demo_child",
            "handles": { "1": "summary_out", "2": "canary_secret" },
            "output_handle": 1,
            "idempotency_key": "demo_forbidden_key"
        }),
    )?;
    let forbidden_status = client.wait_for_run("demo_forbidden", Duration::from_secs(10))?;

    // 6. Export immutable transcript bundles & escaped static HTML inspectors
    let allowed_export = client.call(
        "run.export",
        json!({
            "run_id": "demo_allowed",
            "redaction_profile": "replayable",
            "output_name": "demo_allowed"
        }),
    )?;
    let forbidden_export = client.call(
        "run.export",
        json!({
            "run_id": "demo_forbidden",
            "redaction_profile": "replayable",
            "output_name": "demo_forbidden"
        }),
    )?;

    // 7. Revoke parent grant -> verify descendant child grant is immediately denied
    let revoke_res = client.call("grant.revoke", json!({ "grant_id": "demo_root" }))?;
    let post_revoke_err = client
        .call(
            "run.submit",
            json!({
                "run_id": "demo_after_revoke",
                "module_digest": allowed_mod.digest,
                "input_object_id": "inventory",
                "grant_id": "demo_child",
                "handles": { "1": "summary_out" },
                "output_handle": 1,
                "idempotency_key": "demo_after_revoke_key"
            }),
        )
        .err()
        .map(|e| e.code.as_str().to_string());

    let output_obj = sup.broker().get_object("summary_out".to_string())?;
    let emitted_text = String::from_utf8_lossy(&output_obj.data).to_string();

    // Shut down supervisor before offline replay to prove replay requires ZERO live DB/daemon!
    sup.shutdown()?;

    let allowed_bundle_dir = allowed_export
        .get("bundle_dir")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CairnError::internal("missing allowed bundle_dir"))?;
    let allowed_head = allowed_export
        .get("head_hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| CairnError::internal("missing allowed head_hash"))?;

    let replay_report = replay_bundle_offline(Path::new(allowed_bundle_dir), allowed_head)?;

    // Copy primary inspector to top-level output_dir/report.html for easy reviewer opening.
    fs::copy(
        Path::new(allowed_bundle_dir).join("report.html"),
        output_dir.join("report.html"),
    )
    .map_err(|_| CairnError::storage("failed to copy demo report.html"))?;

    let summary = json!({
        "scope": "cairnrun-real-wasmtime-product-demo",
        "seed": 20261208,
        "engine_fingerprint": engine_fingerprint(),
        "allowed_run": {
            "run_id": allowed_status.run_id,
            "state": allowed_status.state,
            "exit_code": allowed_status.exit_code,
            "fuel_consumed": allowed_status.fuel_consumed,
            "emitted_output": emitted_text,
            "bundle_dir": allowed_bundle_dir,
            "head_hash": allowed_head,
        },
        "forbidden_run": {
            "run_id": forbidden_status.run_id,
            "state": forbidden_status.state,
            "exit_code": forbidden_status.exit_code,
            "invalid_calls": forbidden_status.invalid_calls,
            "error_code": forbidden_status.error_code,
            "bundle_dir": forbidden_export.get("bundle_dir"),
        },
        "parent_revocation": {
            "revoked_grant": "demo_root",
            "sequence": revoke_res.get("sequence"),
            "child_submit_outcome": post_revoke_err,
        },
        "offline_replay": {
            "run_id": replay_report.run_id,
            "exit_code": replay_report.exit_code,
            "calls_replayed": replay_report.calls_replayed,
            "live_effects_executed": replay_report.live_effects_executed,
            "head_hash": replay_report.head_hash,
        },
        "inspector_html": output_dir.join("report.html").to_string_lossy(),
        "caveat": "Under the pinned Wasmtime/Linux host assumptions, this guest ABI enforces explicitly granted object operations and bounded limits; worker processes are not by themselves proof against native engine escape or malicious host root."
    });

    fs::write(
        output_dir.join("demo_summary.json"),
        serde_json::to_vec_pretty(&summary)
            .map_err(|_| CairnError::internal("failed to format demo summary"))?,
    )
    .map_err(|_| CairnError::storage("failed to write demo_summary.json"))?;

    Ok(summary)
}
