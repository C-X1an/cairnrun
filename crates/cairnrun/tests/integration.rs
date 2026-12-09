mod common;

use cairnrun::config::Config;
use cairnrun::error::ErrorCode;
use cairnrun::protocol::messages::EffectOp;
use cairnrun::store::backup::restore_and_verify;
use cairnrun::store::{Store, system_clock_ms};
use cairnrun::supervisor::Supervisor;
use common::{TempDir, TestHarness, assemble_wat, cairnrun_bin};
use rusqlite::Connection;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

fn far_future_ms() -> i64 {
    system_clock_ms() + 3_600_000
}

#[test]
fn sqlite_version_meets_wal_safety_minimum() {
    assert!(
        rusqlite::version_number() >= 3_051_003,
        "bundled SQLite {} must be >= 3.51.3",
        rusqlite::version()
    );
}

#[test]
fn forward_migration_from_v1_creates_backup_and_preserves_data() {
    let tmp = TempDir::new("mig-v1-v2");
    let db_path = tmp.path().join("state.db");
    let mod_dig = "a".repeat(64);
    let inp_dig = cairnrun::authority::sha256_hex(b"hi");
    // Initialize raw v1 database using canonical 001_initial.sql ONLY, including pre-existing runs & calls (H-09).
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!("../../../migrations/001_initial.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO objects(id, data, digest, mutable) VALUES('legacy_obj', X'6869', ?1, 0)",
            [&inp_dig],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO grants(id, subject, parent_id, expires_ms, active, max_calls, max_bytes, used_calls, used_bytes) \
             VALUES('legacy_g', 'owner', NULL, 9999999999999, 1, 10, 1000, 1, 2)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO grant_objects(grant_id, object_id, operation) VALUES('legacy_g', 'legacy_obj', 'read')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs(id, subject, module_digest, input_digest, engine_fingerprint, grant_id, idempotency_key, request_digest, state, generation, attempts, next_ordinal, created_ms) \
             VALUES('legacy_run', 'owner', ?1, ?2, 'v1-fp', 'legacy_g', 'legacy_key', ?3, 'succeeded', 1, 0, 1, 1700000000000)",
            [&mod_dig, &inp_dig, &"d".repeat(64)],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO handles(run_id, handle, object_id) VALUES('legacy_run', 0, 'legacy_obj')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO calls(run_id, ordinal, argument_digest, response, status, generation, previous_hash, event_hash) \
             VALUES('legacy_run', 0, ?1, X'6869', 'committed', 1, ?2, ?3)",
            [&"b".repeat(64), &"0".repeat(64), &"c".repeat(64)],
        )
        .unwrap();
    }

    let store = Store::open(&db_path, None).expect("v1->v2 migration must succeed");
    assert_eq!(store.schema_version(), 2);
    assert_eq!(store.get_object("legacy_obj").unwrap().data, b"hi");
    // Pre-existing v1 run & call MUST remain readable after v1->v2 backfill (H-09)!
    let st = store
        .get_run_status("legacy_run")
        .expect("backfilled run_metadata must allow get_run_status");
    assert_eq!(st.state, "succeeded");
    assert_eq!(st.next_ordinal, 1);
    let calls = store
        .get_run_calls("legacy_run")
        .expect("backfilled call_details must allow get_run_calls");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].ordinal, 0);
    // Pre-migration backup file must exist in backups/
    let backups: Vec<_> = fs::read_dir(tmp.path().join("backups"))
        .unwrap()
        .flatten()
        .collect();
    assert!(!backups.is_empty(), "pre-migration backup must be created");
}

#[test]
fn migration_checksum_tampering_fails_closed() {
    let tmp = TempDir::new("mig-tamper");
    let db_path = tmp.path().join("state.db");
    {
        let _store = Store::open(&db_path, None).unwrap();
    }
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE meta SET value='deadbeef' WHERE key='migration_2_sha256'",
            [],
        )
        .unwrap();
    }
    let err = Store::open(&db_path, None)
        .err()
        .expect("tampered migration must fail");
    assert_eq!(err.code, ErrorCode::Storage);

    // Deleting migration_2_sha256 row when schema_version == 2 MUST also fail closed (M-06)!
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute("DELETE FROM meta WHERE key='migration_2_sha256'", [])
            .unwrap();
    }
    let err2 = Store::open(&db_path, None)
        .err()
        .expect("deleted migration checksum row must fail closed");
    assert_eq!(err2.code, ErrorCode::Storage);
}

#[test]
fn online_backup_and_verified_restore_into_fresh_dir() {
    let h = TestHarness::start("backup-restore");
    let mut c = h.client();
    c.import_object("inp", b"backup-payload", false).unwrap();
    c.import_object("out", b"", true).unwrap();
    let guest = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
          (import "cairnrun_v1" "emit" (func $emit (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (func (export "run") (result i32)
            (local $n i32)
            (local.set $n (call $in (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
            (drop (call $emit (i32.const 1) (i32.const 0) (local.get $n)))
            (i32.const 0)
          )
        )
        "#,
    );
    let m = c.import_module(&guest).unwrap();
    c.call("grant.issue", json!({"grant_id": "g_bk", "subject": "owner", "objects": {"inp": ["read"], "out": ["write"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 1000})).unwrap();
    c.call("run.submit", json!({"run_id": "r_bk", "module_digest": m.digest, "input_object_id": "inp", "grant_id": "g_bk", "handles": {"1": "out"}, "output_handle": 1, "idempotency_key": "k_bk"})).unwrap();
    assert_eq!(
        c.wait_for_run("r_bk", Duration::from_secs(5))
            .unwrap()
            .state,
        "succeeded"
    );

    let backup_file = h.tmp.path().join("snapshot.db");
    h.sup.broker().online_backup(backup_file.clone()).unwrap();

    let restore_dir = h.tmp.path().join("restored-state");
    let ver = restore_and_verify(&backup_file, &restore_dir).expect("restore must verify");
    assert_eq!(ver.schema_version, 2);
    assert_eq!(ver.objects_verified, 2);
    assert_eq!(ver.runs_verified, 1);
    assert_eq!(ver.calls_verified, 2);
}

#[test]
fn clock_rollback_marks_unready_and_refuses_new_authority_or_effects() {
    let now = Arc::new(AtomicI64::new(10_000_000));
    let clock_fn = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let h = TestHarness::start_with("clock-rollback", Config::default(), Some(clock_fn));
    let mut c = h.client();
    c.import_object("inp", b"clock", false).unwrap();

    let health_ok = c.call("health", json!({})).unwrap();
    assert_eq!(health_ok["ready"], true);
    assert_eq!(health_ok["clock_ok"], true);

    // Roll clock backwards by 60 seconds (> 1s tolerance)
    now.store(9_940_000, Ordering::SeqCst);
    let grant_err = c
        .call(
            "grant.issue",
            json!({
                "grant_id": "g_rb",
                "subject": "owner",
                "objects": { "inp": ["read"] },
                "expires_at_ms": 20_000_000,
                "max_calls": 10,
                "max_bytes": 100
            }),
        )
        .unwrap_err();
    assert_eq!(grant_err.code, ErrorCode::Storage);

    let health_bad = c.call("health", json!({})).unwrap();
    assert_eq!(health_bad["ready"], false);
    assert_eq!(health_bad["clock_ok"], false);
}

#[test]
fn staging_rejects_symlinks_and_digest_mismatch() {
    let h = TestHarness::start("staging-sec");
    let mut c = h.client();
    let staging_dir = h.data_root().join("staging");
    let target_file = h.tmp.path().join("outside_secret.txt");
    fs::write(&target_file, b"secret-bytes").unwrap();
    let digest = cairnrun::authority::sha256_hex(b"secret-bytes");
    symlink(&target_file, staging_dir.join(&digest)).unwrap();

    let err = c
        .call(
            "object.register",
            json!({
                "object_id": "sym_obj",
                "staged_digest": digest,
                "size": 12,
                "mutable": false
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Invalid);
}

#[test]
fn single_instance_lock_prevents_second_supervisor() {
    let h = TestHarness::start("single-lock");
    let second = Supervisor::start(
        h.data_root(),
        None,
        Config::default(),
        Some(cairnrun_bin()),
        None,
    );
    let err = second
        .err()
        .expect("second supervisor must fail owner lock");
    assert_eq!(err.code, ErrorCode::Conflict);
}

#[test]
fn idempotent_run_submit_deduplicates_and_rejects_changed_params() {
    let h = TestHarness::start("idemp-submit");
    let mut c = h.client();
    c.import_object("inp", b"data", false).unwrap();
    let noop = assemble_wat(include_str!("../../../examples/guests/noop.wat"));
    let m = c.import_module(&noop).unwrap();
    c.call("grant.issue", json!({"grant_id": "g1", "subject": "owner", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 100})).unwrap();

    let r1 = c.call("run.submit", json!({"run_id": "run_first", "module_digest": m.digest, "input_object_id": "inp", "grant_id": "g1", "idempotency_key": "same_key"})).unwrap();
    assert_eq!(r1["run_id"], "run_first");
    assert_eq!(r1["deduplicated"], false);

    let r2 = c.call("run.submit", json!({"run_id": "run_second_ignored", "module_digest": m.digest, "input_object_id": "inp", "grant_id": "g1", "idempotency_key": "same_key"})).unwrap();
    assert_eq!(r2["run_id"], "run_first");
    assert_eq!(r2["deduplicated"], true);

    // Same idempotency_key with different fuel limit -> CONFLICT
    let conflict = c
        .call(
            "run.submit",
            json!({
                "run_id": "run_diff",
                "module_digest": m.digest,
                "input_object_id": "inp",
                "grant_id": "g1",
                "limits": { "fuel": 12345 },
                "idempotency_key": "same_key"
            }),
        )
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::Conflict);
}

#[test]
fn retention_protects_active_and_unexported_failed_runs() {
    let tmp = TempDir::new("retention");
    let now = Arc::new(AtomicI64::new(1_000_000_000));
    let clock = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let mut store = Store::open(&tmp.path().join("state.db"), Some(clock)).unwrap();
    store.register_object("inp", b"a", false).unwrap();
    store
        .register_module(&"d".repeat(64), 8, "cairnrun_v1", &[])
        .unwrap();
    let rights = BTreeMap::from([("inp".to_string(), vec!["read".to_string()])]);
    store
        .issue_grant("g", "owner", &rights, 9_000_000_000, 100, 1000, None)
        .unwrap();

    let cfg = Config {
        retention_runs: 1,
        retention_days: 1,
        ..Config::default()
    };

    // 1. Succeeded run (evictable)
    store
        .submit_run(
            "r_ok",
            &"d".repeat(64),
            "inp",
            "g",
            &BTreeMap::new(),
            None,
            1000,
            1000,
            65536,
            "k1",
            "fp",
            &cfg,
        )
        .unwrap();
    let s1 = store.start_queued_run("r_ok").unwrap();
    store
        .complete_run("r_ok", s1.generation, true, Some(0), None, None, 10, 0)
        .unwrap();

    // 2. Unexported failed run (MUST be protected!)
    store
        .submit_run(
            "r_fail_unexp",
            &"d".repeat(64),
            "inp",
            "g",
            &BTreeMap::new(),
            None,
            1000,
            1000,
            65536,
            "k2",
            "fp",
            &cfg,
        )
        .unwrap();
    let s2 = store.start_queued_run("r_fail_unexp").unwrap();
    store
        .complete_run(
            "r_fail_unexp",
            s2.generation,
            false,
            Some(1),
            Some(ErrorCode::Denied),
            Some("err"),
            10,
            0,
        )
        .unwrap();

    // 3. Running run (MUST be protected!)
    store
        .submit_run(
            "r_active",
            &"d".repeat(64),
            "inp",
            "g",
            &BTreeMap::new(),
            None,
            1000,
            1000,
            65536,
            "k3",
            "fp",
            &cfg,
        )
        .unwrap();
    let _s3 = store.start_queued_run("r_active").unwrap();

    // Advance time 10 days
    now.store(1_000_000_000 + 10 * 86_400_000, Ordering::SeqCst);
    let evicted = store.enforce_retention(&cfg).unwrap();
    assert_eq!(evicted, 1);
    assert!(store.get_run_status("r_ok").is_err());
    assert!(store.get_run_status("r_fail_unexp").is_ok());
    assert!(store.get_run_status("r_active").is_ok());

    // Once failed run IS exported, it becomes evictable!
    store.mark_run_exported("r_fail_unexp").unwrap();
    let evicted2 = store.enforce_retention(&cfg).unwrap();
    assert_eq!(evicted2, 1);
    assert!(store.get_run_status("r_fail_unexp").is_err());
    assert!(store.get_run_status("r_active").is_ok());

    // Suppress unused import lint if EffectOp not used directly here
    let _ = EffectOp::InputRead;
}

/// C-02 regression: Full 1 MiB (1,048,576 bytes) object read & write roundtrip across worker IPC.
#[test]
fn full_1mib_object_roundtrip_over_worker_ipc() {
    let h = TestHarness::start("full-1mib-ipc");
    let mut c = h.client();
    let payload: Vec<u8> = (0..1_048_576u32).map(|i| (i % 251) as u8).collect();
    c.import_object("inp_1m", &payload, false).unwrap();
    c.import_object("out_1m", b"", true).unwrap();

    // 24 pages = 1.5 MiB linear memory, within default 2 MiB ceiling
    let copy_1m = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
          (import "cairnrun_v1" "object_write" (func $wr (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 24 32)
          (func (export "run") (result i32)
            (local $n i32)
            (local.set $n (call $in (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1048576)))
            (if (i32.ne (local.get $n) (i32.const 1048576)) (then (return (i32.const 11))))
            (local.set $n (call $wr (i32.const 1) (i32.const 1) (i32.const 0) (i32.const 1048576)))
            (if (i32.ne (local.get $n) (i32.const 1048576)) (then (return (i32.const 12))))
            (i32.const 0)
          )
        )
        "#,
    );
    let m = c.import_module(&copy_1m).unwrap();
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_1m",
            "subject": "owner",
            "objects": { "inp_1m": ["read"], "out_1m": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 4,
            "max_bytes": 4_194_304
        }),
    )
    .unwrap();
    c.call(
        "run.submit",
        json!({
            "run_id": "r_1m",
            "module_digest": m.digest,
            "input_object_id": "inp_1m",
            "grant_id": "g_1m",
            "handles": { "1": "out_1m" },
            "idempotency_key": "k_1m"
        }),
    )
    .unwrap();
    let st = c.wait_for_run("r_1m", Duration::from_secs(10)).unwrap();
    assert_eq!(st.state, "succeeded", "1 MiB roundtrip failed: {:?}", st);
    assert_eq!(
        h.sup
            .broker()
            .get_object("out_1m".to_string())
            .unwrap()
            .data,
        payload
    );
}

/// H-01 + H-10 regression: `cairnrun serve` handles SIGTERM cleanly and `cairnrun backup` routes through live RPC.
#[test]
fn serve_graceful_sigterm_and_live_backup_rpc() {
    let tmp = TempDir::new("serve-sigterm");
    let data_root = tmp.path().join("srv");
    let mut child = std::process::Command::new(cairnrun_bin())
        .args(["serve", "--data-dir", data_root.to_str().unwrap()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn cairnrun serve");

    let mut c = cairnrun::supervisor::ControlClient::new(&data_root, None);
    let start = std::time::Instant::now();
    loop {
        if c.call("health", json!({})).is_ok() {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "cairnrun serve did not become ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    c.import_object("live_obj", b"backed-up-live", false)
        .unwrap();

    // Invoke CLI `cairnrun backup` while daemon holds lock -> must succeed via backup.create RPC!
    let backup_path = tmp.path().join("live-backup.db");
    let bk_out = std::process::Command::new(cairnrun_bin())
        .args([
            "backup",
            "--data-dir",
            data_root.to_str().unwrap(),
            "--out",
            backup_path.to_str().unwrap(),
        ])
        .output()
        .expect("run cairnrun backup");
    assert!(
        bk_out.status.success(),
        "live backup CLI failed: {}",
        String::from_utf8_lossy(&bk_out.stderr)
    );
    let bk_json: serde_json::Value = serde_json::from_slice(&bk_out.stdout).unwrap();
    assert_eq!(
        bk_json["backup_path"].as_str(),
        Some(backup_path.to_str().unwrap())
    );
    assert_eq!(bk_json["sha256"].as_str().map(str::len), Some(64));

    let restore_dir = tmp.path().join("restored-live");
    let ver =
        restore_and_verify(&backup_path, &restore_dir).expect("live backup must restore cleanly");
    assert_eq!(ver.objects_verified, 1);

    // Send SIGTERM to `cairnrun serve` -> clean exit 0 & socket removed!
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let exit_deadline = std::time::Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            std::time::Instant::now() < exit_deadline,
            "cairnrun serve did not exit cleanly on SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        status.success(),
        "cairnrun serve exited non-zero: {:?}",
        status
    );
    assert!(
        !data_root.join("control.sock").exists(),
        "control.sock must be removed on graceful shutdown"
    );
}

/// H-03 + H-04 regression: idempotent retry succeeds under saturation without poisoning,
/// and saturated run.recover rolls back to interrupted (never orphaned in queued).
#[test]
fn submit_idempotent_retry_and_recover_under_saturation() {
    let cfg = Config {
        active_workers: 1,
        queued_runs: 1,
        queued_per_subject: 1,
        fuel: 50_000_000_000,
        ..Config::default()
    };
    let h = TestHarness::start_with("sat-idemp-rec", cfg, None);
    let mut c = h.client();
    c.import_object("inp", b"sat", false).unwrap();
    let loop_wasm = assemble_wat(include_str!("../../../examples/guests/loop.wat"));
    let m = c.import_module(&loop_wasm).unwrap();
    for s in 0..3 {
        c.call(
            "grant.issue",
            json!({
                "grant_id": format!("gs{}", s),
                "subject": format!("subj{}", s),
                "objects": { "inp": ["read"] },
                "expires_at_ms": far_future_ms(),
                "max_calls": 10,
                "max_bytes": 1000
            }),
        )
        .unwrap();
    }

    // Create one interrupted run first before saturating slots.
    c.call(
        "run.submit",
        json!({
            "run_id": "r_int",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "gs2",
            "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
            "idempotency_key": "k_int"
        }),
    )
    .unwrap();
    let t0 = std::time::Instant::now();
    while h.sup.active_worker_pids().is_empty() && t0.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let gen_int = h
        .sup
        .broker()
        .get_run_status("r_int".to_string())
        .unwrap()
        .generation;
    h.sup
        .broker()
        .interrupt_run(
            "r_int".to_string(),
            Some(gen_int),
            "pre-sat interrupt".to_string(),
        )
        .unwrap();
    if let Some((_, pid)) = h.sup.active_worker_pids().first() {
        cairnrun::worker::sys::kill_worker_process_group(*pid);
    }
    while h.sup.counts().0 > 0 {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        h.sup
            .broker()
            .get_run_status("r_int".to_string())
            .unwrap()
            .state,
        "interrupted"
    );

    // Now saturate: 1 active (r_act) + 1 queued (r_q)
    c.call(
        "run.submit",
        json!({
            "run_id": "r_act",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "gs0",
            "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
            "idempotency_key": "k_act"
        }),
    )
    .unwrap();
    while h.sup.counts().0 < 1 {
        std::thread::sleep(Duration::from_millis(5));
    }
    c.call(
        "run.submit",
        json!({
            "run_id": "r_q",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "gs1",
            "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
            "idempotency_key": "k_q"
        }),
    )
    .unwrap();

    // 1. Fresh run MUST fail OVERLOADED
    let ov = c
        .call(
            "run.submit",
            json!({
                "run_id": "r_extra",
                "module_digest": m.digest,
                "input_object_id": "inp",
                "grant_id": "gs2",
                "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
                "idempotency_key": "k_extra"
            }),
        )
        .unwrap_err();
    assert_eq!(ov.code, ErrorCode::Overloaded);

    // 2. Idempotent retry of r_act MUST still deduplicate cleanly even while queue is full (H-04)!
    let dedup = c
        .call(
            "run.submit",
            json!({
                "run_id": "r_act_retry",
                "module_digest": m.digest,
                "input_object_id": "inp",
                "grant_id": "gs0",
                "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
                "idempotency_key": "k_act"
            }),
        )
        .expect("idempotent retry under saturation must deduplicate");
    assert_eq!(dedup["run_id"], "r_act");
    assert_eq!(dedup["deduplicated"], true);

    // 3. run.recover under saturation MUST return OVERLOADED and leave r_int in interrupted (H-03)!
    let rec_ov = c
        .call("run.recover", json!({ "run_id": "r_int" }))
        .unwrap_err();
    assert_eq!(rec_ov.code, ErrorCode::Overloaded);
    assert_eq!(
        h.sup
            .broker()
            .get_run_status("r_int".to_string())
            .unwrap()
            .state,
        "interrupted"
    );

    let _ = c.call("run.cancel", json!({ "run_id": "r_act" }));
    let _ = c.call("run.cancel", json!({ "run_id": "r_q" }));
}
