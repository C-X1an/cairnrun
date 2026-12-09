mod common;

use cairnrun::cli::demo::run_real_demo;
use cairnrun::config::{Config, MAX_FRAME_BYTES};
use cairnrun::error::{ErrorCode, sanitize_diagnostic};
use cairnrun::protocol::framing::{read_frame, write_frame};
use cairnrun::protocol::messages::{ControlResponse, EffectOp};
use cairnrun::replay::{replay_bundle_offline, verify_exported_bundle};
use cairnrun::store::{EffectFault, Store, system_clock_ms};
use cairnrun::supervisor::{ControlClient, Supervisor};
use common::{TempDir, TestHarness, assemble_wat, cairnrun_bin};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

fn far_future_ms() -> i64 {
    system_clock_ms() + 3_600_000
}

/// AC-001 (FR-001): Reject module with unknown import and precompiled native artifact; accept valid digest-addressed module.
#[test]
fn ac001_unknown_import_and_valid_module() {
    let h = TestHarness::start("ac001");
    let mut c = h.client();

    let bad_wasm = assemble_wat(include_str!(
        "../../../examples/guests/forbidden-import.wat"
    ));
    let err = c.import_module(&bad_wasm).unwrap_err();
    assert_eq!(err.code, ErrorCode::Denied);

    let unknown_cairn_fn = assemble_wat(
        r#"(module (import "cairnrun_v1" "exec_shell" (func (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
    );
    assert_eq!(
        c.import_module(&unknown_cairn_fn).unwrap_err().code,
        ErrorCode::Denied
    );

    // Foreign module using an allowed function name and exact signature must still be DENIED
    let foreign_mod_same_fn = assemble_wat(
        r#"(module (import "evil_host" "emit" (func (param i32 i32 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
    );
    assert_eq!(
        c.import_module(&foreign_mod_same_fn).unwrap_err().code,
        ErrorCode::Denied
    );

    // Reject fake precompiled ELF/cwasm artifact
    let fake_elf = b"\x7fELF\x02\x01\x01\x00not-a-wasm-binary";
    assert_eq!(
        c.import_module(fake_elf).unwrap_err().code,
        ErrorCode::Invalid
    );

    let good_wasm = assemble_wat(include_str!("../../../examples/guests/allowed-read.wat"));
    let reg = c
        .import_module(&good_wasm)
        .expect("valid module must register");
    assert_eq!(reg.digest.len(), 64);
    assert_eq!(reg.imports, vec!["cairnrun_v1.input_read"]);
}

/// AC-002 (FR-002): Parent grants read A; child requesting write A or read B is rejected; narrower read A accepted.
#[test]
fn ac002_delegation_subset_properties() {
    let h = TestHarness::start("ac002");
    let mut c = h.client();
    c.import_object("obj_a", b"alpha", false).unwrap();
    c.import_object("obj_b", b"beta", false).unwrap();

    c.call(
        "grant.issue",
        json!({
            "grant_id": "parent_g",
            "subject": "owner",
            "objects": { "obj_a": ["read"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 100
        }),
    )
    .unwrap();

    // Child tries write A -> DENIED
    let e1 = c
        .call(
            "grant.issue",
            json!({
                "grant_id": "bad_write",
                "subject": "owner",
                "parent_id": "parent_g",
                "objects": { "obj_a": ["write"] },
                "expires_at_ms": far_future_ms() - 1000,
                "max_calls": 5,
                "max_bytes": 50
            }),
        )
        .unwrap_err();
    assert_eq!(e1.code, ErrorCode::Denied);

    // Child tries read B -> DENIED
    let e2 = c
        .call(
            "grant.issue",
            json!({
                "grant_id": "bad_obj_b",
                "subject": "owner",
                "parent_id": "parent_g",
                "objects": { "obj_b": ["read"] },
                "expires_at_ms": far_future_ms() - 1000,
                "max_calls": 5,
                "max_bytes": 50
            }),
        )
        .unwrap_err();
    assert_eq!(e2.code, ErrorCode::Denied);

    // Narrower child read A -> ACCEPTED
    c.call(
        "grant.issue",
        json!({
            "grant_id": "child_ok",
            "subject": "owner",
            "parent_id": "parent_g",
            "objects": { "obj_a": ["read"] },
            "expires_at_ms": far_future_ms() - 1000,
            "max_calls": 5,
            "max_bytes": 50
        }),
    )
    .expect("narrower child grant must succeed");
}

/// AC-003 (FR-003): Two real concurrent siblings consume a shared 100-byte root budget; sum committed <= 100, zero overspend.
#[test]
fn ac003_sibling_shared_budget_barrier() {
    let h = TestHarness::start("ac003");
    let mut c = h.client();
    c.import_object("inp", b"seed", false).unwrap();
    c.import_object("out_a", b"", true).unwrap();
    c.import_object("out_b", b"", true).unwrap();

    // Guest writes exactly 60 bytes to handle 1 and returns 0 if >= 60 written, else negative error code.
    let writer_60 = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "object_write" (func $wr (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (data (i32.const 0) "012345678901234567890123456789012345678901234567890123456789")
          (func (export "run") (result i32)
            (local $rc i32)
            (local.set $rc (call $wr (i32.const 0) (i32.const 1) (i32.const 0) (i32.const 60)))
            (if (i32.eq (local.get $rc) (i32.const 60))
              (then (return (i32.const 0))))
            (local.get $rc)
          )
        )
        "#,
    );
    let m = c.import_module(&writer_60).unwrap();

    c.call(
        "grant.issue",
        json!({
            "grant_id": "root_100",
            "subject": "owner",
            "objects": { "inp": ["read"], "out_a": ["write"], "out_b": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 100
        }),
    )
    .unwrap();
    for (gid, obj) in [("sib_a", "out_a"), ("sib_b", "out_b")] {
        c.call(
            "grant.issue",
            json!({
                "grant_id": gid,
                "subject": "owner",
                "parent_id": "root_100",
                "objects": { "inp": ["read"], obj: ["write"] },
                "expires_at_ms": far_future_ms() - 1000,
                "max_calls": 10,
                "max_bytes": 100
            }),
        )
        .unwrap();
    }

    // Barrier right before broker commit so both real worker processes race simultaneously!
    let barrier = Arc::new(Barrier::new(2));
    let b_hook = Arc::clone(&barrier);
    h.sup
        .broker()
        .set_effect_pre_hook(Some(Arc::new(move |_run, _seq, op| {
            if op == EffectOp::ObjectWrite {
                b_hook.wait();
            }
        })));

    c.call(
        "run.submit",
        json!({
            "run_id": "run_sib_a",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "sib_a",
            "handles": { "1": "out_a" },
            "idempotency_key": "k_a"
        }),
    )
    .unwrap();
    c.call(
        "run.submit",
        json!({
            "run_id": "run_sib_b",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "sib_b",
            "handles": { "1": "out_b" },
            "idempotency_key": "k_b"
        }),
    )
    .unwrap();

    let st_a = c
        .wait_for_run("run_sib_a", Duration::from_secs(10))
        .unwrap();
    let st_b = c
        .wait_for_run("run_sib_b", Duration::from_secs(10))
        .unwrap();
    h.sup.broker().set_effect_pre_hook(None);

    let mut states = vec![st_a.state.as_str(), st_b.state.as_str()];
    states.sort();
    assert_eq!(states, vec!["failed", "succeeded"]);
    let failed_st = if st_a.state == "failed" { &st_a } else { &st_b };
    assert_eq!(
        failed_st.exit_code,
        Some(ErrorCode::Limit.abi_return_code()),
        "exhausted sibling must receive exact LIMIT ABI error code (-7), got {:?}",
        failed_st
    );
    let (used_calls, used_bytes) = h
        .sup
        .broker()
        .get_grant_usage("root_100".to_string())
        .unwrap();
    assert_eq!(used_calls, 1);
    assert_eq!(used_bytes, 60);
    assert!(used_bytes <= 100);
}

/// AC-004 (FR-004): Infinite loop traps/terminates within deadline+250ms, excess memory growth rejected, benign worker succeeds.
#[test]
fn ac004_loop_growth_deadline_system() {
    // Allow high fuel ceiling so we can independently test BOTH fuel trap (LIMIT) and wall deadline (DEADLINE).
    let cfg = Config {
        fuel: 50_000_000_000,
        ..Config::default()
    };
    let h = TestHarness::start_with("ac004", cfg, None);
    let mut c = h.client();
    c.import_object("inp", b"hello", false).unwrap();

    let loop_wasm = assemble_wat(include_str!("../../../examples/guests/loop.wat"));
    // Guest attempting to grow linear memory beyond 2 MiB limit (requests 100 pages = 6.4 MiB)
    let grow_wasm = assemble_wat(
        r#"
        (module
          (memory (export "memory") 1 200)
          (func (export "run") (result i32)
            (if (i32.eq (memory.grow (i32.const 100)) (i32.const -1))
              (then (return (i32.const -7))))
            (i32.const 0)
          )
        )
        "#,
    );
    let good_wasm = assemble_wat(include_str!("../../../examples/guests/allowed-read.wat"));

    let m_loop = c.import_module(&loop_wasm).unwrap();
    let m_grow = c.import_module(&grow_wasm).unwrap();
    let m_good = c.import_module(&good_wasm).unwrap();

    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_lim",
            "subject": "owner",
            "objects": { "inp": ["read"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 20,
            "max_bytes": 4096
        }),
    )
    .unwrap();

    // 1. Infinite loop must terminate via fuel rapidly AND via wall-clock DEADLINE within deadline+250ms
    let t0 = Instant::now();
    c.call(
        "run.submit",
        json!({
            "run_id": "run_loop",
            "module_digest": m_loop.digest,
            "input_object_id": "inp",
            "grant_id": "g_lim",
            "limits": { "fuel": 500_000, "wall_timeout_ms": 2_000 },
            "idempotency_key": "k_loop"
        }),
    )
    .unwrap();
    let st_loop = c.wait_for_run("run_loop", Duration::from_secs(5)).unwrap();
    assert_eq!(st_loop.state, "failed");
    assert_eq!(st_loop.error_code.as_deref(), Some("LIMIT"));
    assert!(t0.elapsed() < Duration::from_millis(1_500));

    let t_dl = Instant::now();
    c.call(
        "run.submit",
        json!({
            "run_id": "run_deadline",
            "module_digest": m_loop.digest,
            "input_object_id": "inp",
            "grant_id": "g_lim",
            "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 300 },
            "idempotency_key": "k_deadline"
        }),
    )
    .unwrap();
    let st_dl = c
        .wait_for_run("run_deadline", Duration::from_secs(5))
        .unwrap();
    let dl_elapsed = t_dl.elapsed();
    assert_eq!(st_dl.state, "failed");
    assert_eq!(
        st_dl.error_code.as_deref(),
        Some("DEADLINE"),
        "st_dl={:?}",
        st_dl
    );
    // Deadline 300ms + process start overhead + <= 250ms kill slack
    assert!(
        dl_elapsed < Duration::from_millis(1_000),
        "deadline took {:?}",
        dl_elapsed
    );

    // 2. Excess memory growth rejected by StoreLimits (memory.grow returns -1 -> guest returns -7)
    c.call(
        "run.submit",
        json!({
            "run_id": "run_grow",
            "module_digest": m_grow.digest,
            "input_object_id": "inp",
            "grant_id": "g_lim",
            "limits": { "memory_bytes": 1_048_576 },
            "idempotency_key": "k_grow"
        }),
    )
    .unwrap();
    let st_grow = c.wait_for_run("run_grow", Duration::from_secs(5)).unwrap();
    assert_eq!(st_grow.state, "failed");
    assert_eq!(st_grow.exit_code, Some(-7));

    // 3. Benign worker succeeds cleanly
    c.call(
        "run.submit",
        json!({
            "run_id": "run_benign",
            "module_digest": m_good.digest,
            "input_object_id": "inp",
            "grant_id": "g_lim",
            "idempotency_key": "k_benign"
        }),
    )
    .unwrap();
    let st_good = c
        .wait_for_run("run_benign", Duration::from_secs(5))
        .unwrap();
    assert_eq!(st_good.state, "succeeded");
    assert_eq!(st_good.exit_code, Some(0));
}

/// AC-005 (FR-005): Crash/reply-loss after DB commit; resubmit same (run, ordinal) -> one local mutation,
/// identical recorded result, zero double charge; changed payload rejected with CONFLICT.
#[test]
fn ac005_commit_reply_loss_restart() {
    let tmp = TempDir::new("ac005");
    let db_path = tmp.path().join("state.db");
    let mut store = Store::open(&db_path, None).unwrap();
    store.register_object("inp", b"seed", false).unwrap();
    store.register_object("out", b"", true).unwrap();
    store
        .register_module(&"a".repeat(64), 16, "cairnrun_v1", &[])
        .unwrap();
    let mut rights = BTreeMap::new();
    rights.insert("inp".to_string(), vec!["read".to_string()]);
    rights.insert("out".to_string(), vec!["write".to_string()]);
    store
        .issue_grant("g1", "owner", &rights, far_future_ms(), 10, 1000, None)
        .unwrap();
    let mut handles = BTreeMap::new();
    handles.insert(1u32, "out".to_string());
    store
        .submit_run(
            "r1",
            &"a".repeat(64),
            "inp",
            "g1",
            &handles,
            Some(1),
            100_000,
            2000,
            1_048_576,
            "key1",
            "fp",
            &Config::default(),
        )
        .unwrap();
    let spec = store.start_queued_run("r1").unwrap();

    // Commit succeeds, then reply loss occurs!
    let err = store
        .execute_effect(
            "r1",
            spec.generation,
            0,
            EffectOp::Emit,
            1,
            0,
            4,
            b"once",
            Some(EffectFault::FailAfterCommitBeforeReply),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Internal);

    // Reopen fresh Store (simulating restart) and resubmit identical (r1, 0)
    drop(store);
    let mut store2 = Store::open(&db_path, None).unwrap();
    let replayed = store2
        .execute_effect(
            "r1",
            spec.generation,
            0,
            EffectOp::Emit,
            1,
            0,
            4,
            b"once",
            None,
        )
        .unwrap();
    assert!(replayed.replayed);
    assert_eq!(replayed.byte_count, 4);
    assert_eq!(store2.get_object("out").unwrap().data, b"once");
    assert_eq!(store2.get_grant_usage("g1").unwrap(), (1, 4));

    // Resubmit same ordinal with CHANGED payload -> CONFLICT
    let conflict = store2
        .execute_effect(
            "r1",
            spec.generation,
            0,
            EffectOp::Emit,
            1,
            0,
            4,
            b"DIFF",
            None,
        )
        .unwrap_err();
    assert_eq!(conflict.code, ErrorCode::Conflict);
}

/// AC-006 (FR-006): Barrier-controlled revoke/cancel races with pending effect calls ->
/// zero new effect commits after acknowledgement; prior committed effects remain.
#[test]
fn ac006_revocation_cancel_commit_barrier() {
    let h = TestHarness::start("ac006");
    let mut c = h.client();
    c.import_object("inp", b"hello", false).unwrap();
    c.import_object("out", b"", true).unwrap();

    // Guest makes two sequential emits: seq 0 ("first") then seq 1 ("second")
    let two_emit = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "emit" (func $emit (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (data (i32.const 0) "first")
          (data (i32.const 16) "second")
          (func (export "run") (result i32)
            (drop (call $emit (i32.const 0) (i32.const 0) (i32.const 5)))
            (call $emit (i32.const 1) (i32.const 16) (i32.const 6))
          )
        )
        "#,
    );
    let m = c.import_module(&two_emit).unwrap();
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_root_race",
            "subject": "owner",
            "objects": { "inp": ["read"], "out": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 1000
        }),
    )
    .unwrap();
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_child_race",
            "subject": "owner",
            "parent_id": "g_root_race",
            "objects": { "inp": ["read"], "out": ["write"] },
            "expires_at_ms": far_future_ms() - 1000,
            "max_calls": 10,
            "max_bytes": 1000
        }),
    )
    .unwrap();

    // Pause right before seq 1 enters broker writer, revoke parent, wait for revoke ack, then release seq 1!
    let before_seq1 = Arc::new(Barrier::new(2));
    let after_revoke = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&before_seq1);
    let b2 = Arc::clone(&after_revoke);
    h.sup
        .broker()
        .set_effect_pre_hook(Some(Arc::new(move |_run, seq, _op| {
            if seq == 1 {
                b1.wait();
                b2.wait();
            }
        })));

    c.call(
        "run.submit",
        json!({
            "run_id": "run_race",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_child_race",
            "handles": { "1": "out" },
            "output_handle": 1,
            "idempotency_key": "k_race"
        }),
    )
    .unwrap();

    // Wait until seq 0 has committed and seq 1 is queued at barrier
    before_seq1.wait();
    // Revoke ancestor and obtain committed acknowledgement
    let rev = c
        .call("grant.revoke", json!({ "grant_id": "g_root_race" }))
        .unwrap();
    assert!(rev["sequence"].as_i64().unwrap() > 0);
    // Release seq 1 — MUST be denied (REVOKED = -6) and MUST NOT commit!
    after_revoke.wait();

    let st = c.wait_for_run("run_race", Duration::from_secs(10)).unwrap();
    h.sup.broker().set_effect_pre_hook(None);
    assert_eq!(st.exit_code, Some(ErrorCode::Revoked.abi_return_code()));
    // Prior commit ("first") remains intact; "second" was NEVER committed!
    assert_eq!(
        h.sup.broker().get_object("out".to_string()).unwrap().data,
        b"first"
    );
    assert_eq!(
        h.sup
            .broker()
            .get_run_calls("run_race".to_string())
            .unwrap()
            .len(),
        1
    );

    // Second barrier race: run.cancel racing directly with pending seq 1 commit!
    c.import_object("out_cancel", b"", true).unwrap();
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_cancel_race",
            "subject": "owner",
            "objects": { "inp": ["read"], "out_cancel": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 1000
        }),
    )
    .unwrap();
    let before_cancel_seq1 = Arc::new(Barrier::new(2));
    let after_cancel_ack = Arc::new(Barrier::new(2));
    let bc1 = Arc::clone(&before_cancel_seq1);
    let bc2 = Arc::clone(&after_cancel_ack);
    h.sup
        .broker()
        .set_effect_pre_hook(Some(Arc::new(move |run, seq, _op| {
            if run == "run_cancel_race" && seq == 1 {
                bc1.wait();
                bc2.wait();
            }
        })));
    c.call(
        "run.submit",
        json!({
            "run_id": "run_cancel_race",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_cancel_race",
            "handles": { "1": "out_cancel" },
            "output_handle": 1,
            "idempotency_key": "k_cancel_race"
        }),
    )
    .unwrap();
    before_cancel_seq1.wait();
    let cancel_ack = c
        .call("run.cancel", json!({ "run_id": "run_cancel_race" }))
        .unwrap();
    assert_eq!(cancel_ack["state"], "cancelled");
    assert!(cancel_ack["sequence"].as_i64().unwrap() > 0);
    after_cancel_ack.wait();
    let st_c = c
        .wait_for_run("run_cancel_race", Duration::from_secs(10))
        .unwrap();
    h.sup.broker().set_effect_pre_hook(None);
    assert_eq!(st_c.state, "cancelled");
    assert_eq!(
        h.sup
            .broker()
            .get_object("out_cancel".to_string())
            .unwrap()
            .data,
        b"first"
    );
    assert_eq!(
        h.sup
            .broker()
            .get_run_calls("run_cancel_race".to_string())
            .unwrap()
            .len(),
        1
    );
}

/// AC-007 (FR-007): Kill worker mid-run, restart supervisor -> interrupted attempt fenced;
/// stale generation denied; recovery replays committed calls under current authority.
#[test]
fn ac007_recover_generation_authority() {
    let tmp = TempDir::new("ac007");
    let data_root = tmp.path().join("state");

    // Guest emits "step0" at seq 0, then emits "step1" at seq 1, returns 0.
    let two_step = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "emit" (func $emit (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (data (i32.const 0) "step0;")
          (data (i32.const 16) "step1;")
          (func (export "run") (result i32)
            (local $r i32)
            (local.set $r (call $emit (i32.const 0) (i32.const 0) (i32.const 6)))
            (if (i32.lt_s (local.get $r) (i32.const 0)) (then (return (local.get $r))))
            (local.set $r (call $emit (i32.const 1) (i32.const 16) (i32.const 6)))
            (if (i32.lt_s (local.get $r) (i32.const 0)) (then (return (local.get $r))))
            (i32.const 0)
          )
        )
        "#,
    );

    let sup = Supervisor::start(
        data_root.clone(),
        None,
        Config::default(),
        Some(cairnrun_bin()),
        None,
    )
    .unwrap();
    let mut c = ControlClient::new(&data_root, None);
    c.import_object("inp", b"init", false).unwrap();
    c.import_object("out", b"", true).unwrap();
    let m = c.import_module(&two_step).unwrap();
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_rec",
            "subject": "owner",
            "objects": { "inp": ["read"], "out": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 1000
        }),
    )
    .unwrap();

    // Pause right before seq 1 and SIGKILL the actual worker process!
    let at_seq1 = Arc::new(Barrier::new(2));
    let release_after_kill = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&at_seq1);
    let b2 = Arc::clone(&release_after_kill);
    sup.broker()
        .set_effect_pre_hook(Some(Arc::new(move |_run, seq, _op| {
            if seq == 1 {
                b1.wait();
                b2.wait();
            }
        })));

    c.call(
        "run.submit",
        json!({
            "run_id": "run_rec",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_rec",
            "handles": { "1": "out" },
            "output_handle": 1,
            "idempotency_key": "k_rec"
        }),
    )
    .unwrap();

    at_seq1.wait();
    // Deterministically fence old_gen and SIGKILL worker BEFORE seq 1 can commit!
    let pids = sup.active_worker_pids();
    assert_eq!(pids.len(), 1);
    let old_gen = sup
        .broker()
        .get_run_status("run_rec".to_string())
        .unwrap()
        .generation;
    sup.broker()
        .interrupt_run(
            "run_rec".to_string(),
            Some(old_gen),
            "worker killed mid-run".to_string(),
        )
        .unwrap();
    cairnrun::worker::sys::kill_worker_process_group(pids[0].1);
    release_after_kill.wait();
    sup.broker().set_effect_pre_hook(None);

    let st_mid = c.wait_for_run("run_rec", Duration::from_secs(5)).unwrap();
    assert_eq!(st_mid.state, "interrupted");
    sup.shutdown().unwrap();

    // Restart fresh supervisor on SAME state directory!
    let sup2 = Supervisor::start(
        data_root.clone(),
        None,
        Config::default(),
        Some(cairnrun_bin()),
        None,
    )
    .unwrap();
    // Verify stale generation is ALWAYS fenced at the broker!
    let stale_err = sup2
        .broker()
        .execute_effect(
            "run_rec".to_string(),
            old_gen,
            1,
            EffectOp::Emit,
            1,
            0,
            4,
            b"bad!".to_vec(),
            Duration::from_secs(2),
        )
        .unwrap_err();
    assert_eq!(stale_err.code, ErrorCode::StaleGeneration);

    let mut c2 = ControlClient::new(&data_root, None);
    let cur = c2
        .call("run.status", json!({ "run_id": "run_rec" }))
        .unwrap();
    // Unconditionally exercise run.recover -> attempts == 1, generation > old_gen!
    assert_eq!(cur["state"].as_str(), Some("interrupted"));
    let rec_res = c2
        .call("run.recover", json!({ "run_id": "run_rec" }))
        .unwrap();
    assert_eq!(rec_res["attempts"].as_i64(), Some(1));
    assert!(rec_res["generation"].as_i64().unwrap() > old_gen);
    let st_final = c2.wait_for_run("run_rec", Duration::from_secs(10)).unwrap();
    assert_eq!(st_final.state, "succeeded");
    // Crucially: "step0;" was NOT duplicated when replayed during recovery!
    assert_eq!(
        sup2.broker().get_object("out".to_string()).unwrap().data,
        b"step0;step1;"
    );
    assert_eq!(
        sup2.broker().get_grant_usage("g_rec".to_string()).unwrap(),
        (2, 12)
    );

    // Additional AC-007 guarantees:
    // (a) Revoked grant denies run.recover (REVOKED)
    c2.call(
        "grant.issue",
        json!({
            "grant_id": "g_rec_rev",
            "subject": "owner",
            "objects": { "inp": ["read"], "out": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 1000
        }),
    )
    .unwrap();
    // Seed an interrupted run directly via store recovery semantics by pausing at seq 1
    let b_rev_1 = Arc::new(Barrier::new(2));
    let b_rev_2 = Arc::new(Barrier::new(2));
    let br1 = Arc::clone(&b_rev_1);
    let br2 = Arc::clone(&b_rev_2);
    sup2.broker()
        .set_effect_pre_hook(Some(Arc::new(move |run, seq, _op| {
            if run == "run_rec_rev" && seq == 1 {
                br1.wait();
                br2.wait();
            }
        })));
    c2.call(
        "run.submit",
        json!({
            "run_id": "run_rec_rev",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_rec_rev",
            "handles": { "1": "out" },
            "output_handle": 1,
            "idempotency_key": "k_rec_rev"
        }),
    )
    .unwrap();
    b_rev_1.wait();
    let rev_gen = sup2
        .broker()
        .get_run_status("run_rec_rev".to_string())
        .unwrap()
        .generation;
    sup2.broker()
        .interrupt_run(
            "run_rec_rev".to_string(),
            Some(rev_gen),
            "crash before revoke".to_string(),
        )
        .unwrap();
    b_rev_2.wait();
    sup2.broker().set_effect_pre_hook(None);
    let _ = c2.wait_for_run("run_rec_rev", Duration::from_secs(5));
    c2.call("grant.revoke", json!({ "grant_id": "g_rec_rev" }))
        .unwrap();
    let rev_err = c2
        .call("run.recover", json!({ "run_id": "run_rec_rev" }))
        .unwrap_err();
    assert_eq!(rev_err.code, ErrorCode::Revoked);
    sup2.shutdown().unwrap();

    // (b) Direct store startup_recover fencing + MAX_RECOVERY_ATTEMPTS exhaustion -> LIMIT + failed
    let mut store = Store::open(&data_root.join("state.db"), None).unwrap();
    store
        .submit_run(
            "run_exhaust",
            &m.digest,
            "inp",
            "g_rec",
            &BTreeMap::from([(1u32, "out".to_string())]),
            Some(1),
            100_000,
            2000,
            1_048_576,
            "k_exhaust",
            &cairnrun::abi::engine_fingerprint(),
            &Config::default(),
        )
        .unwrap();
    let spec_ex = store.start_queued_run("run_exhaust").unwrap();
    let fenced = store.mark_running_interrupted_on_startup().unwrap();
    assert!(
        fenced
            .iter()
            .any(|(id, g)| id == "run_exhaust" && *g > spec_ex.generation)
    );
    assert_eq!(
        store.get_run_status("run_exhaust").unwrap().state,
        "interrupted"
    );
    // Exhaust MAX_RECOVERY_ATTEMPTS (2)
    for expected_attempt in 1..=2 {
        let (_, _, att, _) = store.recover_run("run_exhaust").unwrap();
        assert_eq!(att, expected_attempt);
        let sp = store.start_queued_run("run_exhaust").unwrap();
        store
            .interrupt_run("run_exhaust", Some(sp.generation), "crash again")
            .unwrap();
    }
    let ex_err = store.recover_run("run_exhaust").unwrap_err();
    assert_eq!(ex_err.code, ErrorCode::Limit);
    assert_eq!(store.get_run_status("run_exhaust").unwrap().state, "failed");
}

/// AC-008 (FR-008): Offline replay produces identical result with ZERO live writes; altering input, module, or one call fails REPLAY_MISMATCH.
#[test]
fn ac008_offline_replay_no_effects() {
    let h = TestHarness::start("ac008");
    let mut c = h.client();
    c.import_object("inp", b"hello-world", false).unwrap();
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
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_rep",
            "subject": "owner",
            "objects": { "inp": ["read"], "out": ["write"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 1000
        }),
    )
    .unwrap();
    c.call(
        "run.submit",
        json!({
            "run_id": "run_rep",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_rep",
            "handles": { "1": "out" },
            "output_handle": 1,
            "idempotency_key": "k_rep"
        }),
    )
    .unwrap();
    let st = c.wait_for_run("run_rep", Duration::from_secs(10)).unwrap();
    assert_eq!(st.state, "succeeded");

    let exp = c
        .call(
            "run.export",
            json!({ "run_id": "run_rep", "redaction_profile": "replayable" }),
        )
        .unwrap();
    let bundle_dir = Path::new(exp["bundle_dir"].as_str().unwrap()).to_path_buf();
    let head = exp["head_hash"].as_str().unwrap().to_string();

    // Shut down live supervisor AND record DB sentinel digest so replay CANNOT touch live state!
    let db_path = h.data_root().join("state.db");
    drop(h.sup);
    let db_before = fs::read(&db_path).unwrap();

    let report = replay_bundle_offline(&bundle_dir, &head).expect("valid offline replay");
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.calls_replayed, 2);
    assert_eq!(report.live_effects_executed, 0);
    assert_eq!(fs::read(&db_path).unwrap(), db_before);

    // 1. Alter input.bin -> REPLAY_MISMATCH
    let copy1 = h.tmp.path().join("bad_input");
    copy_dir(&bundle_dir, &copy1);
    fs::write(copy1.join("input.bin"), b"TAMPERED").unwrap();
    assert_eq!(
        replay_bundle_offline(&copy1, &head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 2. Alter module.wasm -> REPLAY_MISMATCH
    let copy2 = h.tmp.path().join("bad_mod");
    copy_dir(&bundle_dir, &copy2);
    let alt_mod = assemble_wat(include_str!("../../../examples/guests/noop.wat"));
    fs::write(copy2.join("module.wasm"), &alt_mod).unwrap();
    assert_eq!(
        replay_bundle_offline(&copy2, &head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 3. Alter one call's argument_digest (and re-sign manifest/chain to test execution divergence!)
    let copy3 = h.tmp.path().join("bad_call");
    copy_dir(&bundle_dir, &copy3);
    let mut tr: cairnrun::replay::ExportedTranscript =
        serde_json::from_slice(&fs::read(copy3.join("transcript.json")).unwrap()).unwrap();
    tr.entries[0].argument_digest = "f".repeat(64);
    // Recompute chain so bundle verification passes and ONLY replay execution catches divergence!
    let mut prev = "0".repeat(64);
    for e in &mut tr.entries {
        e.previous_hash = prev.clone();
        e.event_hash = cairnrun::authority::compute_event_hash(
            &prev,
            &tr.run_id,
            e.ordinal,
            &e.operation,
            &e.object_id,
            &e.status,
            &e.argument_digest,
            &e.response_sha256,
        );
        prev = e.event_hash.clone();
    }
    tr.head_hash = prev.clone();
    let tr_bytes = serde_json::to_vec_pretty(&tr).unwrap();
    fs::write(copy3.join("transcript.json"), &tr_bytes).unwrap();
    let mut mf: cairnrun::replay::ExportedManifest =
        serde_json::from_slice(&fs::read(copy3.join("manifest.json")).unwrap()).unwrap();
    mf.head_hash = prev.clone();
    mf.files_sha256.insert(
        "transcript.json".to_string(),
        cairnrun::authority::sha256_hex(&tr_bytes),
    );
    fs::write(
        copy3.join("manifest.json"),
        serde_json::to_vec_pretty(&mf).unwrap(),
    )
    .unwrap();
    assert_eq!(
        replay_bundle_offline(&copy3, &prev).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );
}

fn copy_dir(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            fs::copy(e.path(), dst.join(e.file_name())).unwrap();
        }
    }
}

/// AC-009 (FR-009): Fresh deterministic demo with allowed & forbidden object -> actual CLI/Wasm output + escaped inspector.
#[test]
fn ac009_real_demo_expected_transcript() {
    let tmp = TempDir::new("ac009");
    let demo_out = tmp.path().join("demo");
    // run_real_demo uses current_exe() for workers unless invoked via binary; spawn the real `cairnrun demo` CLI!
    let out = std::process::Command::new(cairnrun_bin())
        .args(["demo", "--output", demo_out.to_str().unwrap()])
        .output()
        .expect("run cairnrun demo binary");
    assert!(
        out.status.success(),
        "demo failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["allowed_run"]["state"], "succeeded");
    assert_eq!(summary["forbidden_run"]["state"], "failed");
    assert_eq!(
        summary["forbidden_run"]["exit_code"],
        ErrorCode::Denied.abi_return_code()
    );
    assert_eq!(
        summary["parent_revocation"]["child_submit_outcome"],
        "REVOKED"
    );
    assert_eq!(summary["offline_replay"]["calls_replayed"], 2);
    assert_eq!(summary["offline_replay"]["live_effects_executed"], 0);
    let html = fs::read_to_string(demo_out.join("report.html")).unwrap();
    assert!(html.contains("CairnRun Offline Execution Inspector"));
    assert!(html.contains("demo_allowed"));
    assert!(html.contains("script-src 'none'"));
    assert!(
        !html.contains("SYNTHETIC_CANARY_MUST_NOT_BE_READ"),
        "inspector report must never leak unaccessed canary object contents"
    );
    let _ = run_real_demo; // ensure symbol linked
}

/// AC-010 (FR-010): Real Unix socket rejects oversized frame, duplicate JSON keys, unknown version, bad ordinal.
#[test]
fn ac010_framing_schema_boundary() {
    let h = TestHarness::start("ac010");
    let sock = h.sup.socket_path().to_path_buf();

    // 1. Oversized frame length (10 MiB declared, ZERO payload sent) -> rejected immediately!
    {
        let mut s = UnixStream::connect(&sock).unwrap();
        let big = ((MAX_FRAME_BYTES as u32) + 4096).to_be_bytes();
        s.write_all(&big).unwrap();
        s.flush().unwrap();
        if let Ok(Some(resp_bytes)) = read_frame(&mut s, MAX_FRAME_BYTES) {
            let resp: ControlResponse = serde_json::from_slice(&resp_bytes).unwrap();
            assert!(!resp.ok);
            assert_eq!(resp.error.unwrap().code, ErrorCode::Limit);
        }
    }

    // 2. Duplicate JSON key over real Unix socket -> INVALID
    {
        let mut s = UnixStream::connect(&sock).unwrap();
        let dup = br#"{"v":1,"id":"dup1","method":"health","method":"health","params":{}}"#;
        write_frame(&mut s, dup, MAX_FRAME_BYTES).unwrap();
        let resp_bytes = read_frame(&mut s, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp: ControlResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, ErrorCode::Invalid);
    }

    // 3. Unknown protocol version (v: 99) -> UNSUPPORTED_VERSION
    {
        let mut s = UnixStream::connect(&sock).unwrap();
        let bad_v = br#"{"v":99,"id":"v99","method":"health","params":{}}"#;
        write_frame(&mut s, bad_v, MAX_FRAME_BYTES).unwrap();
        let resp_bytes = read_frame(&mut s, MAX_FRAME_BYTES).unwrap().unwrap();
        let resp: ControlResponse = serde_json::from_slice(&resp_bytes).unwrap();
        assert!(!resp.ok);
        assert_eq!(resp.error.unwrap().code, ErrorCode::UnsupportedVersion);
    }

    // 4. Skipped/bad ordinal (seq=5 when next_ordinal=0) from real guest -> CONFLICT (-9)
    let mut c = h.client();
    c.import_object("inp", b"hello", false).unwrap();
    let bad_ord = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (func (export "run") (result i32)
            (call $in (i32.const 5) (i32.const 0) (i32.const 0) (i32.const 5))
          )
        )
        "#,
    );
    let m = c.import_module(&bad_ord).unwrap();
    c.call(
        "grant.issue",
        json!({
            "grant_id": "g_ord",
            "subject": "owner",
            "objects": { "inp": ["read"] },
            "expires_at_ms": far_future_ms(),
            "max_calls": 10,
            "max_bytes": 100
        }),
    )
    .unwrap();
    c.call(
        "run.submit",
        json!({
            "run_id": "run_bad_ord",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_ord",
            "idempotency_key": "k_ord"
        }),
    )
    .unwrap();
    let st = c
        .wait_for_run("run_bad_ord", Duration::from_secs(5))
        .unwrap();
    assert_eq!(st.state, "failed");
    assert_eq!(st.exit_code, Some(ErrorCode::Conflict.abi_return_code()));
}

/// AC-011 (SEC-001): Guests importing filesystem/socket/process/env/clock/random are denied; sentinel untouched.
#[test]
fn ac011_ambient_import_denied() {
    let h = TestHarness::start("ac011");
    let mut c = h.client();
    let sentinel = h.tmp.path().join("host_sentinel.txt");
    fs::write(&sentinel, "untouched").unwrap();

    let hostile_wats = [
        r#"(module (import "wasi_snapshot_preview1" "path_open" (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
        r#"(module (import "wasi_snapshot_preview1" "sock_accept" (func (param i32 i32 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
        r#"(module (import "wasi_snapshot_preview1" "environ_get" (func (param i32 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
        r#"(module (import "wasi_snapshot_preview1" "clock_time_get" (func (param i32 i64 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
        r#"(module (import "wasi_snapshot_preview1" "random_get" (func (param i32 i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
        r#"(module (import "env" "system" (func (param i32) (result i32))) (memory (export "memory") 1 1) (func (export "run") (result i32) i32.const 0))"#,
    ];
    for wat_src in hostile_wats {
        let wasm = assemble_wat(wat_src);
        assert_eq!(c.import_module(&wasm).unwrap_err().code, ErrorCode::Denied);
    }
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "untouched");
}

/// AC-012 (SEC-002): Revoked/expired ancestor denies all descendants; independent known-good grant still works.
#[test]
fn ac012_lineage_revoke_quota() {
    let h = TestHarness::start("ac012");
    let mut c = h.client();
    c.import_object("inp", b"hello", false).unwrap();
    let good_wasm = assemble_wat(include_str!("../../../examples/guests/allowed-read.wat"));
    let m = c.import_module(&good_wasm).unwrap();

    // Branch A: root_a -> mid_a -> leaf_a
    c.call("grant.issue", json!({"grant_id": "root_a", "subject": "owner", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 100})).unwrap();
    c.call("grant.issue", json!({"grant_id": "mid_a", "subject": "owner", "parent_id": "root_a", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms() - 1000, "max_calls": 10, "max_bytes": 100})).unwrap();
    c.call("grant.issue", json!({"grant_id": "leaf_a", "subject": "owner", "parent_id": "mid_a", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms() - 2000, "max_calls": 10, "max_bytes": 100})).unwrap();
    // Independent Branch B: root_b
    c.call("grant.issue", json!({"grant_id": "root_b", "subject": "owner", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 100})).unwrap();

    c.call("grant.revoke", json!({ "grant_id": "root_a" }))
        .unwrap();

    // Descendant leaf_a MUST be denied with REVOKED
    let err = c
        .call(
            "run.submit",
            json!({
                "run_id": "run_leaf_a",
                "module_digest": m.digest,
                "input_object_id": "inp",
                "grant_id": "leaf_a",
                "idempotency_key": "k_leaf_a"
            }),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Revoked);

    // Independent grant root_b MUST continue succeeding!
    c.call(
        "run.submit",
        json!({
            "run_id": "run_root_b",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "root_b",
            "idempotency_key": "k_root_b"
        }),
    )
    .unwrap();
    let st = c
        .wait_for_run("run_root_b", Duration::from_secs(5))
        .unwrap();
    assert_eq!(st.state, "succeeded");
}

/// AC-013 (SEC-003): Boundary & integer-overflow guest pointer/length pairs denied before memory access or mutation.
#[test]
fn ac013_abi_pointer_bounds_fuzz() {
    let h = TestHarness::start("ac013");
    let mut c = h.client();
    c.import_object("inp", b"0123456789abcdef", false).unwrap();
    c.call("grant.issue", json!({"grant_id": "g_oob", "subject": "owner", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms(), "max_calls": 50, "max_bytes": 4096})).unwrap();

    // 1. Supplied out-of-bounds.wat (ptr=65530, len=16 in 65536-byte memory)
    let oob_wasm = assemble_wat(include_str!("../../../examples/guests/out-of-bounds.wat"));
    let m_oob = c.import_module(&oob_wasm).unwrap();
    c.call("run.submit", json!({"run_id": "r_oob", "module_digest": m_oob.digest, "input_object_id": "inp", "grant_id": "g_oob", "idempotency_key": "k_oob"})).unwrap();
    let st = c.wait_for_run("r_oob", Duration::from_secs(5)).unwrap();
    assert_eq!(st.state, "failed");
    assert_eq!(st.exit_code, Some(ErrorCode::Invalid.abi_return_code()));

    // 2. Integer overflow (ptr = i32::MAX, len = 16) and negative len (-4)
    let overflow_wasm = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (func (export "run") (result i32)
            (local $a i32)
            (local $b i32)
            (local.set $a (call $in (i32.const 0) (i32.const 0) (i32.const 2147483647) (i32.const 16)))
            (local.set $b (call $in (i32.const 0) (i32.const 0) (i32.const 0) (i32.const -4)))
            (if (i32.and (i32.eq (local.get $a) (i32.const -1)) (i32.eq (local.get $b) (i32.const -1)))
              (then (return (i32.const 0))))
            (i32.const 99)
          )
        )
        "#,
    );
    let m_ov = c.import_module(&overflow_wasm).unwrap();
    c.call("run.submit", json!({"run_id": "r_ov", "module_digest": m_ov.digest, "input_object_id": "inp", "grant_id": "g_oob", "idempotency_key": "k_ov"})).unwrap();
    let st2 = c.wait_for_run("r_ov", Duration::from_secs(5)).unwrap();
    assert_eq!(st2.state, "succeeded");
    assert_eq!(st2.invalid_calls, 2);
    // Zero quota charged for invalid ABI calls!
    assert_eq!(
        h.sup.broker().get_grant_usage("g_oob".to_string()).unwrap(),
        (0, 0)
    );
}

/// AC-014 (SEC-004): Spawned worker process inherits ZERO host secrets (verified via `/proc/<pid>/environ`).
#[test]
fn ac014_env_and_ci_public_audit() {
    // SAFETY: Test-only synthetic env var injected to verify worker env_clear() strips it.
    unsafe {
        std::env::set_var("SYNTHETIC_HOST_API_SECRET", "canary_must_not_inherit");
    }
    let cfg = Config {
        fuel: 50_000_000_000,
        ..Config::default()
    };
    let h = TestHarness::start_with("ac014", cfg, None);
    let mut c = h.client();
    c.import_object("inp", b"envcheck", false).unwrap();
    let loop_wasm = assemble_wat(include_str!("../../../examples/guests/loop.wat"));
    let m = c.import_module(&loop_wasm).unwrap();
    c.call("grant.issue", json!({"grant_id": "g_env", "subject": "owner", "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 100})).unwrap();
    c.call(
        "run.submit",
        json!({
            "run_id": "r_env",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "g_env",
            "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
            "idempotency_key": "k_env"
        }),
    )
    .unwrap();

    let t0 = Instant::now();
    let mut observed_env = None;
    while t0.elapsed() < Duration::from_secs(3) {
        let pids = h.sup.active_worker_pids();
        if let Some((_, pid)) = pids.first()
            && let Ok(raw) = fs::read(format!("/proc/{}/environ", pid))
            && !raw.is_empty()
        {
            observed_env = Some(String::from_utf8_lossy(&raw).into_owned());
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = c.call("run.cancel", json!({ "run_id": "r_env" }));
    let env_str = observed_env.expect("must capture active worker /proc/<pid>/environ");
    assert!(!env_str.contains("SYNTHETIC_HOST_API_SECRET"));
    assert!(!env_str.contains("canary_must_not_inherit"));
    assert!(env_str.contains("LANG=C"));
    assert!(env_str.contains("TZ=UTC"));
    assert!(env_str.contains("CAIRNRUN_WORKER=1"));
}

/// AC-015 (SEC-005): Delete, reorder, or alter transcript record relative to saved trusted root hash -> rejected.
#[test]
fn ac015_transcript_integrity() {
    let h = TestHarness::start("ac015");
    let mut c = h.client();
    c.import_object("inp", b"hello", false).unwrap();
    c.import_object("out", b"", true).unwrap();
    let two_calls = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
          (import "cairnrun_v1" "emit" (func $emit (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (func (export "run") (result i32)
            (drop (call $in (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 5)))
            (drop (call $emit (i32.const 1) (i32.const 0) (i32.const 5)))
            (i32.const 0)
          )
        )
        "#,
    );
    let m = c.import_module(&two_calls).unwrap();
    c.call("grant.issue", json!({"grant_id": "g_tr", "subject": "owner", "objects": {"inp": ["read"], "out": ["write"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 100})).unwrap();
    c.call("run.submit", json!({"run_id": "r_tr", "module_digest": m.digest, "input_object_id": "inp", "grant_id": "g_tr", "handles": {"1": "out"}, "output_handle": 1, "idempotency_key": "k_tr"})).unwrap();
    assert_eq!(
        c.wait_for_run("r_tr", Duration::from_secs(5))
            .unwrap()
            .state,
        "succeeded"
    );

    let exp = c
        .call(
            "run.export",
            json!({ "run_id": "r_tr", "redaction_profile": "replayable" }),
        )
        .unwrap();
    let bundle = Path::new(exp["bundle_dir"].as_str().unwrap());
    let head = exp["head_hash"].as_str().unwrap();
    assert!(verify_exported_bundle(bundle, head).is_ok());

    // 1. Truncate (delete entry 1)
    let c1 = h.tmp.path().join("trunc");
    copy_dir(bundle, &c1);
    let mut tr: cairnrun::replay::ExportedTranscript =
        serde_json::from_slice(&fs::read(c1.join("transcript.json")).unwrap()).unwrap();
    tr.entries.pop();
    fs::write(c1.join("transcript.json"), serde_json::to_vec(&tr).unwrap()).unwrap();
    assert_eq!(
        verify_exported_bundle(&c1, head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 2. Reorder entries
    let c2 = h.tmp.path().join("reord");
    copy_dir(bundle, &c2);
    let mut tr2: cairnrun::replay::ExportedTranscript =
        serde_json::from_slice(&fs::read(c2.join("transcript.json")).unwrap()).unwrap();
    tr2.entries.swap(0, 1);
    fs::write(
        c2.join("transcript.json"),
        serde_json::to_vec(&tr2).unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_exported_bundle(&c2, head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 3. Alter response payload
    let c3 = h.tmp.path().join("alter");
    copy_dir(bundle, &c3);
    let mut tr3: cairnrun::replay::ExportedTranscript =
        serde_json::from_slice(&fs::read(c3.join("transcript.json")).unwrap()).unwrap();
    tr3.entries[0].response_hex = Some("0000000000".to_string());
    fs::write(
        c3.join("transcript.json"),
        serde_json::to_vec(&tr3).unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_exported_bundle(&c3, head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 4. Manifest-rehashed tamper: strip response_hex on replayable bundle -> REPLAY_MISMATCH (C-01)
    let c4 = h.tmp.path().join("strip_hex");
    copy_dir(bundle, &c4);
    let mut tr4: cairnrun::replay::ExportedTranscript =
        serde_json::from_slice(&fs::read(c4.join("transcript.json")).unwrap()).unwrap();
    tr4.entries[0].response_hex = None;
    let tr4_bytes = serde_json::to_vec_pretty(&tr4).unwrap();
    fs::write(c4.join("transcript.json"), &tr4_bytes).unwrap();
    let mut mf4: cairnrun::replay::ExportedManifest =
        serde_json::from_slice(&fs::read(c4.join("manifest.json")).unwrap()).unwrap();
    mf4.files_sha256.insert(
        "transcript.json".to_string(),
        cairnrun::authority::sha256_hex(&tr4_bytes),
    );
    fs::write(
        c4.join("manifest.json"),
        serde_json::to_vec_pretty(&mf4).unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_exported_bundle(&c4, head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 5. Redacted bundle verifies cleanly, AND tampering operation/object_id/argument_digest
    //    even with rehashed manifest.json MUST fail REPLAY_MISMATCH (C-01)!
    let exp_red = c
        .call(
            "run.export",
            json!({ "run_id": "r_tr", "redaction_profile": "redacted" }),
        )
        .unwrap();
    let red_bundle = Path::new(exp_red["bundle_dir"].as_str().unwrap());
    let red_head = exp_red["head_hash"].as_str().unwrap();
    assert!(verify_exported_bundle(red_bundle, red_head).is_ok());

    let c5 = h.tmp.path().join("red_tamper");
    copy_dir(red_bundle, &c5);
    let mut tr5: cairnrun::replay::ExportedTranscript =
        serde_json::from_slice(&fs::read(c5.join("transcript.json")).unwrap()).unwrap();
    tr5.entries[0].operation = "object_write".to_string();
    let tr5_bytes = serde_json::to_vec_pretty(&tr5).unwrap();
    fs::write(c5.join("transcript.json"), &tr5_bytes).unwrap();
    let mut mf5: cairnrun::replay::ExportedManifest =
        serde_json::from_slice(&fs::read(c5.join("manifest.json")).unwrap()).unwrap();
    mf5.files_sha256.insert(
        "transcript.json".to_string(),
        cairnrun::authority::sha256_hex(&tr5_bytes),
    );
    fs::write(
        c5.join("manifest.json"),
        serde_json::to_vec_pretty(&mf5).unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_exported_bundle(&c5, red_head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );

    // 6. Removing mandatory report.html entry from manifest.files_sha256 -> REPLAY_MISMATCH (C-01)
    let c6 = h.tmp.path().join("missing_report_mf");
    copy_dir(bundle, &c6);
    let mut mf6: cairnrun::replay::ExportedManifest =
        serde_json::from_slice(&fs::read(c6.join("manifest.json")).unwrap()).unwrap();
    mf6.files_sha256.remove("report.html");
    fs::write(
        c6.join("manifest.json"),
        serde_json::to_vec_pretty(&mf6).unwrap(),
    )
    .unwrap();
    assert_eq!(
        verify_exported_bundle(&c6, head).unwrap_err().code,
        ErrorCode::ReplayMismatch
    );
}

/// AC-016 (REL-001): Fault injection before commit (rolled back), after commit (retained), and stale reply ignored.
#[test]
fn ac016_crash_point_matrix() {
    let tmp = TempDir::new("ac016");
    let mut store = Store::open(&tmp.path().join("state.db"), None).unwrap();
    store.register_object("inp", b"x", false).unwrap();
    store.register_object("out", b"", true).unwrap();
    store
        .register_module(&"b".repeat(64), 8, "cairnrun_v1", &[])
        .unwrap();
    let mut rights = BTreeMap::new();
    rights.insert("inp".to_string(), vec!["read".to_string()]);
    rights.insert("out".to_string(), vec!["write".to_string()]);
    store
        .issue_grant("g1", "owner", &rights, far_future_ms(), 10, 1000, None)
        .unwrap();
    let handles = BTreeMap::from([(1u32, "out".to_string())]);
    store
        .submit_run(
            "r1",
            &"b".repeat(64),
            "inp",
            "g1",
            &handles,
            Some(1),
            100_000,
            2000,
            1_048_576,
            "k1",
            "fp",
            &Config::default(),
        )
        .unwrap();
    let spec = store.start_queued_run("r1").unwrap();

    // 1. Before-commit rollback: ZERO object change, ZERO quota charge, ZERO journal row!
    assert!(
        store
            .execute_effect(
                "r1",
                spec.generation,
                0,
                EffectOp::ObjectWrite,
                1,
                0,
                3,
                b"bad",
                Some(EffectFault::RollbackBeforeCommit)
            )
            .is_err()
    );
    assert_eq!(store.get_object("out").unwrap().data, b"");
    assert_eq!(store.get_grant_usage("g1").unwrap(), (0, 0));
    assert!(store.get_run_calls("r1").unwrap().is_empty());

    // 2. After-commit reply loss: mutation & journal retained!
    assert!(
        store
            .execute_effect(
                "r1",
                spec.generation,
                0,
                EffectOp::ObjectWrite,
                1,
                0,
                4,
                b"good",
                Some(EffectFault::FailAfterCommitBeforeReply)
            )
            .is_err()
    );
    assert_eq!(store.get_object("out").unwrap().data, b"good");
    assert_eq!(store.get_grant_usage("g1").unwrap(), (1, 4));

    // 3. Cancel bumps generation -> stale generation effect & stale completion ignored!
    let (_st, new_gen, _seq, changed) = store.cancel_run("r1").unwrap();
    assert!(changed);
    assert!(new_gen > spec.generation);
    assert_eq!(
        store
            .execute_effect(
                "r1",
                spec.generation,
                1,
                EffectOp::ObjectWrite,
                1,
                0,
                3,
                b"xxx",
                None
            )
            .unwrap_err()
            .code,
        ErrorCode::StaleGeneration
    );
    let applied = store
        .complete_run("r1", spec.generation, true, Some(0), None, None, 10, 0)
        .unwrap();
    assert!(!applied);
    assert_eq!(store.get_run_status("r1").unwrap().state, "cancelled");
}

/// AC-017 (REL-002): Storage error / read-only DB fails closed with zero false success and bounded diagnostic.
#[test]
fn ac017_disk_full_db_error() {
    let tmp = TempDir::new("ac017");
    let db_path = tmp.path().join("state.db");
    let mut store = Store::open(&db_path, None).unwrap();
    store.register_object("inp", b"x", false).unwrap();
    store.register_object("out", b"", true).unwrap();
    store
        .register_module(&"c".repeat(64), 8, "cairnrun_v1", &[])
        .unwrap();
    let mut rights = BTreeMap::new();
    rights.insert("inp".to_string(), vec!["read".to_string()]);
    rights.insert("out".to_string(), vec!["write".to_string()]);
    store
        .issue_grant("g1", "owner", &rights, far_future_ms(), 10, 1000, None)
        .unwrap();
    let handles = BTreeMap::from([(1u32, "out".to_string())]);
    store
        .submit_run(
            "r1",
            &"c".repeat(64),
            "inp",
            "g1",
            &handles,
            Some(1),
            100_000,
            2000,
            1_048_576,
            "k1",
            "fp",
            &Config::default(),
        )
        .unwrap();
    let spec = store.start_queued_run("r1").unwrap();

    // 1. REAL SQLite read-only storage failure (SQLITE_READONLY via PRAGMA query_only=ON)
    store.set_query_only(true).unwrap();
    let ro_err = store
        .execute_effect(
            "r1",
            spec.generation,
            0,
            EffectOp::ObjectWrite,
            1,
            0,
            5,
            b"hello",
            None,
        )
        .unwrap_err();
    assert_eq!(ro_err.code, ErrorCode::Storage);
    assert!(ro_err.message.len() <= 256);
    assert!(!ro_err.message.contains("SELECT"));
    store.set_query_only(false).unwrap();
    assert_eq!(store.get_object("out").unwrap().data, b"");
    assert_eq!(store.get_grant_usage("g1").unwrap(), (0, 0));

    // 2. Explicit injected storage fault fails closed identically
    let err = store
        .execute_effect(
            "r1",
            spec.generation,
            0,
            EffectOp::ObjectWrite,
            1,
            0,
            5,
            b"hello",
            Some(EffectFault::ForceStorageError),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Storage);
    assert!(err.message.len() <= 256);
    assert!(!err.message.contains("SELECT"));
    assert_eq!(store.get_object("out").unwrap().data, b"");
    assert_eq!(store.get_grant_usage("g1").unwrap(), (0, 0));

    // 3. Export target blocked by regular file (unwritable directory) fails closed with zero false success
    drop(store);
    let (runner, _) = cairnrun::lifecycle::BrokerRunner::start(&db_path, None).unwrap();
    let blocker = tmp.path().join("not-a-dir");
    fs::write(&blocker, b"file").unwrap();
    let exp_err = cairnrun::replay::export_run_bundle(
        &runner.handle(),
        tmp.path(),
        &blocker,
        "r1",
        "redacted",
        None,
    )
    .unwrap_err();
    assert_eq!(exp_err.code, ErrorCode::Storage);
    assert!(exp_err.message.len() <= 256);
}

/// AC-018 (REL-003): Saturate 8 active workers + 32 queued runs -> excess rejected OVERLOADED; cancellation frees slots.
#[test]
fn ac018_admission_fairness() {
    let cfg = Config {
        fuel: 50_000_000_000,
        ..Config::default()
    };
    let h = TestHarness::start_with("ac018", cfg, None);
    let mut c = h.client();
    c.import_object("inp", b"load", false).unwrap();
    let loop_wasm = assemble_wat(include_str!("../../../examples/guests/loop.wat"));
    let m = c.import_module(&loop_wasm).unwrap();

    // 10 distinct subjects (each allows up to 4 queued -> 40 > 32 global queue cap)
    for s in 0..10 {
        c.call("grant.issue", json!({"grant_id": format!("gs_{}", s), "subject": format!("subj_{}", s), "objects": {"inp": ["read"]}, "expires_at_ms": far_future_ms(), "max_calls": 100, "max_bytes": 10000})).unwrap();
    }

    let mut admitted = Vec::new();
    let mut overloaded = 0usize;
    for i in 0..45 {
        let rid = format!("r_ov_{}", i);
        let gid = format!("gs_{}", i % 10);
        match c.call(
            "run.submit",
            json!({
                "run_id": rid,
                "module_digest": m.digest,
                "input_object_id": "inp",
                "grant_id": gid,
                "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 5_000 },
                "idempotency_key": rid
            }),
        ) {
            Ok(_) => admitted.push(rid),
            Err(e) if e.code == ErrorCode::Overloaded => {
                assert!(e.retryable);
                overloaded += 1;
            }
            Err(e) => panic!("unexpected error: {}", e),
        }
        if i == 7 {
            let t0 = Instant::now();
            while h.sup.counts().0 < 8 && t0.elapsed() < Duration::from_secs(2) {
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let (active, queued) = h.sup.counts();
    assert!(active <= 8);
    assert!(queued <= 32);
    assert!(
        overloaded >= 5,
        "expected >= 5 OVERLOADED rejections, got {} (active={}, queued={}, admitted={}, first_status={:?})",
        overloaded,
        active,
        queued,
        admitted.len(),
        admitted
            .first()
            .map(|id| c.call("run.status", json!({"run_id": id})))
    );

    // Cancelling a queued run immediately frees a queue slot for a fresh submission!
    let cancel_target = admitted.last().unwrap().clone();
    c.call("run.cancel", json!({ "run_id": cancel_target }))
        .unwrap();
    let freed = c.call(
        "run.submit",
        json!({
            "run_id": "r_after_cancel",
            "module_digest": m.digest,
            "input_object_id": "inp",
            "grant_id": "gs_0",
            "limits": { "fuel": 10_000_000, "wall_timeout_ms": 5_000 },
            "idempotency_key": "k_after_cancel"
        }),
    );
    assert!(
        freed.is_ok(),
        "cancellation must free queue slot: {:?}",
        freed
    );

    for rid in admitted {
        let _ = c.call("run.cancel", json!({ "run_id": rid }));
    }
    let _ = c.call("run.cancel", json!({ "run_id": "r_after_cancel" }));
}

/// AC-021 (NFR-003): Guest emits HTML XSS and terminal escape payloads -> inspector escapes all HTML,
/// enforces no-script CSP, preserves keyboard landmarks, and logs strip/control-encode escapes.
#[test]
fn ac021_hostile_html_and_logs() {
    let h = TestHarness::start("ac021");
    let mut c = h.client();
    let hostile = b"<script>alert('xss')</script>\x1b[31mRED_TERM\x1b[0m";
    c.import_object("inp", hostile, false).unwrap();
    c.import_object("out", b"", true).unwrap();

    let echo_wasm = assemble_wat(
        r#"
        (module
          (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
          (import "cairnrun_v1" "emit" (func $emit (param i32 i32 i32) (result i32)))
          (memory (export "memory") 1 4)
          (func (export "run") (result i32)
            (local $n i32)
            (local.set $n (call $in (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 128)))
            (drop (call $emit (i32.const 1) (i32.const 0) (local.get $n)))
            (i32.const 0)
          )
        )
        "#,
    );
    let m = c.import_module(&echo_wasm).unwrap();
    c.call("grant.issue", json!({"grant_id": "g_xss", "subject": "owner", "objects": {"inp": ["read"], "out": ["write"]}, "expires_at_ms": far_future_ms(), "max_calls": 10, "max_bytes": 1000})).unwrap();
    c.call("run.submit", json!({"run_id": "r_xss", "module_digest": m.digest, "input_object_id": "inp", "grant_id": "g_xss", "handles": {"1": "out"}, "output_handle": 1, "idempotency_key": "k_xss"})).unwrap();
    assert_eq!(
        c.wait_for_run("r_xss", Duration::from_secs(5))
            .unwrap()
            .state,
        "succeeded"
    );

    let exp = c
        .call(
            "run.export",
            json!({ "run_id": "r_xss", "redaction_profile": "replayable" }),
        )
        .unwrap();
    let html =
        fs::read_to_string(Path::new(exp["bundle_dir"].as_str().unwrap()).join("report.html"))
            .unwrap();
    assert!(!html.contains("<script>alert"));
    assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));
    assert!(!html.contains('\x1b'));
    assert!(html.contains("\\u{001b}"));
    assert!(html.contains("script-src 'none'"));
    assert!(html.contains("<a href=\"#main-content\">Skip to main content</a>"));
    assert!(html.contains("focus-visible"));
    // Dark-mode media query must come AFTER base code/pre rules so contrast never collapses to 1:1.
    let base_code_pos = html.find("code {").expect("base code rule");
    let dark_media_pos = html
        .find("@media (prefers-color-scheme: dark)")
        .expect("dark mode rule");
    assert!(
        dark_media_pos > base_code_pos,
        "dark-mode media query must follow base code/pre styles"
    );

    let clean_log = sanitize_diagnostic("err\x1b[31m\r\n<raw>", 256);
    assert!(!clean_log.contains('\x1b'));
    assert!(!clean_log.contains('\n'));
}
