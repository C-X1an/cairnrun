use cairnrun::abi::engine_fingerprint;
use cairnrun::config::Config;
use cairnrun::supervisor::{ControlClient, Supervisor};
use cairnrun::worker::sys::sample_process_tree_rss_bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize)]
struct BenchConfig {
    schema_version: u32,
    status: String,
    seed: u64,
    warmup: usize,
    samples_per_trial: usize,
    trials: usize,
    concurrency: Vec<usize>,
}

#[derive(Debug, Serialize)]
struct SampleRow {
    experiment: String,
    trial: usize,
    sample: usize,
    concurrency: usize,
    payload_bytes: usize,
    outcome: String,
    duration_ns: u128,
    rss_bytes: u64,
    commit_seq: i64,
}

const NOOP_WAT: &str =
    r#"(module (memory (export "memory") 1 16) (func (export "run") (result i32) i32.const 0))"#;

const LOOP_WAT: &str = r#"(module (memory (export "memory") 1 16) (func (export "run") (result i32) (loop $l br $l) i32.const 0))"#;

const EFFECT_LOOP_WAT: &str = r#"
(module
  (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 16)
  (func (export "run") (result i32)
    (local $seq i32)
    (local $rc i32)
    (loop $l
      (local.set $rc (call $in (local.get $seq) (i32.const 0) (i32.const 0) (i32.const 1)))
      (if (i32.lt_s (local.get $rc) (i32.const 0)) (then (return (local.get $rc))))
      (local.set $seq (i32.add (local.get $seq) (i32.const 1)))
      (br $l)
    )
    (i32.const 0)
  )
)
"#;

fn bench_config(high_fuel: bool) -> Config {
    Config {
        max_calls: 100_000,
        max_effect_bytes: 100_000_000,
        fuel: if high_fuel {
            50_000_000_000
        } else {
            Config::default().fuel
        },
        ..Config::default()
    }
}

const READ_WRITE_WAT: &str = r#"
(module
  (import "cairnrun_v1" "input_read" (func $in (param i32 i32 i32 i32) (result i32)))
  (import "cairnrun_v1" "object_write" (func $wr (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2 16)
  (func (export "run") (result i32)
    (local $n i32)
    (local.set $n (call $in (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 1024)))
    (if (i32.lt_s (local.get $n) (i32.const 0)) (then (return (i32.const 1))))
    (local.set $n (call $wr (i32.const 1) (i32.const 1) (i32.const 0) (local.get $n)))
    (if (i32.lt_s (local.get $n) (i32.const 0)) (then (return (i32.const 2))))
    (i32.const 0)
  )
)
"#;

fn nearest_rank_percentile(sorted_ns: &[u128], p: f64) -> f64 {
    if sorted_ns.is_empty() {
        return 0.0;
    }
    let idx = ((p / 100.0) * (sorted_ns.len() as f64)).ceil() as usize;
    let clamped = idx.saturating_sub(1).min(sorted_ns.len() - 1);
    (sorted_ns[clamped] as f64) / 1_000_000.0
}

fn summarize_ms(values_ns: &[u128], failures: usize) -> serde_json::Value {
    let mut s = values_ns.to_vec();
    s.sort_unstable();
    let min_ms = s.first().copied().unwrap_or(0) as f64 / 1_000_000.0;
    let max_ms = s.last().copied().unwrap_or(0) as f64 / 1_000_000.0;
    let mean_ms = if s.is_empty() {
        0.0
    } else {
        (s.iter().sum::<u128>() as f64 / s.len() as f64) / 1_000_000.0
    };
    json!({
        "count_ok": s.len(),
        "count_failed": failures,
        "min_ms": min_ms,
        "mean_ms": mean_ms,
        "p50_ms": nearest_rank_percentile(&s, 50.0),
        "p95_ms": nearest_rank_percentile(&s, 95.0),
        "p99_ms": nearest_rank_percentile(&s, 99.0),
        "max_ms": max_ms,
    })
}

fn find_cairnrun_exe() -> Result<PathBuf, String> {
    let cur = std::env::current_exe().map_err(|e| e.to_string())?;
    let candidate = cur
        .parent()
        .map(|p| p.join("cairnrun"))
        .ok_or_else(|| "cannot resolve cairnrun binary path".to_string())?;
    if candidate.is_file() {
        return Ok(candidate);
    }
    Err(format!(
        "cairnrun binary not found next to cairnrun-lab at {}",
        candidate.display()
    ))
}

fn read_host_environment() -> serde_json::Value {
    let cpu_model = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split(':').nth(1))
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string());
    let mem_total_kb = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0);
    let kernel = fs::read_to_string("/proc/version")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let cpus = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    json!({
        "cpu_model": cpu_model,
        "logical_cpus": cpus,
        "ram_mib": mem_total_kb / 1024,
        "kernel": kernel,
        "engine_fingerprint": engine_fingerprint(),
        "sqlite_version": cairnrun::store::sqlite_version(),
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
    })
}

pub fn run_benchmarks(cfg_path: &Path, out_dir: &Path) -> Result<serde_json::Value, String> {
    let raw = fs::read_to_string(cfg_path)
        .map_err(|e| format!("failed to read {}: {}", cfg_path.display(), e))?;
    let bcfg: BenchConfig =
        serde_json::from_str(&raw).map_err(|e| format!("invalid benchmark config: {}", e))?;
    if bcfg.schema_version != 1 {
        return Err("unsupported benchmark config schema_version".to_string());
    }

    let worker_exe = find_cairnrun_exe()?;
    if out_dir.exists() {
        let _ = fs::remove_dir_all(out_dir);
    }
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let mut samples_file =
        File::create(out_dir.join("samples.jsonl")).map_err(|e| e.to_string())?;

    let noop_wasm = wat::parse_str(NOOP_WAT).map_err(|e| e.to_string())?;
    let loop_wasm = wat::parse_str(LOOP_WAT).map_err(|e| e.to_string())?;
    let effect_loop_wasm = wat::parse_str(EFFECT_LOOP_WAT).map_err(|e| e.to_string())?;
    let rw_wasm = wat::parse_str(READ_WRITE_WAT).map_err(|e| e.to_string())?;

    // ---------------------------------------------------------------------
    // Experiment 1: Warm no-op execution latency (PERF-001 / AC-023)
    // ---------------------------------------------------------------------
    let mut warm_by_conc = serde_json::Map::new();
    for &conc in &bcfg.concurrency {
        let mut all_ok_ns = Vec::new();
        let mut total_fail = 0usize;
        let mut trial_summaries = Vec::new();

        for trial in 0..bcfg.trials {
            let state_dir =
                std::env::temp_dir().join(format!("cbw{}-{}-{}", std::process::id(), conc, trial));
            let sup = Supervisor::start(
                state_dir.clone(),
                None,
                bench_config(false),
                Some(worker_exe.clone()),
                None,
            )
            .map_err(|e| e.to_string())?;
            let mut client = ControlClient::new(&state_dir, None);
            client
                .import_object("inp", b"noop", false)
                .map_err(|e| e.to_string())?;
            let m = client
                .import_module(&noop_wasm)
                .map_err(|e| e.to_string())?;
            let far = cairnrun::store::system_clock_ms() + 3_600_000;
            client
                .call(
                    "grant.issue",
                    json!({
                        "grant_id": "g_root",
                        "subject": "bench",
                        "objects": { "inp": ["read"] },
                        "expires_at_ms": far,
                        "max_calls": 100000,
                        "max_bytes": 10000000
                    }),
                )
                .map_err(|e| e.to_string())?;

            // Warmup runs (not counted in measured percentiles)
            for w in 0..bcfg.warmup {
                let rid = format!("warm_c{}_t{}_w{}", conc, trial, w);
                let _ = client.call(
                    "run.submit",
                    json!({
                        "run_id": rid,
                        "module_digest": m.digest,
                        "input_object_id": "inp",
                        "grant_id": "g_root",
                        "idempotency_key": rid
                    }),
                );
                let _ = client.wait_for_run(&rid, Duration::from_secs(10));
            }

            let mut trial_ns = Vec::new();
            let mut trial_fail = 0usize;

            if conc == 1 {
                for s in 0..bcfg.samples_per_trial {
                    let rid = format!("noop_c{}_t{}_s{}", conc, trial, s);
                    let t0 = Instant::now();
                    let sub = client.call(
                        "run.submit",
                        json!({
                            "run_id": rid,
                            "module_digest": m.digest,
                            "input_object_id": "inp",
                            "grant_id": "g_root",
                            "idempotency_key": rid
                        }),
                    );
                    let res = sub.and_then(|_| client.wait_for_run(&rid, Duration::from_secs(10)));
                    let elapsed = t0.elapsed().as_nanos();
                    let outcome = match res {
                        Ok(st) if st.state == "succeeded" => {
                            trial_ns.push(elapsed);
                            all_ok_ns.push(elapsed);
                            "ok".to_string()
                        }
                        Ok(st) => {
                            trial_fail += 1;
                            total_fail += 1;
                            format!("state_{}", st.state)
                        }
                        Err(e) => {
                            trial_fail += 1;
                            total_fail += 1;
                            format!("err_{}", e.code.as_str())
                        }
                    };
                    let row = SampleRow {
                        experiment: "warm_noop".to_string(),
                        trial,
                        sample: s,
                        concurrency: conc,
                        payload_bytes: 0,
                        outcome,
                        duration_ns: elapsed,
                        rss_bytes: 0,
                        commit_seq: 0,
                    };
                    let _ = writeln!(samples_file, "{}", serde_json::to_string(&row).unwrap());
                }
            } else {
                // Parallel worker clients with distinct subjects so per-subject queue=4 does not bottleneck conc=8
                let per_worker = bcfg.samples_per_trial.div_ceil(conc);
                for w in 0..conc {
                    let gid = format!("g_c{}_w{}", conc, w);
                    let subj = format!("bench_{}", w);
                    client
                        .call(
                            "grant.issue",
                            json!({
                                "grant_id": gid,
                                "subject": subj,
                                "objects": { "inp": ["read"] },
                                "expires_at_ms": far,
                                "max_calls": 100000,
                                "max_bytes": 10000000
                            }),
                        )
                        .map_err(|e| e.to_string())?;
                }
                let mut handles = Vec::new();
                for w in 0..conc {
                    let sd = state_dir.clone();
                    let md = m.digest.clone();
                    let gid = format!("g_c{}_w{}", conc, w);
                    handles.push(thread::spawn(move || {
                        let mut c = ControlClient::new(&sd, None);
                        let mut local = Vec::new();
                        for k in 0..per_worker {
                            let s_idx = w * per_worker + k;
                            let rid = format!("noop_c{}_t{}_w{}_k{}", conc, trial, w, k);
                            let t0 = Instant::now();
                            let sub = c.call(
                                "run.submit",
                                json!({
                                    "run_id": rid,
                                    "module_digest": md,
                                    "input_object_id": "inp",
                                    "grant_id": gid,
                                    "idempotency_key": rid
                                }),
                            );
                            let res =
                                sub.and_then(|_| c.wait_for_run(&rid, Duration::from_secs(15)));
                            let elapsed = t0.elapsed().as_nanos();
                            let outcome = match res {
                                Ok(st) if st.state == "succeeded" => "ok".to_string(),
                                Ok(st) => format!("state_{}", st.state),
                                Err(e) => format!("err_{}", e.code.as_str()),
                            };
                            local.push((s_idx, outcome, elapsed));
                        }
                        local
                    }));
                }
                for h in handles {
                    if let Ok(local) = h.join() {
                        for (s_idx, outcome, elapsed) in local {
                            if outcome == "ok" {
                                trial_ns.push(elapsed);
                                all_ok_ns.push(elapsed);
                            } else {
                                trial_fail += 1;
                                total_fail += 1;
                            }
                            let row = SampleRow {
                                experiment: "warm_noop".to_string(),
                                trial,
                                sample: s_idx,
                                concurrency: conc,
                                payload_bytes: 0,
                                outcome,
                                duration_ns: elapsed,
                                rss_bytes: 0,
                                commit_seq: 0,
                            };
                            let _ =
                                writeln!(samples_file, "{}", serde_json::to_string(&row).unwrap());
                        }
                    }
                }
            }

            trial_summaries.push(summarize_ms(&trial_ns, trial_fail));
            let _ = sup.shutdown();
            let _ = fs::remove_dir_all(&state_dir);
        }

        warm_by_conc.insert(
            format!("c{}", conc),
            json!({
                "aggregate": summarize_ms(&all_ok_ns, total_fail),
                "trials": trial_summaries,
            }),
        );
    }

    // ---------------------------------------------------------------------
    // Experiment 2: Broker read+write call latency under lineage depth 4
    // ---------------------------------------------------------------------
    let broker_samples = bcfg.samples_per_trial.min(100);
    let mut broker_ns = Vec::new();
    let mut broker_fail = 0usize;
    {
        let state_dir = std::env::temp_dir().join(format!("cbbr-{}", std::process::id()));
        let sup = Supervisor::start(
            state_dir.clone(),
            None,
            bench_config(false),
            Some(worker_exe.clone()),
            None,
        )
        .map_err(|e| e.to_string())?;
        let mut client = ControlClient::new(&state_dir, None);
        client
            .import_object("inp1k", &vec![b'A'; 1024], false)
            .map_err(|e| e.to_string())?;
        client
            .import_object("out1k", b"", true)
            .map_err(|e| e.to_string())?;
        let m = client.import_module(&rw_wasm).map_err(|e| e.to_string())?;
        let far = cairnrun::store::system_clock_ms() + 3_600_000;
        let mut prev: Option<String> = None;
        for depth in 0..4 {
            let gid = format!("gd_{}", depth);
            client
                .call(
                    "grant.issue",
                    json!({
                        "grant_id": gid,
                        "subject": "bench_rw",
                        "parent_id": prev,
                        "objects": { "inp1k": ["read"], "out1k": ["write"] },
                        "expires_at_ms": far,
                        "max_calls": 100000,
                        "max_bytes": 100_000_000
                    }),
                )
                .map_err(|e| e.to_string())?;
            prev = Some(gid);
        }
        for s in 0..broker_samples {
            let rid = format!("rw_{}", s);
            let t0 = Instant::now();
            let res = client
                .call(
                    "run.submit",
                    json!({
                        "run_id": rid,
                        "module_digest": m.digest,
                        "input_object_id": "inp1k",
                        "grant_id": "gd_3",
                        "handles": { "1": "out1k" },
                        "idempotency_key": rid
                    }),
                )
                .and_then(|_| client.wait_for_run(&rid, Duration::from_secs(10)));
            let elapsed = t0.elapsed().as_nanos();
            let outcome = match res {
                Ok(st) if st.state == "succeeded" => {
                    broker_ns.push(elapsed);
                    "ok".to_string()
                }
                _ => {
                    broker_fail += 1;
                    "fail".to_string()
                }
            };
            let row = SampleRow {
                experiment: "broker_rw_1kib_depth4".to_string(),
                trial: 0,
                sample: s,
                concurrency: 1,
                payload_bytes: 1024,
                outcome,
                duration_ns: elapsed,
                rss_bytes: 0,
                commit_seq: 0,
            };
            let _ = writeln!(samples_file, "{}", serde_json::to_string(&row).unwrap());
        }
        let _ = sup.shutdown();
        let _ = fs::remove_dir_all(&state_dir);
    }

    // ---------------------------------------------------------------------
    // Experiment 3: Cancellation & worker termination/reaping latency (PERF-002 / AC-024)
    // ---------------------------------------------------------------------
    let cancel_count = if bcfg.samples_per_trial >= 100 {
        100
    } else {
        10
    };
    let mut cancel_ns = Vec::new();
    let mut cancel_fail = 0usize;
    let mut post_cancel_violations = 0usize;
    let mut active_effects_observed = 0usize;
    {
        let state_dir = std::env::temp_dir().join(format!("cbcn-{}", std::process::id()));
        let long_cfg = bench_config(true);
        let sup = Supervisor::start(
            state_dir.clone(),
            None,
            long_cfg,
            Some(worker_exe.clone()),
            None,
        )
        .map_err(|e| e.to_string())?;
        let mut client = ControlClient::new(&state_dir, None);
        client
            .import_object("inp", b"x", false)
            .map_err(|e| e.to_string())?;
        let m = client
            .import_module(&effect_loop_wasm)
            .map_err(|e| e.to_string())?;
        let far = cairnrun::store::system_clock_ms() + 3_600_000;
        client
            .call(
                "grant.issue",
                json!({
                    "grant_id": "g_loop",
                    "subject": "bench_cancel",
                    "objects": { "inp": ["read"] },
                    "expires_at_ms": far,
                    "max_calls": 100_000,
                    "max_bytes": 100_000_000
                }),
            )
            .map_err(|e| e.to_string())?;

        for s in 0..cancel_count {
            let rid = format!("cancel_{}", s);
            let _ = client.call(
                "run.submit",
                json!({
                    "run_id": rid,
                    "module_digest": m.digest,
                    "input_object_id": "inp",
                    "grant_id": "g_loop",
                    "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 10_000 },
                    "idempotency_key": rid
                }),
            );
            // Wait until worker is actively committing real broker effects before cancelling (M-07)!
            let wait_start = Instant::now();
            while wait_start.elapsed() < Duration::from_millis(500) {
                if sup
                    .broker()
                    .get_run_calls(rid.clone())
                    .map(|v| !v.is_empty())
                    .unwrap_or(false)
                {
                    break;
                }
                thread::sleep(Duration::from_millis(1));
            }
            let t0 = Instant::now();
            let cancel_res = client.call("run.cancel", json!({ "run_id": rid }));
            let calls_at_cancel = sup
                .broker()
                .get_run_calls(rid.clone())
                .map(|v| v.len())
                .unwrap_or(0);
            if calls_at_cancel > 0 {
                active_effects_observed += 1;
            }
            // Wait until worker slot is fully reaped
            let reap_deadline = Instant::now() + Duration::from_secs(3);
            while sup.counts().0 > 0 && Instant::now() < reap_deadline {
                thread::sleep(Duration::from_millis(1));
            }
            let elapsed = t0.elapsed().as_nanos();
            let seq = cancel_res
                .as_ref()
                .ok()
                .and_then(|v| v.get("sequence"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            let ok = cancel_res.is_ok() && sup.counts().0 == 0;
            if ok {
                cancel_ns.push(elapsed);
            } else {
                cancel_fail += 1;
            }
            // Verify ZERO new calls committed after cancellation acknowledgement!
            let calls_after_reap = sup
                .broker()
                .get_run_calls(rid.clone())
                .map(|v| v.len())
                .unwrap_or(0);
            if calls_after_reap != calls_at_cancel {
                post_cancel_violations += 1;
            }
            let row = SampleRow {
                experiment: "cancel_reap".to_string(),
                trial: 0,
                sample: s,
                concurrency: 1,
                payload_bytes: calls_at_cancel,
                outcome: if ok {
                    "ok".to_string()
                } else {
                    "fail".to_string()
                },
                duration_ns: elapsed,
                rss_bytes: 0,
                commit_seq: seq,
            };
            let _ = writeln!(samples_file, "{}", serde_json::to_string(&row).unwrap());
        }
        let _ = sup.shutdown();
        let _ = fs::remove_dir_all(&state_dir);
    }

    // ---------------------------------------------------------------------
    // Experiment 4: Bounded 8 active / 32 queued overload & process-tree RSS (PERF-003 / AC-025)
    // ---------------------------------------------------------------------
    let mut max_rss_bytes: u64 = 0;
    let mut rss_samples: Vec<u64> = Vec::new();
    let mut admitted_count = 0usize;
    let mut overloaded_count = 0usize;
    {
        let state_dir = std::env::temp_dir().join(format!("cbov-{}", std::process::id()));
        let long_cfg = bench_config(true);
        let sup = Supervisor::start(
            state_dir.clone(),
            None,
            long_cfg,
            Some(worker_exe.clone()),
            None,
        )
        .map_err(|e| e.to_string())?;
        let mut client = ControlClient::new(&state_dir, None);
        client
            .import_object("inp", b"rss", false)
            .map_err(|e| e.to_string())?;
        let m = client
            .import_module(&loop_wasm)
            .map_err(|e| e.to_string())?;
        let far = cairnrun::store::system_clock_ms() + 3_600_000;
        // Create 12 distinct subjects (each allows up to 4 queued -> 48 > 32 global cap)
        for s in 0..12 {
            client
                .call(
                    "grant.issue",
                    json!({
                        "grant_id": format!("g_s{}", s),
                        "subject": format!("subj_{}", s),
                        "objects": { "inp": ["read"] },
                        "expires_at_ms": far,
                        "max_calls": 1000,
                        "max_bytes": 1000000
                    }),
                )
                .map_err(|e| e.to_string())?;
        }

        let stop_rss = Arc::new(AtomicBool::new(false));
        let stop_rss_bg = Arc::clone(&stop_rss);
        let root_pid = std::process::id();
        let rss_thread = thread::spawn(move || {
            let mut vals = Vec::new();
            while !stop_rss_bg.load(Ordering::Relaxed) {
                vals.push(sample_process_tree_rss_bytes(root_pid));
                thread::sleep(Duration::from_millis(20));
            }
            vals
        });

        let mut submitted_ids = Vec::new();
        // Submit 48 long-running loops -> 8 active + 32 queued = 40 admitted, >= 8 rejected OVERLOADED!
        for i in 0..48 {
            let rid = format!("ov_{}", i);
            let gid = format!("g_s{}", i % 12);
            match client.call(
                "run.submit",
                json!({
                    "run_id": rid,
                    "module_digest": m.digest,
                    "input_object_id": "inp",
                    "grant_id": gid,
                    "limits": { "fuel": 50_000_000_000u64, "wall_timeout_ms": 3_000 },
                    "idempotency_key": rid
                }),
            ) {
                Ok(_) => {
                    admitted_count += 1;
                    submitted_ids.push(rid);
                }
                Err(e) if e.code == cairnrun::error::ErrorCode::Overloaded => {
                    overloaded_count += 1;
                }
                Err(_) => {}
            }
            // Brief yield after first 8 so dispatcher claims the 8 active worker slots
            if i == 7 {
                let t0 = Instant::now();
                while sup.counts().0 < 8 && t0.elapsed() < Duration::from_millis(400) {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }
        // Hold saturated state briefly to sample peak RSS across all 8 active worker processes + supervisor
        thread::sleep(Duration::from_millis(250));
        let (obs_active, obs_queued) = sup.counts();
        stop_rss.store(true, Ordering::Relaxed);
        if let Ok(vals) = rss_thread.join() {
            max_rss_bytes = vals.iter().copied().max().unwrap_or(0);
            rss_samples = vals;
        }
        // Cancel all submitted runs cleanly
        for rid in submitted_ids {
            let _ = client.call("run.cancel", json!({ "run_id": rid }));
        }
        let _ = sup.shutdown();
        let _ = fs::remove_dir_all(&state_dir);

        let row = SampleRow {
            experiment: "overload_rss".to_string(),
            trial: 0,
            sample: 0,
            concurrency: obs_active,
            payload_bytes: obs_queued,
            outcome: format!(
                "admitted={}_overloaded={}",
                admitted_count, overloaded_count
            ),
            duration_ns: 0,
            rss_bytes: max_rss_bytes,
            commit_seq: 0,
        };
        let _ = writeln!(samples_file, "{}", serde_json::to_string(&row).unwrap());
    }

    let warm_any_failed = warm_by_conc
        .values()
        .any(|v| v["aggregate"]["count_failed"].as_u64().unwrap_or(0) > 0);
    let all_ok = !warm_any_failed
        && broker_fail == 0
        && cancel_fail == 0
        && post_cancel_violations == 0
        && overloaded_count > 0;

    let summary = json!({
        "status": if all_ok { "PASS" } else { "FAIL" },
        "config_path": cfg_path.to_string_lossy(),
        "config_status": bcfg.status,
        "seed": bcfg.seed,
        "environment": read_host_environment(),
        "targets": {
            "warm_noop_p95_ms": 50.0,
            "cancel_reap_p95_ms": 250.0,
            "max_rss_gib": 2.0,
            "note": "Targets are evaluation targets, not host-independent guarantees."
        },
        "observed": {
            "warm_noop": warm_by_conc,
            "broker_rw_1kib_depth4": summarize_ms(&broker_ns, broker_fail),
            "cancel_reap": {
                "latency": summarize_ms(&cancel_ns, cancel_fail),
                "active_effects_observed_samples": active_effects_observed,
                "post_cancel_effect_violations": post_cancel_violations,
            },
            "overload_rss": {
                "admitted": admitted_count,
                "rejected_overloaded": overloaded_count,
                "rss_sample_count": rss_samples.len(),
                "peak_process_tree_rss_bytes": max_rss_bytes,
                "peak_process_tree_rss_mib": (max_rss_bytes as f64) / (1024.0 * 1024.0),
            }
        },
        "samples_path": out_dir.join("samples.jsonl").to_string_lossy(),
    });

    fs::write(
        out_dir.join("summary.json"),
        serde_json::to_vec_pretty(&summary).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    Ok(summary)
}
