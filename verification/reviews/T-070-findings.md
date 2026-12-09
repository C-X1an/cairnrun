# P07 Independent Read-Only Adversarial Review Findings (`T-070` / `AC-028`)

- **Review date (UTC):** 2026-12-08
- **Reviewer mode:** Read-only independent adversarial security, architecture, test, and release review conducted **before** any `T-071` remediation edits.
- **Independent security reviewer conversation:** `6fed1502-549c-4e28-a52e-c624ada903eb` (read-only `security-reviewer`, zero files modified).
- **Spec/CI/release audit:** Read-only inspection of `.github/workflows/ci.yml`, `scripts/install_ci_tools.sh`, `scripts/public_audit.py`, `public-files.json`, `spec/acceptance.json`, and top-level docs (`README.md`, `BENCHMARKS.md`, `CLAIMS_EVIDENCE.md`, `LIMITATIONS.md`).
- **Totals:** 2 `CRITICAL`, 13 `HIGH`, 8 `MEDIUM`, 4 `LOW` genuine findings.

---

## CRITICAL

### [C-01] Transcript Integrity Verification Bypass in `verify_exported_bundle` (Skipped Hash-Chain Checks + Unenforced Manifest Membership)
- **Location:** `crates/cairnrun/src/replay/mod.rs:334-404`, `crates/cairnrun/src/authority/mod.rs:126-146`, `crates/cairnrun/tests/acceptance_locked.rs:1217-1259`
- **Root Cause:**
  1. `verify_exported_bundle` only recomputes `compute_event_hash` inside `if let Some(hex) = &entry.response_hex`. When `response_hex` is `None` (always true for `redacted` bundles, and trivial to strip from `replayable` bundles because `verify_exported_bundle` does not enforce `response_hex.is_some()` for `replayable`), hash-chain recomputation is skipped completely.
  2. `compute_event_hash` hashes raw `response_bytes` rather than `sha256(response_bytes)`, preventing redacted bundles from cryptographically verifying `event_hash`.
  3. `verify_exported_bundle` iterates only over keys present in `manifest.files_sha256`; it does not require `transcript.json`, `report.html` (or `module.wasm`/`input.bin` matching `module_digest`/`input_digest` for `replayable`), does not enforce `schema_version == 1`, and follows symlinks via `fs::read`.
- **Exploit / Failure Scenario:** An attacker with an exported bundle and separately retained `trusted_head` can drop `response_hex` (or take a `redacted` bundle), forge transcript entries/metadata while preserving `previous_hash`/`event_hash`, replace `report.html` and drop it from `manifest.files_sha256`, rehash `transcript.json` in `manifest.json`, and pass `cairnrun verify-bundle`. `ac015` missed this because it did not rehash `manifest.json` or test redacted tampering.
- **Recommended Fix:** Hash `sha256(response_bytes)` (and operation/object/status) inside `compute_event_hash`; unconditionally recompute `event_hash` for every entry; require `response_hex.is_some()` on `replayable`; enforce `schema_version == 1`; require required files in `manifest.files_sha256`; reject symlinks; expand `ac015` to test manifest-rehashed and redacted tampering.

### [C-02] Worker IPC Hex-Encoding Doubles Payloads Against 1 MiB Frame Cap, Breaking All >512 KiB Object Transfers & Triggering Unrecoverable Committed-Read Loops
- **Location:** `crates/cairnrun/src/worker/mod.rs:58-59, 454, 521-535`, `crates/cairnrun/src/supervisor/mod.rs:1020-1037`, `crates/cairnrun/src/protocol/messages.rs:302-335`, `crates/cairnrun/src/config.rs:8-9`
- **Root Cause:** Both `MAX_OBJECT_BYTES` and `MAX_FRAME_BYTES` are `1_048_576`, while internal worker<->broker IPC hex-encodes payloads inside JSON (doubling 1 MiB to 2 MiB + envelope).
- **Exploit / Failure Scenario:** `object_write`/`emit` > ~524 KiB fail with `LIMIT`. Worse, `input_read`/`object_read` > ~524 KiB commits the read and charges quota in SQLite, then fails `write_frame` on the broker reply, killing the worker and trapping `run.recover` in an unrecoverable loop.
- **Recommended Fix:** Use a dedicated bounded worker-IPC frame ceiling (`>= 2 * MAX_OBJECT_BYTES + 8192`) passed via `WorkerInit` while retaining the strict `cfg.frame_bytes <= 1 MiB` cap on the external owner control socket, and add a 1 MiB object read/write regression test.

---

## HIGH

### [H-01] `cairnrun serve` Has No `SIGINT`/`SIGTERM` Handler — Graceful Shutdown Never Executes
- **Location:** `crates/cairnrun/src/cli/mod.rs:105-110`, `infra/cairnrun.service:15-18`, `scripts/teardown.sh:13`
- **Root Cause:** Infinite `sleep(1s)` loop with no signal handler installed.
- **Exploit / Failure Scenario:** `SIGTERM`/`SIGINT` kills `cairnrun serve` abruptly without checkpointing WAL, removing `control.sock`/`cairnrun.pid`, or fencing/reaping child worker process groups.
- **Recommended Fix:** Install an async-signal-safe `libc::sigaction` handler for `SIGINT`/`SIGTERM` setting an `AtomicBool`, exit loop cleanly, unlink `cairnrun.pid`, and run `sup.shutdown()?`.

### [H-02] Control Socket Bind-Before-Chmod Window, Missing `SO_PEERCRED` Check, and Unchecked File Deletion on Startup
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:197-203, 224-227, 384-413`
- **Root Cause:** `UnixListener::bind` creates the socket before `chmod 0600`; `accept_loop` does not verify `SO_PEERCRED` UID; startup deletes any non-symlink file at `sock_path` instead of rejecting unexpected regular files.
- **Exploit / Failure Scenario:** Local user racing bind->chmod on a shared dir socket gains owner RPC access; pointing `--socket` at an existing regular file deletes it.
- **Recommended Fix:** Reject pre-existing non-socket paths at `sock_path`; verify socket parent dir or bind under private umask; enforce `SO_PEERCRED` (`cred.uid == current_uid()`) on every accepted control connection.

### [H-03] `handle_run_recover` Overload Rollback Calls `interrupt_run` on a `queued` Run, Permanently Orphaning It in `queued` State
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:756-772`, `crates/cairnrun/src/store/mod.rs:1436-1438, 1472-1534`
- **Root Cause:** `broker.recover_run` sets `state='queued'` before `st.try_enqueue`; on `Overloaded`, rollback calls `interrupt_run`, which rejects non-`'running'` rows, and the error is discarded.
- **Recommended Fix:** Pre-check / reserve scheduler queue capacity before committing `recover_run` (or provide a dedicated transactional `rollback_queued_recovery` in `Store`).

### [H-04] `handle_run_submit` Admission TOCTOU Poisons `idempotency_key` with a `cancelled` Run and Falsely Rejects Idempotent Retries
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:638-687`, `crates/cairnrun/src/store/mod.rs:793-810`
- **Root Cause:** Queue check precedes idempotency lookup, and dropping `sched` lock across `broker.submit_run` lets concurrent submissions commit then cancel on `Overloaded`, poisoning the idempotency key with a `cancelled` run.
- **Recommended Fix:** Look up existing `(subject, idempotency_key)` before rejecting on queue fullness, and reserve a scheduler queue slot atomically (RAII reservation) before committing a new run to SQLite.

### [H-05] PID Reuse Race Between `child.wait()` and `kill_worker_process_group(pid)`
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:335-353, 720-739, 1091-1120`
- **Root Cause:** `child.wait()` reaps the worker while its `pid` remains in `st.active`, and cancel/shutdown issue `kill(-pid, SIGKILL)` after releasing `sched` lock.
- **Recommended Fix:** Guard each active worker's PID in an `Arc<Mutex<Option<u32>>>`; take/clear PID under that lock before `child.wait()`, and only send `SIGKILL` while holding that lock so `kill` can never follow `wait`.

### [H-06] Write-Only / Unread / Cross-Run Plaintext Object Leak & Non-Atomic Snapshot in `export_run_bundle`
- **Location:** `crates/cairnrun/src/replay/mod.rs:149-156, 247-319`
- **Root Cause:** `report.html` reads live DB objects (`broker.get_object`) whenever `accessed_objects.contains(oid)` (leaking pre-existing unread bytes on write-only `emit` or later mutations), leaks live digest/size of unaccessed handles under `redacted`, reads across multiple transactions, and writes `bundle_dir` non-atomically.
- **Recommended Fix:** Derive previews solely from bytes actually read/written in the run's committed journal (or omit on write-only/redacted); withhold digest/size for unaccessed/redacted objects; snapshot export state in one SQLite read transaction; write bundle into a `0700` sibling temp dir (`0600` files) and atomically rename.

### [H-07] In-Supervisor Unbounded Wasmtime Compilation, Unbounded Offline Replay Resources, and Non-Deterministic Relaxed SIMD
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:553-555`, `crates/cairnrun/src/abi/mod.rs:22-30, 61-164`, `crates/cairnrun/src/replay/mod.rs:518-566`
- **Root Cause:** `handle_module_register` compiles untrusted 16 MiB Wasm in-process; `validate_and_compile_module` only checks exported tables; `replay_bundle_offline` does not clamp `memory_bytes`/`fuel_limit` and runs no epoch watchdog; `build_engine` does not disable `wasm_relaxed_simd(false)`.
- **Recommended Fix:** Run module validation/compilation in a bounded subprocess (`cairnrun __validate-module`) with wall deadline during `module.register`; disable `wasm_relaxed_simd(false)` in `build_engine()` and reflect it in `engine_fingerprint()`; clamp replay memory/fuel limits and spawn an epoch watchdog in `replay_bundle_offline`.

### [H-08] Unchecked `u64 -> i64` Casts (`fuel_consumed`, `offset`, `length`) + Discarded `complete_run` Errors Can Strand Runs in `running` State
- **Location:** `crates/cairnrun/src/store/mod.rs:1020-1035, 1257-1258, 1343`, `crates/cairnrun/src/supervisor/mod.rs:1051-1081`
- **Root Cause:** Unchecked `as i64` casts wrap negative on `> i64::MAX`; `execute_effect` does not check `length == payload.len() as u64` on writes/emits; `supervisor` discards `complete_run` errors while setting `terminal_recorded = true`.
- **Recommended Fix:** Validate via `i64::try_from` and check `length == payload.len() as u64`; only set `terminal_recorded = true` when `complete_run` returns `Ok(_)`.

### [H-09] v1 -> v2 Migration Does Not Backfill `run_metadata` or `call_details`
- **Location:** `migrations/002_runtime_metadata.sql:1-38`, `crates/cairnrun/src/store/mod.rs:919, 1053, 1543, 1633, 1725`, `crates/cairnrun/tests/integration.rs:33-57`
- **Root Cause:** Pre-existing v1 `runs` and `calls` have no matching rows in `run_metadata` / `call_details`, so `INNER JOIN` queries return `NOT_FOUND` / empty results.
- **Recommended Fix:** Backfill `run_metadata` and `call_details` for existing v1 rows inside `migrations/002_runtime_metadata.sql` and test v1->v2 migration with populated `grants`, `runs`, `handles`, and `calls`.

### [H-10] `cairnrun backup` Opens `state.db` Directly and Runs a Write Transaction During Live Operation
- **Location:** `crates/cairnrun/src/cli/mod.rs:294-302`, `crates/cairnrun/src/store/mod.rs:138-162, 194-222`
- **Root Cause:** `cairnrun backup` opens `state.db` read-write via `Store::open` without routing through the live broker or checking `cairnrun.lock`.
- **Recommended Fix:** Add a `backup.create` control RPC routed through `BrokerHandle::online_backup`, and fall back to a read-only offline backup (after verifying `cairnrun.lock` is unheld) when the daemon is stopped.

### [H-11] Multiple Validated `Config` Limits (`max_calls`, `max_effect_bytes`, `max_grant_depth`, `retention_*`, `state_bytes`, `object_bytes`) Are Unenforced in Production
- **Location:** `crates/cairnrun/src/config.rs:18-37, 121-134`, `crates/cairnrun/src/supervisor/mod.rs`, `crates/cairnrun/src/store/mod.rs`
- **Root Cause:** `cfg.max_calls`, `cfg.max_effect_bytes`, `cfg.max_grant_depth`, `cfg.object_bytes` (on writes), `cfg.state_bytes` (on mutations), and `enforce_retention` are not wired into runtime enforcement; `retention_days` lacks an upper bound.
- **Recommended Fix:** Enforce `cfg.max_calls`, `cfg.max_effect_bytes`, `cfg.max_grant_depth`, `cfg.object_bytes`, and `cfg.state_bytes` in `Store`/`Supervisor`; trigger `enforce_retention` on terminal completion; bound `retention_days <= 3650` with checked arithmetic.

### [H-12] `public-files.json` Omits All Rust Product Source, `Cargo.toml`/`Cargo.lock`, `002_runtime_metadata.sql`, and `infra/cairnrun.service`
- **Location:** `public-files.json:1-109`, `.github/dependabot.yml:1-7`
- **Root Cause:** Pre-implementation allowlist has not been updated to include the implemented Rust product; `.github/dependabot.yml` lacks `cargo`.
- **Recommended Fix:** Update `public-files.json` to include every reviewed public product file and add `cargo` ecosystem to `.github/dependabot.yml`.

### [H-13] GitHub Actions CI (`ci.yml` + `install_ci_tools.sh`) Readiness for Live `ubuntu-24.04` Execution
- **Location:** `.github/workflows/ci.yml:12-36`, `scripts/install_ci_tools.sh:1-17`
- **Root Cause:** `install_ci_tools.sh` installs `rustup toolchain install 1.100.1` into local `RUSTUP_HOME` and compiles `cargo-audit` / `cargo-deny` from source; additionally `product_check.py` `benchmark-smoke` did not build `cairnrun` binary before invoking `cairnrun-lab` standalone.
- **Recommended Fix:** Ensure `benchmark-smoke` builds workspace binaries first, verify `install_ci_tools.sh` sets default/active toolchain cleanly, and verify live GitHub Actions workflow execution upon `T-081` push.

---

## MEDIUM

### [M-01] Filesystem TOCTOU, Concurrent Temp-File Collisions, and Shared Content-Addressed Staging Deletion Race
- **Location:** `crates/cairnrun/src/worker/sys.rs:183-260`, `crates/cairnrun/src/supervisor/mod.rs:518-567`, `crates/cairnrun/src/store/backup.rs:13-37`
- **Recommended Fix:** Unique atomic counter in temp filenames opened with `create_new(true).mode(0o600)` + `O_NOFOLLOW`; open staged files with `O_NOFOLLOW | O_NONBLOCK` and validate `file.metadata()`; handle concurrent identical staging without clobbering/deleting in-flight siblings; harden `online_backup` destination creation (`0600`, no silent overwrite).

### [M-02] Unbounded Thread-Per-Connection & Slowloris DoS on Control Socket + Panicking `thread::spawn`
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:384-452, 827-830`, `crates/cairnrun/src/protocol/framing.rs:7-56`
- **Recommended Fix:** Bound concurrent control connections (e.g., max 64), use non-panicking `thread::Builder::new().spawn` with worker-slot rollback on spawn failure, enforce a cumulative frame read deadline in `read_frame`, and cap handles per run (<= 64) and objects per grant (<= 128).

### [M-03] Worker Process Hardening Gaps: Un-Drained `Stdio::piped()` Stderr, Unclosed Inherited FDs, and Pre-`fork` `CLOEXEC` Clearing
- **Location:** `crates/cairnrun/src/worker/sys.rs:41-99`
- **Recommended Fix:** Set worker stderr to `Stdio::null()`; clear `FD_CLOEXEC` on `child_ipc_fd` inside `pre_exec` and close all other FDs `>= 3`; verify `S_ISSOCK` and re-set `FD_CLOEXEC` in `adopt_worker_ipc_fd`.

### [M-04] Watchdog Timeout Kills Without Pre-Fencing Generation, Clean Shutdown Can Leave `inflight_spawns` in `running`, and IPC Frame Errors Misclassified as `interrupted`
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:303-360, 901-948, 972-976, 1097-1117`
- **Recommended Fix:** Commit `Deadline` failure (fencing generation) before/when watchdog kills worker; mark `inflight_spawns` aborted during `shutting_down` as `interrupted`; classify `read_frame` protocol/limit/deadline errors as terminal `failed` rather than recoverable `interrupted`.

### [M-05] `dir_bytes` Follows Symlinks (Loop DoS), `health` Ignores Post-Startup Clock Rollback, and Corrupt `last_seen_ms` Fails Open
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:486-496, 1133-1150`, `crates/cairnrun/src/store/mod.rs:200-253`
- **Recommended Fix:** Use `symlink_metadata` and skip symlinks in `dir_bytes`; evaluate current clock vs persisted `last_seen_ms` in `clock_ok()`; fail closed on unparseable `last_seen_ms`; use `saturating_add`.

### [M-06] Migration Checksum Deletion Silently Accepted on `Store::open` & Incomplete `restore_and_verify` Checks
- **Location:** `crates/cairnrun/src/store/migrations.rs:111-143`, `crates/cairnrun/src/store/backup.rs:87-203`
- **Recommended Fix:** Require `migration_N_sha256` to exist for applied versions `>= 2`; create `backups/` with `0700`; enforce `1 <= schema_version <= target_version`, empty `PRAGMA foreign_key_check`, and `expected_ord == runs.next_ordinal` in `restore_and_verify`.

### [M-07] Weak or Misleading Verification Tests, Negative Controls, Benchmark, and Build Script Gaps
- **Location:** `crates/cairnrun/tests/acceptance_locked.rs`, `crates/cairnrun-lab/src/{negative_controls,benchmark,fuzz}.rs`, `scripts/product_check.py`
- **Recommended Fix:** Test real SQLite `PRAGMA query_only = ON` / unwritable export failure in `ac017`; strengthen `ac007` (deterministic pre-`seq=1` kill, unconditional recovery assertion, revoked-recovery denial, attempt exhaustion, startup fencing) and `ac006` (barrier-controlled `run.cancel` race); mutate a real transaction atomicity invariant in `NC-06` and clean up `.local/nc-target`; use an effect-issuing guest in `benchmark.rs` Experiment 3 (`cancel_reap`); add `cargo build --locked --workspace` to `benchmark-smoke`; support offline cached advisory DBs in `product_check.py`; improve fuzz diversity in `fuzz.rs`.

### [M-08] Stale Pre-Implementation Documentation Across Public Markdown Files
- **Location:** `README.md`, `BENCHMARKS.md`, `CLAIMS_EVIDENCE.md`, `LIMITATIONS.md`, `docs/demo/DEMO.md`
- **Recommended Fix:** Update all public docs in `T-080` to accurately reflect the implemented Rust/Wasmtime product, actual measured results, host/environment caveats (`tmpfs` bounded volume vs physical SSD), and residual limits without overstatement.

---

## LOW

### [L-01] `handle_health` Ignores Unknown `params` Fields & Oversized `req.id` Echoed in Error Frame
- **Location:** `crates/cairnrun/src/supervisor/mod.rs:462-467`, `crates/cairnrun/src/protocol/messages.rs:8-14`
- **Recommended Fix:** Strictly validate empty `HealthParams {}` with `#[serde(deny_unknown_fields)]` and replace invalid oversized `req.id` with `"invalid"` in error replies.

### [L-02] Handles `>= 2^31` Accepted at `run.submit` but Unreachable via Signed `i32` Guest ABI
- **Location:** `crates/cairnrun/src/store/mod.rs:756-771`
- **Recommended Fix:** Reject handles `> i32::MAX as u32` in `Store::submit_run`.

### [L-03] Silent CLI Flag Parse Fallbacks, Unbounded CLI File Reads, and Destructive `cairnrun demo --output`
- **Location:** `crates/cairnrun/src/cli/mod.rs`, `crates/cairnrun/src/cli/demo.rs:57-60`
- **Recommended Fix:** Return `CairnError::invalid` on malformed numeric CLI flags; bound `object import` / `module import` reads with `.take(cap + 1)`; refuse `remove_dir_all` on non-empty directories lacking a `.cairnrun-demo-marker` unless `--force` is passed (still keeping `make demo` idempotent via marker).

### [L-04] Audit-Trail, Metrics, Offline-Replay Handling, and Packaging Polish
- **Location:** `crates/cairnrun/src/store/mod.rs`, `crates/cairnrun/src/lifecycle/mod.rs`, `crates/cairnrun/src/replay/mod.rs`, `infra/cairnrun.service`, `crates/cairnrun/Cargo.toml`
- **Recommended Fix:** Insert `'fail'` transition on `recover_run` attempt exhaustion; only count `runs_cancelled` on actual state transitions and track `runs_failed` on `start_queued_run`/`recover_run` failures; fail closed with `ReplayMismatch` on corrupt replay counts; harden `infra/cairnrun.service` (`PrivateNetwork=true`, `PrivateDevices=true`, `ProtectClock=true`, `CapabilityBoundingSet=`); remove duplicate `wat = "1"` from `crates/cairnrun/Cargo.toml`.
