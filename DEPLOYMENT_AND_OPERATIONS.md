# Deployment and operations

## Environments and lifecycle
Reference product platform: Linux x86_64, local SSD filesystem, unprivileged owner process. WSL2/Linux VM are acceptable for system claims only with a real Linux kernel and disclosed filesystem; macOS native behavior is a portability experiment, not the reference. Core requires no containers, cloud, API keys, domain or live model. No internet during a deterministic demo after dependencies are installed.

The repository provides both the Python reference model (`make reference-test`, `make reference-demo`, `make handoff-check`) and the Rust/Wasmtime product runtime (`make verify`, `make benchmark`, `make demo`, `make clean-verify`). Product verification runs exclusively against the Rust/Wasmtime binaries and never aliases the Python reference suite.

## Exact command interface
```sh
make bootstrap            # local tooling/guards, no billing or global installations
make handoff-check        # artifact consistency and reference/tooling checks
make reference-test
make reference-demo       # explicitly reference-model, not guest isolation proof
make build                # cargo build --locked after runtime implementation
make fmt                  # cargo fmt --all -- --check
make lint                 # cargo clippy --locked --all-targets -- -D warnings
make typecheck            # cargo check --locked --all-targets
make unit
make integration
make acceptance
make property
make fuzz
make mutation
make security
make benchmark
make demo
make clean-verify
make verify
make teardown             # stop only recorded project PIDs; never delete arbitrary user data
```
The command runner returns exit 77 for genuinely unavailable runtime stages, 1 for failed verification, 0 only for executed success. Consumers must not treat 77 as PASS. P00 implements the remaining Rust build targets while preserving names and required behavior; tests may not be replaced by trivial successful commands.

## Owner service
Daemon startup: validate config/limits -> acquire exclusive owner lock -> inspect filesystem permissions -> verify schema and engine/SQLite versions -> recover interrupted states -> open owner Unix socket -> mark ready. One process owns the database writer. Unix socket mode0600 and root dir0700; reject symlink roots and unexpected existing files. Health reports not-ready during migration, clock rollback, disk pressure or inconsistent state. No public network listener in core.

Graceful shutdown: stop admission, mark queued work explicitly, cancel or finish active work within five seconds, fence generations, close/kilI remaining child processes, flush DB, checkpoint safely, remove only owned socket and lock. Restart marks previously running work interrupted before it can be resumed. Never infer success from worker exit alone.

## Host deployment
Optional dedicated Linux host: copy a built signed/checksummed release, run under non-root `cairnrun` account with private state path and systemd. Service hardening is defense-in-depth, not a guest-escape guarantee. Network service is unnecessary; access by SSH and owner CLI. Hosted public showcase should serve only pre-generated sanitized HTML and source links, not accept arbitrary uploads. Infrastructure provisioning is a separate optional task and never a prerequisite for local proof.

## Observability
Structured bounded events: admission, queue wait, worker start/exit, grant issue/revoke, effect commit/replay, cancel, storage error, recovery. Metrics: active workers, queued runs, queue wait, rejected admissions, host-call latency, replay count, grant denial category, wall/fuel limits, storage use and build footprint. No guest payloads/keys in operational logs. Use run IDs as trace correlation, not auth. Export a small JSON metrics snapshot through owner CLI; no Prometheus/Grafana stack required.

Alert triggers are local nonzero status/warnings: any post-revocation effect, DB integrity error, missing generation match, disk remaining <3 GB, repeated worker crashes or unbounded queue. Performance thresholds are experimental targets, not production SLOs.

## State and migrations
Use SQLite online backup API, not copying just the main DB while WAL is live. Restore into a new private directory; verify schema checksum, object digests and journal chain, perform integrity check, then owner switches state directory. Changes are versioned forward migrations tested from each supported prior version. Never downgrade an incompatible DB in place. Rollback binary only with compatible schema or restored snapshot; record any lost runs. Hardware power-loss guarantees depend on OS/filesystem/fsync and are not proven by process-kill tests.

## Disk policy - decimal 15 GB maximum
Treat 15,000,000,000 bytes as the entire project-attributable local envelope, including source, tools, cache, outputs, temporary exports, worktrees, downloaded archives, Codex session artifacts and attributable VM/Docker growth. Defaults: toolchains 2.5 GB, registry 1.5, build outputs 5, tests/fuzz 1, evidence .75, source/docs .25, worktrees .5, reserve3.5 =15 GB. These are budgets, not observed sizes. No local model weights, no Kubernetes, no Docker by default; one toolchain, one target, debug=0, incremental=false, at most two build jobs.

A polling guard alone cannot guarantee a hard cap. Preferred: project-owned filesystem/project quota at 15 GB, or a size-limited dedicated volume whose backing and metadata are included in the cap. Probe support without sudo. If unavailable, retain a conservative 12 GB admission threshold, predict/reserve operation growth, serialize heavy writes and label strict enforcement BLOCKED (HA-003). Continue documents, pure tests and remote work; do not claim NFR-002 PASS without an enforceable limit. Never install tools globally to hide usage. Existing shared dependencies may be reused read-only; newly attributable growth must be counted.

Cleanup removes only explicitly registered reproducible project cache entries. Preserve source, lockfiles, user data, unique failing seeds and unexported evidence. No broad `docker system prune`, home cache purge or deletion outside owned roots. When storage prevents heavy local validation, use an already authorized remote environment or leave that task BLOCKED and complete light work.

## Failure recovery playbook
| Failure | Diagnose and repair | Continue safely |
|---|---|---|
| Dependency install | capture versions/platform/registry error; supported patch and exact lock; PD if compatibility changes | docs, reference tests, schemas |
| Flaky test | fixed seed, repeated complete samples, timing/scheduling trace; fix root cause | retain FAIL until diagnosed, never retry-to-green |
| External API | current error and retry-after; fixture contract clearly labeled | core has no API dependency |
| Migration | clean DB and upgrade path; rollback snapshot | never undocumented manual SQL |
| CI | compare runner/toolchain/filesystem, reproduce exact command | no checks disabled for badge |
| Noisy benchmark | warmup, full repeated distribution, CPU contention record | no cherry-picked best run |
| Merge conflict | orchestrator resolves, reruns affected tests | other owned branches proceed |
| Weak executor output | reject structural fault, escalate tier or narrow task | do not endlessly patch around broken design |
| Corrupted workspace | preserve diff/evidence, clean checkout from known commit | no destructive reset of unexplained user work |
| Credit/rate interruption | checkpoint task and working tree; on user resume probe anew and execute next task | never infer ongoing exhaustion from old logs; actual new errors handled with bounded retry |
