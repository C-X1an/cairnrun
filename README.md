# CairnRun

**Explicit authority. Durable local effects. Inspectable failure.**

A capability-scoped WebAssembly tool runner implemented in Rust (`1.100.1`) with Wasmtime (`=48.0.11`) and bundled SQLite (`3.54.1` via `rusqlite =0.43.0`, WAL + `synchronous=FULL`). Each guest module runs inside an isolated worker process with zero WASI/ambient host access, communicating through the `cairnrun_v1` ABI (`input_read`, `object_read`, `object_write`, `emit`) so every local object mutation, ancestor quota charge, and hash-chained transcript entry commits atomically in SQLite.

> **Current status:** Rust/Wasmtime supervisor, broker, worker, CLI, offline replay/inspector, verification harness (`cairnrun-lab`), and reference model are implemented and verified under `make handoff-check`, `make verify`, `make benchmark`, and `make clean-verify`. Experimental local engineering runtime — no third-party security audit, hosted service, or production SLA is claimed.

[Quick start](#quick-start) | [Architecture](ARCHITECTURE.md) | [Threat model](THREAT_MODEL.md) | [Benchmarks](BENCHMARKS.md) | [Evidence](CLAIMS_EVIDENCE.md) | [Locked acceptance](ACCEPTANCE_SPEC.md)

## Why this exists
A prompt can ask a tool to behave. A runtime must enforce what the tool can actually do. CairnRun's contribution is the authority and local-effect state machine: attenuated grant lineages, aggregate ancestor quotas, post-acknowledgement revocation/cancellation ordering, generation fencing, crash-safe atomic effect replay, and tamper-evident offline inspection. Wasmtime supplies the WebAssembly execution engine; it is not reinvented here.

## Quick start
Linux x86_64 with Rust `1.100.1` (`rust-toolchain.toml`), Python 3.11+, Git, and Make; no external model, cloud account, or paid API.

```sh
make bootstrap
make handoff-check
make demo
make verify
```

`make demo` runs the real Rust/Wasmtime supervisor and worker processes against synthetic seed `20261208` fixtures: an authorized guest reads the permitted inventory and emits a summary, a forbidden-handle guest is denied (`DENIED` / `-4`), revoking the parent grant immediately blocks child runs (`REVOKED`), and offline replay reproduces the allowed run with `0` live effects. Open `.local/demo/report.html` for the zero-JavaScript, CSP-locked static inspector.

The executable Python reference model remains separately runnable (`make reference-test`, `make reference-demo`, `make reference-mutation`) as an independent behavioral contract, distinct from product `make verify`.

## Runtime architecture
```mermaid
flowchart LR
 Owner[Local owner CLI / RPC] --> S[Bounded supervisor]
 S --> W[Wasmtime 48.0.11 worker]
 W --> B[Serialized authority / effect broker]
 B --> D[(SQLite 3.54.1 WAL objects & journal)]
 D --> R[Offline replay & static HTML inspector]
```

| Boundary | Implemented guarantee | Important limit |
|---|---|---|
| Guest imports | Exact `cairnrun_v1` imports only (`wasm_relaxed_simd=false`, no WASI); module validation runs in a bounded subprocess | Not arbitrary native/Python execution |
| Delegation | Child rights, TTL, and quotas cannot exceed any ancestor (max depth 8) | Local owner and broker remain trusted |
| Revocation & cancel | Serialized SQLite commit bumps generation / deactivates grant; zero post-ack commits | Previously committed work cannot be undone |
| Recovery | Identical committed `(run_id, ordinal)` returns its stored journal result without double charge | Not universal exactly-once external APIs |
| Replay & inspection | SHA-256 hash chain over operation, object, status, argument digest, and response digest; verified for both `replayable` and `redacted` bundles | Hashes do not defeat a malicious local administrator |

## Verification & measurements
- **Product verification (`make verify`):** `build`, `fmt`, `clippy -D warnings`, `typecheck`, `unit` (7), `integration` (12), `acceptance` (19 locked tests for `AC-001`..`AC-021`), `property` (400-step independent mathematical oracle), `fuzz` (2,000 seeds / 8,500 cases), `mutation` (7/7 isolated product negative controls killed, source unchanged), `security` (`cargo audit`, `cargo deny check`, 5 security tests), `benchmark-smoke`, and `demo`.
- **Benchmarks (`make benchmark`, `--release`, 15,201 samples, 0 failures — see [BENCHMARKS.md](BENCHMARKS.md) for host & filesystem caveats):**
  - Persistent `ext4` (`/dev/sdd`, real `synchronous=FULL` `fsync`): warm no-op p95 `12.82 ms` (`c=1`), `28.54 ms` (`c=4`), `61.89 ms` (`c=8`, `+11.89 ms` above `50 ms` target under serialized WAL `fsync` contention); `cancel_reap` p95 `6.39 ms` (`100/100` active effects, `0` post-cancel violations); overload peak RSS `103.71 MiB`.
  - Bounded 8 GB `tmpfs` (isolating runtime/IPC overhead): warm no-op p95 `26.17 ms` (`c=1`), `21.44 ms` (`c=4`), `40.16 ms` (`c=8`); `cancel_reap` p95 `9.34 ms`; overload peak RSS `104.05 MiB`. Full `--release` `make benchmark` also passed on hosted GitHub Actions `ubuntu-24.04` (`workflow_dispatch` `48282028521`).
- **Independent review (`P07`):** Read-only adversarial audit findings (`verification/reviews/T-070-findings.md`) and full remediation log (`verification/reviews/T-071-remediation.md`).

## Explore the documentation
| Product and contracts | Engineering and operations |
|---|---|
| [PRD and requirements](PRD.md) | [Architecture and decisions](ARCHITECTURE.md) |
| [API, ABI and data](API_SPEC.md) | [Threat model](THREAT_MODEL.md) |
| [Demo workflow](docs/demo/DEMO.md) | [Dependency decisions](DEPENDENCY_DECISIONS.md) |
| [Acceptance criteria](ACCEPTANCE_SPEC.md) | [Deployment and recovery](DEPLOYMENT_AND_OPERATIONS.md) |
| [Benchmarks](BENCHMARKS.md) | [Claims and evidence](CLAIMS_EVIDENCE.md) |
| [Limitations](LIMITATIONS.md) | [Release audit](verification/release/T-080-release-audit.md) |

Original code is MIT-licensed. Experimental engineering runtime; see [LIMITATIONS.md](LIMITATIONS.md) for scope and threat-model assumptions.
