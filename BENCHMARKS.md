# Benchmarks

All product measurements below were produced by `make benchmark` (`cargo run --release --locked -p cairnrun-lab -- benchmark --config benchmarks/protocol.json --out .local/benchmarks`) against the post-`T-071` remediated Rust/Wasmtime binary (`run_id`: `20261209T030253-a4da2d2196bd`, curated machine-readable summary in `verification/product/benchmark_summary.json`).

> **Environment & Filesystem Caveat:** Measurements were collected on Linux x86_64 under WSL2 (`Linux 6.18.58.1-microsoft-standard-WSL2`, 13th Gen Intel Core i9-13900H, 20 logical CPUs, 15,843 MiB RAM) with state directories mounted inside a kernel-enforced 8 GB `tmpfs` mount namespace (`unshare -r -m`). Because `tmpfs` avoids physical SSD `fsync` latency, **these numbers do not represent bare-metal NVMe/SATA SSD durability latency** and are not host-independent guarantees. Re-run `make benchmark` on your target storage hardware before sizing production workloads.

## Runtime & Protocol Configuration
- **Profile:** `release` (Rust `1.100.1`, Cargo `--locked`)
- **Engine fingerprint:** `wasmtime-48.0.11|abi=cairnrun_v1|fuel=1|epoch=1|nan_canon=1|threads=0|mem64=0|multi_mem=0|comp=0|rsimd=0`
- **SQLite version:** `3.54.1` (bundled `rusqlite =0.43.0`, WAL mode, `synchronous=FULL`)
- **Seed:** `20261208`
- **Total measured samples:** `15,201` (`0` failed samples)

## Experiment 1 — Warm No-Op End-to-End Execution (`PERF-001` / `AC-023`)
Protocol: `200` unmeasured warmup runs per trial, `5` trials × `1,000` measured samples per concurrency level (`5,000` samples per concurrency level; full RPC submit -> fresh Wasmtime worker spawn -> execution -> SQLite commit -> status completion). Target: p95 `<= 50.0 ms`.

| Concurrency | OK / Failed | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Evaluation Target |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `c=1` | `5,000 / 0` | `5.77` | `13.47` | `11.79` | **`26.17`** | `33.98` | `46.52` | `<= 50.0 ms` (met on test host) |
| `c=4` | `5,000 / 0` | `8.84` | `16.34` | `15.96` | **`21.44`** | `25.56` | `67.23` | `<= 50.0 ms` (met on test host) |
| `c=8` | `5,000 / 0` | `9.14` | `31.79` | `31.43` | **`40.16`** | `45.25` | `65.96` | `<= 50.0 ms` (met on test host) |

Per-trial `c=8` p95 spread across the 5 trials: `39.31 ms`, `39.06 ms`, `39.33 ms`, `39.15 ms`, `43.57 ms`.

## Experiment 2 — Broker Read + Write Under 4-Level Lineage (`1 KiB` Payload)
Protocol: `100` measured runs reading `1 KiB` input and writing `1 KiB` mutable output under a 4-level delegated grant chain (full ancestor validation + atomic quota debit + hash-chained journal commit).

| Metric | OK / Failed | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `broker_rw_1kib_depth4` | `100 / 0` | `7.51` | `18.16` | `14.50` | `40.50` | `43.91` | `47.76` |

## Experiment 3 — Cancellation & Worker Reaping (`PERF-002` / `AC-024`)
Protocol: `100` measured runs executing an effect-issuing Wasm guest (`EFFECT_LOOP_WAT` continuously calling `cairnrun_v1.input_read`); supervisor waits until real committed effects are observed, sends `run.cancel`, and times until worker process-group reaping completes while verifying zero post-cancel effect commits. Target: p95 `<= 250.0 ms`, `0` post-cancel commits.

| Metric | OK / Failed | Active-Effect Samples | Post-Cancel Violations | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Evaluation Target |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `cancel_reap` | `100 / 0` | `100 / 100` | **`0`** | `3.56` | **`9.34`** | `10.28` | `11.78` | `<= 250.0 ms`, `0` violations (met on test host) |

## Experiment 4 — Bounded Overload & Process-Tree RSS (`PERF-003` / `AC-025`)
Protocol: `48` concurrent infinite-loop runs submitted across `12` subjects against the default `8` active workers / `32` queued runs ceiling while polling aggregate supervisor + worker process-tree RSS (`/proc/<pid>/status` `VmRSS`). Target: `<= 2.0 GiB` RSS and explicit `OVERLOADED` rejections.

| Admitted | Rejected (`OVERLOADED`) | RSS Samples | Peak Process-Tree RSS | Evaluation Target |
|---:|---:|---:|---:|---|
| `40` (`8` active + `32` queued) | `8` | `16` | **`104.05 MiB`** (`109,105,152` bytes) | `<= 2.0 GiB` (met on test host) |

## Smoke vs Full Protocol
- `make benchmark-smoke` (`benchmarks/smoke.json`, debug profile, `10` samples/experiment) runs inside `make verify` solely as a functional regression guard (`verification/product/benchmark_smoke_summary.json`) and is never used for performance claims.
- See `EVALUATION.md` for statistical methodology and target definitions.
