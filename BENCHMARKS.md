# Benchmarks

All product measurements below were produced by `cairnrun-lab benchmark --config benchmarks/protocol.json` (`--release`, Rust `1.100.1`, Cargo `--locked`, `wasmtime =48.0.11`, bundled SQLite `3.54.1` WAL + `synchronous=FULL`, seed `20261208`, `15,201` samples per run, `0` failed samples).

To separate pure runtime/IPC overhead from persistent WAL `fsync` durability latency, we measured the full 15,201-sample protocol on **both** a persistent `ext4` filesystem (`/dev/sdd` NVMe-backed VHDX under WSL2) and an 8 GB RAM-backed `tmpfs` mount namespace (`unshare -r -m`), and also executed `make benchmark` on GitHub's hosted `ubuntu-24.04` runner (`workflow_dispatch` run [`48282028521`](https://github.com/C-X1an/cairnrun/actions/runs/48282028521), `SUCCESS`).

> **Honest Scope & Hardware Note:** Evaluation targets (`warm_noop` p95 `<= 50 ms`, `cancel_reap` p95 `<= 250 ms`, peak RSS `<= 2.0 GiB`) are host-dependent targets, not universal guarantees. On persistent `ext4` with `synchronous=FULL`, `c=1` (`12.82 ms`), `c=4` (`28.54 ms`), `cancel_reap` (`6.39 ms`), and peak RSS (`103.71 MiB`) beat their targets, while **`c=8` p95 is `61.89 ms` (exceeding the `50 ms` target by `11.89 ms`)** due to serialized `fsync` WAL commit contention across 8 concurrent workers (compare `26.13 ms` at `c=8` on `tmpfs`). Re-measure on your target bare-metal storage hardware before sizing production capacity.

## Runtime & Host Configuration
- **Host:** 13th Gen Intel Core i9-13900H (20 logical CPUs), `15,843 MiB` RAM, `Linux 6.18.58.1-microsoft-standard-WSL2`
- **Engine fingerprint:** `wasmtime-48.0.11|abi=cairnrun_v1|fuel=1|epoch=1|nan_canon=1|threads=0|mem64=0|multi_mem=0|comp=0|rsimd=0`
- **SQLite version:** `3.54.1` (`WAL`, `synchronous=FULL`)
- **Curated machine-readable summaries:**
  - Persistent `ext4` (`/dev/sdd`, NVMe-backed): `verification/product/benchmark_ext4_summary.json`
  - Bounded 8 GB `tmpfs`: `verification/product/benchmark_summary.json` (`20261209T030253-a4da2d2196bd`)

## Experiment 1 — Warm No-Op End-to-End Execution (`PERF-001` / `AC-023`)
Protocol: `200` unmeasured warmup runs per trial, `5` trials × `1,000` measured samples per concurrency level (`5,000` samples per concurrency level; full RPC submit -> fresh Wasmtime worker spawn -> execution -> SQLite commit -> status completion). Target: p95 `<= 50.0 ms`.

### Persistent `ext4` (`/dev/sdd`, real `synchronous=FULL` `fsync`)
| Concurrency | OK / Failed | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Evaluation Target (`<= 50.0 ms`) |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| `c=1` | `5,000 / 0` | `6.28` | `9.26` | `8.82` | **`12.82`** | `16.41` | `55.13` | Met on test host |
| `c=4` | `5,000 / 0` | `7.62` | `20.77` | `19.80` | **`28.54`** | `38.13` | `126.78` | Met on test host |
| `c=8` | `5,000 / 0` | `10.27` | `45.17` | `43.45` | **`61.89`** | `75.76` | `117.65` | **Above `50 ms` target (`+11.89 ms`) under serialized `fsync` contention** |

Per-trial `ext4` `c=8` p95 across the 5 trials: `48.20 ms`, `58.06 ms`, `58.88 ms`, `63.98 ms`, `71.48 ms`.

### Bounded 8 GB `tmpfs` (RAM-backed, isolating runtime/IPC overhead without disk `fsync`)
| Concurrency | OK / Failed | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `c=1` (`20261209T030253`) | `5,000 / 0` | `5.77` | `13.47` | `11.79` | **`26.17`** | `33.98` | `46.52` |
| `c=4` (`20261209T030253`) | `5,000 / 0` | `8.84` | `16.34` | `15.96` | **`21.44`** | `25.56` | `67.23` |
| `c=8` (`20261209T030253`) | `5,000 / 0` | `9.14` | `31.79` | `31.43` | **`40.16`** | `45.25` | `65.96` |

*(An additional uncongested AC-power `tmpfs` check on `/tmp` measured `c=1` p95 `6.29 ms`, `c=4` p95 `12.02 ms`, `c=8` p95 `26.13 ms`, and `cancel_reap` p95 `2.07 ms`.)*

## Experiment 2 — Broker Read + Write Under 4-Level Lineage (`1 KiB` Payload)
Protocol: `100` measured runs reading `1 KiB` input and writing `1 KiB` mutable output under a 4-level delegated grant chain (full ancestor validation + atomic quota debit + hash-chained journal commit).

| Filesystem | OK / Failed | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Persistent `ext4` (`/dev/sdd`) | `100 / 0` | `11.27` | `15.50` | `15.36` | **`20.03`** | `21.51` | `23.84` |
| Bounded 8 GB `tmpfs` | `100 / 0` | `7.51` | `18.16` | `14.50` | `40.50` | `43.91` | `47.76` |

## Experiment 3 — Cancellation & Worker Reaping (`PERF-002` / `AC-024`)
Protocol: `100` measured runs executing an effect-issuing Wasm guest (`EFFECT_LOOP_WAT` continuously calling `cairnrun_v1.input_read`); supervisor waits until real committed effects are observed, sends `run.cancel`, and times until worker process-group reaping completes while verifying zero post-cancel effect commits. Target: p95 `<= 250.0 ms`, `0` post-cancel commits.

| Filesystem | OK / Failed | Active-Effect Samples | Post-Cancel Violations | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Evaluation Target |
|---|---:|---:|---:|---:|---:|---:|---:|---|
| Persistent `ext4` (`/dev/sdd`) | `100 / 0` | `100 / 100` | **`0`** | `4.03` | **`6.39`** | `7.06` | `7.53` | `<= 250.0 ms`, `0` violations (met) |
| Bounded 8 GB `tmpfs` | `100 / 0` | `100 / 100` | **`0`** | `3.56` | **`9.34`** | `10.28` | `11.78` | `<= 250.0 ms`, `0` violations (met) |

## Experiment 4 — Bounded Overload & Process-Tree RSS (`PERF-003` / `AC-025`)
Protocol: `48` concurrent infinite-loop runs submitted across `12` subjects against the default `8` active workers / `32` queued runs ceiling while polling aggregate supervisor + worker process-tree RSS (`/proc/<pid>/status` `VmRSS`). Target: `<= 2.0 GiB` RSS and explicit `OVERLOADED` rejections.

| Filesystem | Admitted | Rejected (`OVERLOADED`) | RSS Samples | Peak Process-Tree RSS | Evaluation Target |
|---|---:|---:|---:|---:|---|
| Persistent `ext4` (`/dev/sdd`) | `40` (`8` active + `32` queued) | `8` | `23` | **`103.71 MiB`** (`108,748,800` bytes) | `<= 2.0 GiB` (met) |
| Bounded 8 GB `tmpfs` | `40` (`8` active + `32` queued) | `8` | `16` | **`104.05 MiB`** (`109,105,152` bytes) | `<= 2.0 GiB` (met) |

## Smoke vs Full Protocol & Hosted CI
- `make benchmark-smoke` (`benchmarks/smoke.json`, debug profile, `10` samples/experiment) runs inside `make verify` solely as a functional regression guard (`verification/product/benchmark_smoke_summary.json`).
- Full `--release` `make benchmark` also ran end-to-end on GitHub Actions `ubuntu-24.04` via explicit `workflow_dispatch` (`48282028521`, `product-verification` job `148226834556`, `SUCCESS` in 12m 40s).
- See `EVALUATION.md` for statistical methodology and target definitions.
