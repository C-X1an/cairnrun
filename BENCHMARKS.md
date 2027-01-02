# Benchmarks

[Repository overview](README.md) · [Evaluation methodology](EVALUATION.md) · [Claims and evidence](CLAIMS_EVIDENCE.md)

## Results at a glance

![Warm no-op p95 on ext4 and tmpfs. At concurrency 8, ext4 took 61.89 ms and exceeded the 50 ms target. The tmpfs result was 40.16 ms. Full values follow in tables.](docs/assets/warm-noop-p95.svg)

On persistent ext4, warm no-op p95 met the 50 ms target at concurrency 1 and 4. At concurrency 8 it reached **61.89 ms**, 11.89 ms over target. Serialized WAL commits with `synchronous=FULL` contend on persistent storage under load. The RAM-backed run reached **40.16 ms** at concurrency 8. On both filesystems, cancellation p95 and peak memory stayed within their evaluation targets.

## Measured configuration

These are historical release measurements from `cairnrun-lab benchmark --config benchmarks/protocol.json` (`--release`, Cargo `--locked`). Each full run recorded **15,201 samples and zero failed samples**. See [Cargo.lock](Cargo.lock) for the current dependency versions.

- **Host:** 13th Gen Intel Core i9-13900H (20 logical CPUs), `15,843 MiB` RAM, `Linux 6.18.58.1-microsoft-standard-WSL2`
- **Runtime:** Rust `1.100.1`, Wasmtime `48.0.11`, `rusqlite 0.43.0`, bundled SQLite `3.54.1` (`WAL`, `synchronous=FULL`), seed `20261208`
- **Engine fingerprint:** `wasmtime-48.0.11|abi=cairnrun_v1|fuel=1|epoch=1|nan_canon=1|threads=0|mem64=0|multi_mem=0|comp=0|rsimd=0`
- **Storage and records:** [Persistent ext4](verification/product/benchmark_ext4_summary.json) on an NVMe-backed WSL2 VHDX (`/dev/sdd`) and a [bounded 8 GB tmpfs](verification/product/benchmark_summary.json) in a mount namespace (`unshare -r -m`, record `20261209T030253-a4da2d2196bd`)

The ext4 run includes persistent WAL flush costs. The tmpfs run removes physical disk latency. Use fresh measurements on your host for capacity planning.

## Experiment 1 — Warm No-Op End-to-End Execution (`PERF-001` / `AC-023`)
The [protocol](benchmarks/protocol.json) uses 100 unmeasured warmup runs per trial and five trials of 1,000 measured samples per concurrency level. Each sample covers RPC submission, a fresh Wasmtime worker, execution, SQLite commit, and status completion. The p95 target is 50.0 ms.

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

An additional uncongested AC-power `tmpfs` check on `/tmp` reported warm no-op p95 of `6.29 ms`, `12.02 ms`, and `26.13 ms` at concurrency 1, 4, and 8, with cancellation p95 of `2.07 ms`. The chart and table use the retained full tmpfs record linked above.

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

## Reproduce the measurements

Run `make benchmark` for the full release-profile protocol. The [historical GitHub Actions benchmark](https://github.com/C-X1an/cairnrun/actions/runs/48282028521) passed on `ubuntu-24.04` in the `product-verification` job on manual dispatch.

`make verify` runs the debug-profile [smoke protocol](benchmarks/smoke.json) as a functional gate. Its [recorded output](verification/product/benchmark_smoke_summary.json) is separate from the full benchmark. See [evaluation methodology](EVALUATION.md) for statistics and targets.
