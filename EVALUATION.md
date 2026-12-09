# Evaluation and benchmark architecture

Every number below is a TARGET or a test design, not an observed product result. Benchmarking starts only after semantic/security acceptance passes. Preserve all samples, not only successful runs. Report failure counts separately and never drop failed samples silently.

| Experiment | Claim / workload | Repetitions / concurrency | Instrument and summary | Failure interpretation |
|---|---|---|---|---|
| Warm no-op | Supervisor+worker execution overhead, cached validated module | 100 warmups then 1000 runs x5 independent trials; c=1,4,8 | monotonic wall clock; p50/p95/p99 nearest-rank plus bootstrap CI over independent runs | Not a model inference or native-vs-Wasm speed claim |
| Cold path | Compile+instantiate+execute fixed small module | 100 trials, fresh process and explicit empty cache; c=1 | separate compile/spawn/execute/total durations | Disk cache and compile-cache state reported |
| Broker calls | Read/write 1KiB/64KiB/1MiB objects under lineage depth 1/4/8 | 1000 calls per workload x5; c=1,4,8 | calls/s, p95, quota violations, DB wait | Batched and unbatched results cannot be conflated |
| Revocation/cancel | Barrier-triggered revoke while effects are pending | 100 samples plus exhaustive selected orderings | commit sequence correctness; acknowledgement-to-reap p50/p95/p99 | Any post-ack new commit violates safety regardless of speed |
| Worker death | Terminate before transaction, before commit, after commit before reply | 100 seeded cases per boundary | object/result state, recovery time, duplicates | Unknown outcome must not become assumed success |
| Overload | 8 active /32 queued plus excess arrivals | 5-minute synthetic runs x5 | process-tree RSS every 20ms, admitted/rejected/finished counts, queue max | Rejecting overload is expected, not availability failure |
| Hostile guests | Unknown imports, memory growth, loops, ABI corruption, unauthorized handles | Fixed curated corpus + generated property/fuzz cases | rejection/trap/timeout counts; legitimate-control success | Corpus coverage, not universal attack-detection rate |
| Replay | Same transcript with live effects unavailable | 100 cases plus tampered controls | matching output hashes and zero effect-provider invocations | Fingerprint mismatch is correct refusal |

Environment record: CPU/model/core allocation, RAM, OS/kernel, Rust/Wasmtime/SQLite versions, governor/container/VM, storage filesystem, build profile, commit/diff hash, source artifact hashes and wall-clock timestamp. Reference target: 4 vCPU/8 GiB Linux local SSD. Do not compare different hardware as equivalent. Use one benchmark task at a time, no parallel compilation, disclose thermal/noisy-neighbor effects. No network needed for core after setup.

Raw paths: verification/raw/<run-id>.*, verification/benchmarks/<run-id>/samples.jsonl and summary.json. Fields: experiment, trial, sample, concurrency, payload_bytes, outcome, duration_ns, rss_bytes, commit_seq. Python standard library summary script computes percentiles from actual samples, never sample values invented by an agent. Plots are optional derived SVG/HTML; data table is primary. Full runs manual/scheduled, smoke in PR CI. A result smaller than clock resolution is not treated as zero-cost.

Baselines: direct embedded Wasmtime for execution overhead; broker-without-policy only as an explicitly insecure diagnostic baseline in disposable tests; SQLite direct transaction for persistence cost. Do not claim superiority over E2B/Firecracker/Spin from incomparable workload semantics. Wasmtime contributes engine isolation; the project measures the additional broker/state/lifecycle semantics.

Label scale explicitly: DESIGN CAPACITY = defaults above; TESTED CAPACITY = actually attempted workload; OBSERVED CAPACITY = achieved results with failures and environment; REAL USER/PRODUCTION SCALE = none unless independently supported.

## Layered verification
Unit and contract tests; real Wasm/worker integration; acceptance; generated properties; bounded fuzzing; targeted mutations; fault injection; performance; fresh-checkout reproduction. Independent oracle uses simple Python set arithmetic/SQLite transaction examples, not copied Rust control flow. A reference-model test cannot establish real Wasm containment.

Critical negative controls: remove ancestor check; bypass generation fence; split effect and result transaction; allow unknown import; omit pointer bound; replay via live effect provider; ignore global quota. Each runs correct PASS, intentionally wrong expected FAIL, restored PASS in an isolated worktree, with source diffs and exit codes captured. Never modify the locked criteria to make an implementation pass.

Independent verifier starts read-only and writes findings before integration fixes. Ask what can pass tests while still wrong, where mocks replace real boundaries, what claims exceed measurement and whether clean setup works. A second role in the same model is procedural separation, not truly independent trust; external reruns/CI provide stronger assurance.

Machine evidence is tamper-evident relative to trusted hashes, not impossible to fake. A writer controlling code, tests, runner and logs can forge them. Final release therefore links source-identified CI runs and requires reviewer-reproducible commands. Exit code zero alone does not prove an acceptance criterion: the evidence map must identify the actual test/assertion.
