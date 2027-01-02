# Claims and evidence boundary

[Repository overview](README.md) · [Current verification workflow](https://github.com/C-X1an/cairnrun/actions/workflows/ci.yml) · [Benchmark report](BENCHMARKS.md)

This table records evidence from the original release, which used Wasmtime 48.0.11 and SQLite 3.54.1. The [runtime manifest](crates/cairnrun/Cargo.toml) and [lockfile](Cargo.lock) reflect subsequent dependency updates. Follow the current verification workflow above for checks on `main`.

| Claim | Recorded status | Evidence and scope |
|---|---|---|
| Transactional reference broker passes 15 specified tests | PASS, reference only | `verification/reference/checks.json`, `make handoff-check`, GitHub Actions `reference-and-tooling` (`148226835100`) |
| Three targeted reference defects are detected and restoration passes | PASS, reference only | `verification/reference/negative_controls.json`; not a whole-program mutation score |
| Ten evidence/export/disk/spec-tooling tests pass | PASS, tooling only | `verification/reference/checks.json`, `make handoff-check` |
| Real Wasmtime (`48.0.11`) execution, import allowlist, and ABI bounds enforcement | PASS, product runtime | `make verify` (`acceptance` 19/19, `security` 5/5, `fuzz` 2,000 seeds / 8,500 cases), GitHub Actions `product-verification` (`148216769414`, `148226834556`); pinned Wasmtime + trusted host owner assumptions apply |
| Runtime crash recovery, generation fencing, and atomic SQLite `3.54.1` WAL effects | PASS, product runtime | `acceptance_locked` (`ac003`, `ac005`, `ac006`, `ac007`, `ac016`, `ac017` real `PRAGMA query_only=ON`), `integration` 12/12, `property` 400-step oracle |
| Seven targeted product negative-control mutants killed in isolated copies | PASS, product negative controls | `verification/product/negative_controls.json` (`7/7` killed, `source_unchanged: true`); targeted controls, not whole-program mutation score |
| Dependency vulnerability & license compliance (`cargo audit`, `cargo deny`) | PASS, live & offline | `cargo audit` (0 vulnerabilities), `cargo deny check` (0 yanked crates on `serde 1.0.230`, 100% permissive OSI licenses across 130 packages) verified locally and on GitHub Actions |
| Offline execution without network access (`AC-019`) | PASS, `unshare -r -n` network namespace | Real `cairnrun demo` + 19/19 `acceptance_locked` inside isolated empty network namespace |
| Offline HTML inspector escaping, CSP, keyboard navigation & dark/light contrast (`AC-021`) | PASS, automated + real browser | `ac021_hostile_html_and_logs` plus live browser inspection of `cairnrun demo` `report.html` (caught and fixed dark-mode CSS cascade bug; verified readable contrast, Tab skip-link focus, `script-src 'none'`, 0 JS errors, 0 external requests, 0 canary leakage) |
| Runtime performance targets (`PERF-001`..`PERF-003`) | MEASURED on both persistent `ext4` and `tmpfs` (disclosed `c=8` `ext4` `fsync` caveat) | `BENCHMARKS.md`, `verification/product/benchmark_ext4_summary.json`, `verification/product/benchmark_summary.json` (15,201 samples each, 0 failures; persistent `ext4`: `c=1` p95 `12.82 ms`, `c=4` p95 `28.54 ms`, `c=8` p95 `61.89 ms` above `50 ms` target under serialized `fsync`, `cancel_reap` p95 `6.39 ms` with `0` violations, peak RSS `103.71 MiB`; plus `workflow_dispatch` CI `48282028521` PASS) |
| Clean committed checkout verification (`make clean-verify`) | PASS, fresh `git archive HEAD` reproduction | All 16 `make verify` commands passed from disposable `git archive HEAD` checkout (`verification/release/T-080-release-audit.md`) |
| Bounded `< 15 GB` local build/runtime footprint (`NFR-002`) | PASS inside 8 GB kernel `tmpfs` volume (`3.0 GiB` used); host-wide user quota caveat | `scripts/quota_proof.py` `ENOSPC` proof + `scripts/disk_guard.py`; CairnRun does not enforce global OS quotas outside its own mount |
| Independent read-only adversarial product review & remediation (`P07`) | PASS, findings recorded before fixes | `verification/reviews/T-070-findings.md` (27 findings) and `verification/reviews/T-071-remediation.md`; internal agent review, not an external third-party audit |
| Public GitHub release & hosted CI verification (`P08`) | PASS, live public repository & green CI | `https://github.com/C-X1an/cairnrun` (`push` run `48279153755` + `workflow_dispatch` full benchmark run `48282028521` both `SUCCESS`) |

Publicly retained evidence is synthetic-only and curated; private session/research material is never published here. Command hashes bind recorded artifacts to the exact source tree and host environment, and are not cryptographic proof against a malicious administrator. Re-run `make handoff-check`, `make verify`, and `make benchmark` directly to reproduce results on your own hardware.
