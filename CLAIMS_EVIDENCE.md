# Claims and evidence boundary

| Claim | Current status | Evidence and scope |
|---|---|---|
| Transactional reference broker passes 15 specified tests | PASS, reference only | `verification/reference/checks.json` and linked raw outputs; includes child-process crash tests |
| Three targeted reference defects are detected and restoration passes | PASS, reference only | `verification/reference/negative_controls.json`; not a whole-program mutation score |
| Ten evidence/export/disk/spec-tooling tests pass | PASS, tooling only | `verification/reference/checks.json` and `make handoff-check` |
| Real Wasmtime (`48.0.11`) execution, import allowlist, and ABI bounds enforcement | PASS, product runtime | `make verify` (`acceptance` 19/19 `20261209T025356-6d66be5dec8d`, `security` 5/5 `20261209T025848-e462b62ebd6d`, `fuzz` 2,000 seeds `20261209T025403-6ddb5f4bf271`); pinned Wasmtime + trusted host owner assumptions apply |
| Runtime crash recovery, generation fencing, and atomic SQLite `3.54.1` WAL effects | PASS, product runtime | `acceptance_locked` (`ac003`, `ac005`, `ac006`, `ac007`, `ac016`, `ac017`), `integration` 12/12 (`20261209T025353-7b922a42cfbc`), `property` 400-step oracle (`20261209T025401-0c86d6c6d719`) |
| Seven targeted product negative-control mutants killed in isolated copies | PASS, product negative controls | `verification/product/negative_controls.json` (`20261209T025407-38b4aad40503`, `7/7` killed, `source_unchanged: true`); targeted controls, not whole-program mutation score |
| Dependency vulnerability & license compliance (`cargo audit`, `cargo deny`) | PASS, offline mirrored RustSec DB (`35cac1c5`) | `20261209T025846-d4a7f5ac1519` (0 vulnerabilities), `20261209T025846-58416637ff11` (130 packages, 100% permissive OSI licenses) |
| Offline execution without network access (`AC-019`) | PASS, `unshare -r -n` network namespace | Real `cairnrun demo` + 19/19 `acceptance_locked` inside isolated empty network namespace |
| Runtime performance targets (`PERF-001`..`PERF-003`) | PASS on WSL2 `tmpfs` test host (SSD caveat) | `BENCHMARKS.md` & `verification/product/benchmark_summary.json` (`20261209T030253-a4da2d2196bd`, 15,201 samples, 0 failures); `tmpfs` avoids physical SSD `fsync` latency |
| Clean committed checkout verification (`make clean-verify`) | PASS, fresh `git archive HEAD` reproduction | All 16 `make verify` commands passed from disposable `git archive HEAD` checkout (`20261209T032925-4724ab0ff601` .. `20261209T033644-330d105089a1`), recorded in `verification/release/T-080-release-audit.md` |
| Bounded `< 15 GB` local build/runtime footprint (`NFR-002`) | PASS inside 8 GB kernel `tmpfs` volume (`3.2 GiB` used); host-wide user quota caveat | `scripts/quota_proof.py` `ENOSPC` proof + `scripts/disk_guard.py`; CairnRun does not enforce global OS quotas outside its own mount |
| Independent read-only adversarial product review & remediation (`P07`) | PASS, findings recorded before fixes | `verification/reviews/T-070-findings.md` (27 findings) and `verification/reviews/T-071-remediation.md`; internal agent review, not an external third-party audit |
| Public GitHub release & hosted CI verification (`P08`) | Recorded upon `T-081` publication | See `verification/release/T-080-release-audit.md` and live GitHub Actions runs on `C-X1an/cairnrun` |

Publicly retained evidence is synthetic-only and curated; private session/research material is never published here. Command hashes bind recorded artifacts to the exact source tree and host environment, and are not cryptographic proof against a malicious administrator. Re-run `make handoff-check`, `make verify`, and `make benchmark` directly to reproduce results on your own hardware.
