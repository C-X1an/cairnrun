# Public Release Readiness Audit (`T-080` / `AC-014` / `AC-028`)

- **Audit date (UTC):** 2026-12-09
- **Product version:** CairnRun `0.1.0` (`Rust 1.100.1`, `wasmtime =48.0.11`, `rusqlite =0.43.0` / bundled SQLite `3.54.1`)
- **Engine fingerprint:** `wasmtime-48.0.11|abi=cairnrun_v1|fuel=1|epoch=1|nan_canon=1|threads=0|mem64=0|multi_mem=0|comp=0|rsimd=0`

## 1. Public Allowlist & Privacy Boundary Audit
- Export policy: strictly allowlist-driven via `public-files.json` and validated by `scripts/public_audit.py`.
- Zero files from `private/`, package root, prompts, routing tables, resume material, `.local/`, or raw session logs are listed in `public-files.json` or staged into the public Git repository.
- Automated credential/pattern scan (`scripts/public_audit.py`) and content grep across `crates/`, `docs/`, `scripts/`, `infra/`, `migrations/`, `examples/`, and `verification/` confirm zero API keys, tokens, private keys, or personal paths.
- Spec lock check (`python3 scripts/check_spec_integrity.py`): `PASS` (immutable `spec/locks.json`, `ACCEPTANCE_SPEC.md`, `spec/acceptance.json`, and `spec/requirements.json` unchanged).

## 2. Supply-Chain & License Audit
- Lockfile: `Cargo.lock` committed and enforced via `--locked` across all build, test, fuzz, negative-control, benchmark, and CI commands.
- Transitive crate inventory (`cargo metadata --locked`, 130 packages): 100% permissive OSI-approved licenses (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unicode-3.0`, `Zlib`, `BSL-1.0`, `CC0-1.0`, `CDLA-Permissive-2.0`); zero copyleft (GPL/AGPL/LGPL) or missing licenses.
- `cargo audit` (offline mirrored `rustsec/advisory-db` commit `35cac1c5054654c38bccc4e77818412dd03f1f3d` and live GitHub Actions RustSec DB): `PASS` — **0 vulnerabilities, 0 warnings**.
- `cargo deny check` (`bans`, `licenses`, `sources`, `advisories`; `serde`/`serde_core`/`serde_derive` updated `1.0.229 -> 1.0.230` after live CI caught upstream yank): `PASS` locally and on live GitHub Actions (`48279153755`, `48282028521`).
- `.github/dependabot.yml` configured for both `github-actions` and `cargo`.

## 3. Independent Review & Verification Closure (`P06`–`P07`)
- Read-only adversarial review findings recorded before any remediation in `verification/reviews/T-070-findings.md` (2 `CRITICAL`, 13 `HIGH`, 8 `MEDIUM`, 4 `LOW`).
- All findings remediated and mapped to regression tests in `verification/reviews/T-071-remediation.md`.
- Post-remediation `make verify` (16/16 commands): `PASS` (`20261209T025329-1d2c05b69afa` .. `20261209T025853-0413ee4c8e80`), `make teardown` (`stopped=0`).
- Post-remediation `make benchmark` (`--release`, `benchmarks/protocol.json`, 15,201 samples, 0 failures): measured on **both** persistent `ext4` (`verification/product/benchmark_ext4_summary.json`: `c=1` p95 `12.82 ms`, `c=4` p95 `28.54 ms`, `c=8` p95 `61.89 ms` reflecting real serialized `fsync` WAL contention, `cancel_reap` p95 `6.39 ms`, peak RSS `103.71 MiB`) and 8 GB `tmpfs` (`verification/product/benchmark_summary.json`, `20261209T030253-a4da2d2196bd`), plus hosted `ubuntu-24.04` `workflow_dispatch` CI (`48282028521`, `SUCCESS`).
- Live browser verification of `report.html` (`AC-021`): caught and fixed dark-mode CSS cascade contrast bug in `crates/cairnrun/src/cli/inspector.rs` with regression check in `ac021_hostile_html_and_logs`; re-verified crisp dark-mode contrast, Tab skip-link focus, `script-src 'none'`, 0 JS errors, 0 external requests, and 0 canary leakage.
- Offline execution (`AC-019`, Linux `unshare -r -n` isolated empty network namespace): `PASS` (`cairnrun demo` + 19/19 `acceptance_locked`).
- Clean committed checkout reproduction (`make clean-verify`, extracting fresh `git archive HEAD` commit `503c45aa6c5fbf0dd7a215d38cd1c7d731c2a80a` into a disposable checkout and running all 16 `make verify` commands offline, including the dark-mode contrast regression check and `serde 1.0.230`): **`PASS`** (`build`: `20261209T104834-f0c0ee39a2a7`, `fmt`: `20261209T104950-349139146f8f`, `lint`: `20261209T104950-2f1dd67ca6e7`, `typecheck`: `20261209T105025-9ff1b308a0cb`, `unit`: `20261209T105028-1f027de9a9c1`, `integration`: `20261209T105030-61f6cd723382`, `acceptance`: `20261209T105031-c4050c5ba8c4`, `property`: `20261209T105033-b7cdf9797112`, `fuzz`: `20261209T105035-4894a9d7f81a`, `mutation`: `20261209T105037-5cfcbc1cbe98`, `security`: `20261209T105317-8fde8c975ff4` / `20261209T105326-59c1913635f3` / `20261209T105328-a59fa0c53c05`, `benchmark-smoke`: `20261209T105329-cf9212d812be` / `20261209T105329-e80aa481d6e8`, `demo`: `20261209T105331-ece830b60133`).
- `make handoff-check` on 152-file allowlist: **`PASS`** (`spec-check`, `reference-contracts` `20261209T104818-76337e661997`, `tooling-tests` `20261209T104818-ebc73863f03a`, `reference-mutation` 3/3 killed, `reference-demo` `20261209T104820-ea8a31d0284a`, `public-audit` 152 allowlisted files, `disk` PASS at `3,701,366,825` bytes).

## 4. Storage Envelope & Quota Verification (`NFR-002`)
- Bounded execution volume: kernel-enforced 8 GB `tmpfs` mount namespace (`unshare -r -m`), verified with real `ENOSPC` allocation refusal (`scripts/quota_proof.py`).
- Observed peak volume usage after cleanup: `3.2 GiB / 7.5 GiB` (`43%`), keeping aggregate project-attributable footprint well under the `15,000,000,000`-byte ceiling.
- `scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000`: `PASS`.

## 5. Residual Risks & Disclosures
- Published local benchmarks reflect WSL2 Linux on both persistent `ext4` (`/dev/sdd` VHDX, where `c=8` p95 `61.89 ms` exceeds the `50 ms` target by `11.89 ms` under serialized `synchronous=FULL` `fsync` contention) and RAM-backed `tmpfs` (`c=8` p95 `40.16 ms`), rather than bare-metal physical SSD `fsync` latency.
- Worker process containment relies on pinned Wasmtime (`48.0.11`) and trusted local owner/kernel; it is not a replacement for kernel seccomp/VM isolation against native engine vulnerabilities.
- No production deployment, third-party security audit, external users, or SLA is claimed.
