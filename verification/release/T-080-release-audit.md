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
- `cargo audit` (offline mirrored `rustsec/advisory-db` commit `35cac1c5054654c38bccc4e77818412dd03f1f3d`, 1,629 advisories): `PASS` — **0 vulnerabilities, 0 warnings** (`20261209T025846-d4a7f5ac1519`).
- `cargo deny check` (`bans`, `licenses`, `sources`, `advisories`): `PASS` (`20261209T025846-58416637ff11`).
- `.github/dependabot.yml` configured for both `github-actions` and `cargo`.

## 3. Independent Review & Verification Closure (`P06`–`P07`)
- Read-only adversarial review findings recorded before any remediation in `verification/reviews/T-070-findings.md` (2 `CRITICAL`, 13 `HIGH`, 8 `MEDIUM`, 4 `LOW`).
- All findings remediated and mapped to regression tests in `verification/reviews/T-071-remediation.md`.
- Post-remediation `make verify` (16/16 commands): `PASS` (`20261209T025329-1d2c05b69afa` .. `20261209T025853-0413ee4c8e80`), `make teardown` (`stopped=0`).
- Post-remediation `make benchmark` (`--release`, `benchmarks/protocol.json`, 15,201 runs, 0 failures): `PASS` (`20261209T030253-a4da2d2196bd`, `verification/product/benchmark_summary.json`; WSL2 `tmpfs` caveat explicitly documented in `BENCHMARKS.md` and `LIMITATIONS.md`).
- Offline execution (`AC-019`, Linux `unshare -r -n` isolated empty network namespace): `PASS` (`cairnrun demo` + 19/19 `acceptance_locked`).
- Clean committed checkout reproduction (`make clean-verify`, extracting fresh `git archive HEAD` commit `5e0c51630249e70aaa422f69240f3356351f0702` into disposable checkout and running all 16 `make verify` commands offline): **`PASS`** (`build`: `20261209T032925-4724ab0ff601`, `fmt`: `20261209T033120-f812fd1f2b85`, `lint`: `20261209T033120-f725395c5772`, `typecheck`: `20261209T033220-d99d480bde51`, `unit`: `20261209T033224-3892848d556e`, `integration`: `20261209T033229-7c6b6e3f1f9b`, `acceptance`: `20261209T033232-656c4aeea3a9`, `property`: `20261209T033237-4035b080c880`, `fuzz`: `20261209T033239-4a63ef6e3409`, `mutation`: `20261209T033243-108bf0608e19`, `security`: `20261209T033638-64e43582fe5c` / `20261209T033638-58f4be8db669` / `20261209T033639-55755e1c825a`, `benchmark-smoke`: `20261209T033641-f10e2762230b` / `20261209T033641-a076e0602993`, `demo`: `20261209T033644-330d105089a1`).
- `make handoff-check` on 151-file allowlist: **`PASS`** (`spec-check`, `reference-contracts` `20261209T032919-e6109d3a0900`, `tooling-tests` `20261209T032920-8a03b23bcfd2`, `reference-mutation` 3/3 killed, `reference-demo`, `public-audit` 151 allowlisted files, `disk` PASS).

## 4. Storage Envelope & Quota Verification (`NFR-002`)
- Bounded execution volume: kernel-enforced 8 GB `tmpfs` mount namespace (`unshare -r -m`), verified with real `ENOSPC` allocation refusal (`scripts/quota_proof.py`).
- Observed peak volume usage after cleanup: `3.2 GiB / 7.5 GiB` (`43%`), keeping aggregate project-attributable footprint well under the `15,000,000,000`-byte ceiling.
- `scripts/disk_guard.py --allow-contained-symlinks --root . --reserve 3000000000`: `PASS`.

## 5. Residual Risks & Disclosures
- Published benchmarks reflect WSL2 Linux + `tmpfs` storage rather than physical SSD `fsync` latency.
- Worker process containment relies on pinned Wasmtime (`48.0.11`) and trusted local owner/kernel; it is not a replacement for kernel seccomp/VM isolation against native engine vulnerabilities.
- No production deployment, third-party security audit, external users, or SLA is claimed.
