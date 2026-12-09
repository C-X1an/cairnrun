# Contributing

This repository contains both the Rust/Wasmtime CairnRun runtime (`crates/cairnrun`, `crates/cairnrun-lab`) and the independent Python reference model and verification tooling (`reference/`, `scripts/`, `tests/`). Read `PRD.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`, `API_SPEC.md`, and `ACCEPTANCE_SPEC.md` before modifying behavior.

Run `make handoff-check` for spec-lock integrity, reference contracts, tooling checks, public allowlist audit, and disk accounting. Run `make verify` for the full Rust/Wasmtime product suite (`build`, `fmt`, `lint`, `typecheck`, `unit`, `integration`, `acceptance`, `property`, `fuzz`, `mutation`, `security`, `benchmark-smoke`, `demo`), and `make clean-verify` to reproduce verification from a clean `git archive HEAD` checkout.

Preserve the separation between reference checks and product checks. Add focused regression tests for every behavior change and a negative control for security/correctness invariants. Never weaken or delete locked acceptance tests (`spec/acceptance.json`, `spec/locks.json`, `crates/cairnrun/tests/acceptance_locked.rs`) to obtain a passing check; document genuine specification errors separately before changing locked behavior.

Use minimal, maintained, permissive-licensed dependencies pinned in `Cargo.lock` (`cargo audit` and `cargo deny check` must pass). Never commit secrets, personal data, generated caches (`.local/`), or private planning material. Public releases must update `public-files.json` and pass `scripts/public_audit.py` plus content/license/history review.
