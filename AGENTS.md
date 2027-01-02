# CairnRun contributor contract

Purpose: capability-scoped WebAssembly execution (`cairnrun_v1` ABI on Wasmtime) with durable local SQLite (`WAL` and `synchronous=FULL`) effect semantics, generation fencing, and tamper-evident offline replay. Use `crates/cairnrun/Cargo.toml` and `Cargo.lock` for current dependency pins.

Authoritative order: `spec/acceptance.json` and `PRD.md`; `ARCHITECTURE.md`; `THREAT_MODEL.md`; `API_SPEC.md`; `EVALUATION.md`; `DEPLOYMENT_AND_OPERATIONS.md`. Preserve locked acceptance behavior and `spec/locks.json`. Raise a documented specification exception rather than weakening tests.

Reference/tooling commands: `make bootstrap`, `make handoff-check`, `make reference-test`, `make reference-demo`, `make reference-mutation`, `make tooling-test`. Product commands: `make build`, `make fmt`, `make lint`, `make typecheck`, `make unit`, `make integration`, `make acceptance`, `make property`, `make fuzz`, `make mutation`, `make security`, `make benchmark-smoke`, `make benchmark`, `make demo`, `make clean-verify`, `make verify`, `make teardown`. Follow exact command definitions in `scripts/product_check.py`.

One writer per path. Keep schemas, lockfiles, and integration centralized. Source code must enforce bounded inputs, checked arithmetic, explicit error codes, and serialized SQLite writes. Tests must exercise real process/IPC/SQLite boundaries, failure paths, and targeted negative controls (`cairnrun-lab negative-controls`). Capture machine evidence via `scripts/evidence.py`; command PASS is never a substitute for assertion review or honest caveat disclosure. Synthetic fixtures only; no cloud purchases or secrets in commits.

Keep generated tools, caches, and logs under project-owned `.local/`; verify footprint with `scripts/disk_guard.py` and keep the explicit distinction between disk accounting and kernel-enforced quota/volume bounds. Publish only files allowlisted in `public-files.json` after `scripts/public_audit.py` and history/license audit. See `CONTRIBUTING.md`.
