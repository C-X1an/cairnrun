# Contributing to CairnRun

[Repository overview](README.md) · [Architecture](ARCHITECTURE.md) · [Security policy](SECURITY.md)

The Rust runtime lives in [`crates/cairnrun`](crates/cairnrun), the Rust verification harness in [`crates/cairnrun-lab`](crates/cairnrun-lab), and the Python behavioral model in [`reference/`](reference/README.md). Start with the [product requirements](PRD.md), [threat model](THREAT_MODEL.md), [API specification](API_SPEC.md), and [locked acceptance criteria](ACCEPTANCE_SPEC.md) before changing behavior.

## Choose a verification gate

| Command | What it covers |
| --- | --- |
| `make handoff-check` | Spec locks, Python reference contracts, tooling tests, public allowlist, and disk accounting |
| `make verify` | Rust build, formatting, lint, typecheck, unit and integration tests, locked acceptance, properties, fuzzing, mutation, security, benchmark smoke, and demo |
| `make clean-verify` | Product verification from a clean `git archive HEAD` checkout |

The full product gates also require `cargo-audit` and `cargo-deny`. See the [quick-start prerequisites](README.md#quick-start) and [operations guide](DEPLOYMENT_AND_OPERATIONS.md) for the local environment. [GitHub Actions](https://github.com/C-X1an/cairnrun/actions/workflows/ci.yml) defines the hosted tool installation and verification sequence.

## Preserve the runtime contracts

- Add focused regression coverage for behavior changes and a targeted negative control for critical security or correctness invariants. Use the real Wasm, process, IPC, or SQLite boundary when the requirement depends on it.
- Preserve the [acceptance criteria](spec/acceptance.json), [spec locks](spec/locks.json), and [locked tests](crates/cairnrun/tests/acceptance_locked.rs). Document genuine specification errors before changing locked behavior.
- Keep dependencies minimal, maintained, permissively licensed, and pinned in [Cargo.lock](Cargo.lock). Run `cargo audit` and `cargo deny check` through the product security gate.
- Commit synthetic fixtures and reviewed public material only. Keep credentials, personal data, private planning, and generated `.local/` files outside Git.

For a public release, update [the export allowlist](public-files.json), run `make public-audit`, and review content, licenses, and history before publishing.
