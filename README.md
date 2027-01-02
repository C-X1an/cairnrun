<h1 align="center"><img src="docs/assets/cairnrun-banner.svg" alt="CairnRun" width="1200"></h1>

<p align="center"><strong>Run WebAssembly plugins with explicit permissions, durable local writes, and offline replay.</strong></p>

<p align="center">
  <a href="https://github.com/C-X1an/cairnrun/actions/workflows/ci.yml"><img src="https://github.com/C-X1an/cairnrun/actions/workflows/ci.yml/badge.svg?branch=main" alt="Verification on main"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-315b4f" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> · <a href="#how-it-works">How it works</a> · <a href="#verification-and-performance">Verification</a> · <a href="#documentation">Documentation</a>
</p>

CairnRun is a single-host WebAssembly tool runner for plugins that need access to specific local objects. A guest might read one repository inventory and write a summary. Its grant defines which objects it can use, which operations it can perform, and how much it can spend. Guests have no WASI, filesystem, or network access through the runtime.

> **Project status:** Experimental Linux runtime. The local owner, kernel, Wasmtime engine, and broker are trusted. See the [threat model](THREAT_MODEL.md) and [scope of verification](LIMITATIONS.md).

## Quick start

Use Linux x86_64 with [Rust 1.100.1](rust-toolchain.toml), a native C toolchain, Python 3.11+, Git, and Make. The first build needs access to the Rust toolchain and Cargo registries. The demo itself runs locally with synthetic data.

```sh
git clone https://github.com/C-X1an/cairnrun.git
cd cairnrun
make bootstrap
make demo
```

Open `.local/demo/report.html` in your browser to inspect the allowed run. The same demo exercises four outcomes.

| Step | What you’ll see |
| --- | --- |
| Allow | The guest reads `inventory` and writes a three-file summary to `summary_out`. |
| Deny | An attempted read of the synthetic canary returns `DENIED`. |
| Revoke | After the parent grant is revoked, a new child submission returns `REVOKED`. |
| Replay | Offline replay matches the recorded journal head and executes zero live effects. |

[Follow the demo walkthrough](docs/demo/DEMO.md) or [inspect the recorded output](verification/product/demo_summary.json).

## How it works

1. **The supervisor starts a Wasmtime worker for each run.** The guest uses the four-function [`cairnrun_v1` ABI](API_SPEC.md) and receives only run-local object handles.
2. **The broker checks authority at commit time.** It checks the grant lineage, shared ancestor quotas, run state, and generation before an effect can commit. Revocation and cancellation prevent new effects after acknowledgement.
3. **SQLite commits the effect, quota charges, and journal result together.** Recovery can reuse an identical recorded result under current authority without charging twice. An exported bundle supports effect-free offline replay with the matching engine configuration.

[Read the architecture](ARCHITECTURE.md) for the process model, transaction sequence, and recovery behavior.

## Verification and performance

[GitHub Actions](https://github.com/C-X1an/cairnrun/actions/workflows/ci.yml) runs the reference and tooling checks alongside the Rust product suite. The product suite includes locked acceptance tests, property checks, fuzzing, targeted negative controls, and the demo. Run `make handoff-check` for the reference and tooling gates, and see the [contributor guide](CONTRIBUTING.md) for `make verify` and clean-checkout reproduction.

In the recorded Wasmtime 48.0.11 release benchmark, warm no-op p95 on persistent ext4 was **12.82 ms** with one concurrent run, **28.54 ms** with four, and **61.89 ms** with eight. Eight concurrent runs exceeded the **50 ms** target on that host. The [benchmark report](BENCHMARKS.md) includes the storage comparison, full distributions, and measured configuration. See the [runtime manifest](crates/cairnrun/Cargo.toml) for current dependency pins.

## Documentation

| I want to… | Start here |
| --- | --- |
| Run a guest or explore the ABI | [Demo walkthrough](docs/demo/DEMO.md) · [WAT fixtures](examples/guests/README.md) · [API and ABI](API_SPEC.md) |
| Understand the runtime and its trust boundaries | [Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Limitations](LIMITATIONS.md) |
| Trace requirements to results | [Product requirements](PRD.md) · [Locked acceptance](ACCEPTANCE_SPEC.md) · [Claims and evidence](CLAIMS_EVIDENCE.md) |
| Deploy, back up, or restore a local installation | [Operations guide](DEPLOYMENT_AND_OPERATIONS.md) · [Linux service packaging](infra/README.md) |
| Contribute or report a vulnerability | [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) |

CairnRun is available under the [MIT License](LICENSE).
