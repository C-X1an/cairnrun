# Technical sources

Primary technical sources consulted2026-12-08. See dependency/release checks for current runtime verification. Sources inform design; they do not prove this project implementation.

|ID|Primary source|Publication / event date|Supports|Confidence and limitations|
|---|---|---|---|---|
|S10|[Wasmtime security](https://docs.wasmtime.dev/security.html)|living documentation|Wasm imports and engine/host trust boundaries|primary maintained project documentation|
|S11|[Wasmtime stability and releases](https://docs.wasmtime.dev/stability-release.html)|living documentation|LTS policy, security support and supported-version strategy|primary project documentation|
|S12|[Wasmtime interruption](https://docs.wasmtime.dev/examples-interrupting-wasm.html)|living documentation|fuel/epoch mechanisms and constraints|primary project documentation|
|S13|[Wasmtime supported release pin](https://github.com/bytecodealliance/wasmtime/releases/tag/v48.0.11)|2026-12-04|supported LTS patch selection|upstream GitHub release API verified tag, non-prerelease and publication timestamp|
|S14|[SQLite WAL and WAL-reset fix](https://www.sqlite.org/wal.html)|fix 2026-03-13; living page|local filesystem constraint and vulnerable WAL versions through3.51.2|primary database documentation; >=3.51.3 or known fixed backport|
|S15|[SQLite atomic commit](https://www.sqlite.org/atomiccommit.html)|living documentation|local transaction durability and filesystem assumptions|primary database documentation|
|S16|[Extism plug-in concepts](https://extism.org/docs/concepts/plug-in/)|living documentation|adjacent Wasm plugin platform; not a novelty claim|primary project documentation|
|S17|[Spin manifest reference](https://spinframework.dev/v3/manifest-reference)|versioned v3 page|capability-oriented application manifest comparison|primary versioned docs; not claimed latest major|
|S18|[gVisor architecture](https://gvisor.dev/docs/architecture_guide/intro/)|living documentation|native/Linux compatibility and kernel-interface mediation alternative|primary project documentation|
|S19|[Firecracker](https://github.com/firecracker-microvm/firecracker)|living repository|microVM alternative and operational scope|primary OSS project|
|S20|[Temporal activities](https://docs.temporal.io/activities)|living documentation|durable orchestration and activity-effect semantics alternative|primary product documentation|
|S21|[Rust1.100.1](https://blog.rust-lang.org/2026/11/27/Rust-1.100.1/)|2026-11-27|supported toolchain pin|official language release|
|S22|[rusqlite0.43.0](https://github.com/rusqlite/rusqlite/releases/tag/v0.43.0)|2026-11-15|SQLite Rust binding current selected version|upstream release API verified; overrides stale docs.rs latest cache|
|S23|[GitHub Actions secure use](https://docs.github.com/en/actions/reference/security/secure-use)|living documentation|least token permissions, untrusted code and full-SHA pins|official vendor documentation|
|S24|[AWS Lightsail pricing](https://aws.amazon.com/lightsail/pricing/)|live quote retrieved2026-12-08|optional $24/4GB general-purpose and $84/8GB compute-optimized tiers|official current quote; region/tax/additional service caveats|
|S37|[MCP2026-07-28 release](https://blog.modelcontextprotocol.io/posts/2026-07-28/)|2026-07-28|current optional adapter protocol; avoid stale2025 assumptions|official protocol release|
|S38|[Buildbarn remote execution](https://github.com/buildbarn/bb-remote-execution)|living repository|credible hermetic-build runner-up and ecosystem baseline|primary OSS project|
|S39|[SLSA1.2](https://slsa.dev/spec/v1.2/)|approved version1.2|provenance comparison, not a SLSA conformance claim|primary specification|
|S40|[Landlock kernel documentation](https://docs.kernel.org/admin-guide/LSM/landlock.html)|living documentation|optional native-worker confinement, ABI/host constraints|primary kernel documentation|
|S41|[E2B sandbox documentation](https://e2b.dev/docs)|living documentation|agent sandbox competitor/adjacent service|first-party product documentation|
|S42|[Cilium visibility](https://docs.cilium.io/en/stable/observability/visibility/)|living documentation|network observability comparison and scope limits|primary project documentation|
|S43|[Wasmtime interruption advisory](https://github.com/bytecodealliance/wasmtime/security/advisories/GHSA-2hw9-mc66-jc2q)|2026-07-31|runtime limit implementation itself can contain defects|primary maintainer advisory; patched versions46.0.2/47.0.3 for that advisory|
|S44|[Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)|living documentation|debug/incremental footprint configuration|official language documentation|
|S45|[actions/checkout v6 tag](https://api.github.com/repos/actions/checkout/git/ref/tags/v6)|resolved2026-12-08|SHA d23441a48e516b6c34aea4fa41551a30e30af803|connected upstream GitHub API; tag resolves to commit|

## S47 - cargo-audit published crate and upstream manifest
Publisher: RustSec / published crate source. References: https://docs.rs/crate/cargo-audit/0.23.0 and https://github.com/rustsec/rustsec/blob/main/cargo-audit/Cargo.toml . Accessed2026-12-08. Published0.23.0 confirmed; upstream main currently0.24.0 does not establish a released version. Supports reproducible tool pin, not latest-release claim. Freshness risk high; confidence high for inspected metadata. Registry/upstream discrepancy explicitly retained.

## S48 - cargo-deny changelog
Publisher: Embark Studios. https://github.com/EmbarkStudios/cargo-deny/blob/main/CHANGELOG.md . Upstream entry0.22.3 dated2026-12-03, accessed2026-12-08. Supports scanner pin; verify actual registry resolution at setup. Source type: upstream maintainer changelog. Freshness risk high; confidence high for changelog, installation NOT RUN.
