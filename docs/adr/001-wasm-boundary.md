# ADR 001-wasm-boundary: Core Wasm without WASI

Status: accepted design, implementation pending.

## Context and drivers
Need bounded hostile plugin execution without ambient authority.

## Options
Native containers, microVMs, Extism, in-process trusted plugins.

## Decision
Wasmtime core Wasm; no WASI; worker process per run.

## Consequences
Narrow ABI limits tool compatibility, but makes effects enumerable.

## Risks
Engine escape and host API mistakes remain TCB risks.

## Removal test
Removing this choice without a replacement loses the property in the context; do not retain components whose removal changes no required behavior.

## Revisit when
If real users require arbitrary native toolchains, define a separate threat model and measured OS isolation backend.
