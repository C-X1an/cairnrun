# WebAssembly guest fixtures

[Run the demo](../../docs/demo/DEMO.md) · [Read the ABI](../../API_SPEC.md)

These original WAT modules exercise the `cairnrun_v1` ABI in the Rust integration, acceptance, and security suites.

| Fixture | Behavior |
| --- | --- |
| [`noop.wat`](noop.wat) | Returns `0` without a host call. |
| [`allowed-read.wat`](allowed-read.wat) | Reads handle `0` using `input_read`. |
| [`triage-allowed.wat`](triage-allowed.wat) | Reads handle `0` and emits a deterministic summary. |
| [`forbidden-handle.wat`](forbidden-handle.wat) | Attempts to read unauthorized handle `999`. |
| [`forbidden-import.wat`](forbidden-import.wat) | Attempts to import `wasi_snapshot_preview1.proc_exit`. Validation rejects it before execution. |
| [`out-of-bounds.wat`](out-of-bounds.wat) | Sends a linear-memory range outside the guest’s bounds. |
| [`loop.wat`](loop.wat) | Loops indefinitely under configured fuel and wall-deadline limits. |
| [`memory-grow.wat`](memory-grow.wat) | Attempts to exceed the configured linear-memory limit. |
| [`bad-ordinal.wat`](bad-ordinal.wat) | Skips to ordinal `5`, which returns `CONFLICT`. |
