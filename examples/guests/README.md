# Original guest fixtures

These are original WAT source fixtures for the `cairnrun_v1` ABI, compiled and executed against Wasmtime in the Rust integration, acceptance, and security suites.

- `noop.wat`: minimal valid guest returning 0.
- `allowed-read.wat`: valid guest reading handle 0 via `cairnrun_v1.input_read`.
- `triage-allowed.wat`: deterministic artifact-triage guest reading handle 0 and emitting summary bytes via `cairnrun_v1.emit`.
- `forbidden-handle.wat`: guest attempting to read an unmapped/unauthorized handle (`999`).
- `forbidden-import.wat`: hostile guest attempting to import `wasi_snapshot_preview1.proc_exit` (rejected before execution).
- `out-of-bounds.wat`: hostile guest passing an out-of-bounds `(dst=65530, len=16)` linear-memory range.
- `loop.wat`: infinite loop guest used only under configured Wasmtime fuel and supervisor wall-deadline limits.
- `memory-grow.wat`: guest attempting to grow linear memory beyond `StoreLimits` bounds.
- `bad-ordinal.wat`: guest skipping directly to ordinal `5` (rejected with `CONFLICT`).

No native binaries or serialized precompiled engine artifacts are supplied.
