# Trusted transactional reference - not a sandbox

This standard-library Python model makes selected capability/effect semantics executable before the Rust host exists. It covers bounded delegation, ancestor quotas, revocation, ordinal identity, local transaction rollback/reply loss, real child-process crash fixtures, generation checks and a retained-head transcript check. The model accepts trusted Python callers; it does not expose a hostile-input server.

It does NOT implement Wasmtime, guest import isolation, checked Wasm ABI memory, worker IPC, fuel/deadline limits, aggregate resource enforcement, production WAL behavior, full clock-rollback readiness or the complete admission scheduler. It uses SQLite DELETE journaling because the provided environment's SQLite3.46.1 must not be treated as validated current product WAL. Its internal JSON request hash is model-specific, not the product's specified length-prefixed wire identity. A reference pass supports only that subset.

Run `make reference-test reference-mutation reference-demo`. The HTML says REFERENCE MODEL. Original WAT examples are source fixtures pending actual compilation/execution. Do not substitute this code for the planned Rust implementation or convert these tests into runtime acceptance results.
