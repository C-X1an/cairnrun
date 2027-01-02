# Python reference model

[Repository overview](../README.md) · [Rust and Wasmtime demo](../docs/demo/DEMO.md)

The standard-library Python model makes a subset of CairnRun’s capability and transaction semantics executable for trusted callers. It covers bounded delegation, ancestor quotas, revocation, ordinal identity, rollback and reply loss, child-process crash fixtures, generation checks, and transcript verification against a retained head.

## Run the reference checks

From the repository root:

```sh
make reference-test reference-mutation reference-demo
```

The generated HTML is labeled **REFERENCE MODEL**. The model uses SQLite DELETE journaling and model-specific JSON request hashes. Use the Rust product suite for evidence about Wasmtime execution, guest memory and imports, worker IPC, resource bounds, and SQLite WAL behavior.

See the [claims and evidence map](../CLAIMS_EVIDENCE.md) for the distinction between reference and product results.
