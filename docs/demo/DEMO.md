# CairnRun demo

[Repository overview](../../README.md) · [Guest fixtures](../../examples/guests/README.md) · [API and ABI](../../API_SPEC.md)

A WebAssembly guest can read one synthetic repository inventory and write a summary. A second guest tries to read a canary outside its grant. This walkthrough follows both runs through the local Rust supervisor, Wasmtime workers, and SQLite broker.

## Run the demo

From the repository root, with the [quick-start prerequisites](../../README.md#quick-start) installed, run:

```sh
make demo
```

Open `.local/demo/report.html` for the static inspector, or read `.local/demo/demo_summary.json` for all four results. The demo uses seed `20261208` and three synthetic objects.

| Object | Demo role |
| --- | --- |
| `inventory` | Input the guest may read |
| `summary_out` | Output the guest may write |
| `canary_secret` | Canary outside the child grant |

## Read the results

| Checkpoint | Result |
| --- | --- |
| **Allowed read and emit** | `demo_allowed` reads the inventory and emits `triage:inventory_ok;seed=20261208;files=3`. The run succeeds with exit code `0`. |
| **Denied read** | `demo_forbidden` attempts to read the canary handle. CairnRun returns `DENIED` (guest exit code `-4`). |
| **Parent revocation** | CairnRun revokes `demo_root`. The next submission under the delegated grant returns `REVOKED`. |
| **Offline replay** | After the supervisor shuts down, replay reuses two recorded calls, produces the same journal head, and executes zero live effects. |

The [recorded demo output](../../verification/product/demo_summary.json) includes the engine fingerprint for that run. The demo writes a `.cairnrun-demo-marker` in its output directory to protect unrelated directories from accidental overwrite.

## Explore the inspector

The inspector renders a run’s transcript as static HTML with a restrictive Content Security Policy. It uses no JavaScript or remote assets. It escapes guest-supplied strings and encodes control characters before rendering. Object previews come from committed journal reads. For write-only objects, the inspector shows `[WRITE-ONLY / PREVIEW WITHHELD]`.

The [inspector implementation](../../crates/cairnrun/src/cli/inspector.rs) and [locked acceptance tests](../../crates/cairnrun/tests/acceptance_locked.rs) show how host-safe rendering, preview withholding, and replay integrity are verified.

## Walk through the same lifecycle manually

1. Start a local daemon with `cairnrun serve --data-dir .local/walkthrough`.
2. Import the input and output objects with `cairnrun object import`, then register a Wasm module with `cairnrun module import`.
3. Issue a root grant and a narrower child grant with `cairnrun grant issue`. Submit under the child grant with `cairnrun run submit`.
4. Revoke the parent with `cairnrun grant revoke`. A new submission under the child grant returns `REVOKED`.
5. Export a replayable bundle with `cairnrun run export` and save the returned journal head separately. Run `cairnrun verify-bundle --bundle ... --head ...` to check the archive against that retained head, then `cairnrun replay --bundle ... --head ...` to replay the run offline. Open the bundle’s `report.html` to inspect its transcript.

See the [API specification](../../API_SPEC.md) for command arguments and the [demo implementation](../../crates/cairnrun/src/cli/demo.rs) for the full sequence. `make reference-demo` exercises the separate [Python reference model](../../reference/README.md).
