# CairnRun PRD

## Product requirements and user stories
A developer imports a Wasm module plus synthetic objects, grants only read/input and write/output authority, starts a bounded run, inspects outcomes, revokes authority, and replays an incident without producing additional effects. A reviewer needs one command that exposes the difference between a denial, a trap, a cancellation and a successful committed result. An operator needs recovery that never silently repeats an uncertain non-idempotent remote action.

| ID | Normative requirement |
|---|---|
| FR-001 | Load digest-addressed Wasm modules and deterministic input objects; reject unknown imports and precompiled native artifacts. |
| FR-002 | Issue run-bound grants and attenuated child grants over exact object IDs and read/write operations; no ambient host capabilities. |
| FR-003 | Broker every object access with lineage, expiry, generation, state and shared quota checks in the commit transaction. |
| FR-004 | Execute guests in separate worker processes with Wasmtime fuel, memory/table limits and supervisor deadlines. |
| FR-005 | Persist local effects, consumed quota and corresponding result records atomically; enforce (run_id, ordinal) identity. |
| FR-006 | Cancel runs and revoke a grant subtree; forbid new effect commits after the corresponding acknowledgement. |
| FR-007 | Recover interrupted deterministic runs by replaying committed call results and only executing unseen calls under current authority. |
| FR-008 | Replay a transcript offline without performing new effects; reject call, input or engine-fingerprint mismatch. |
| FR-009 | Provide useful CLI artifact-triage demo and escaped offline inspector from actual execution. |
| FR-010 | Expose bounded local Unix-socket control protocol v1, stable errors and versioned schemas. |
| SEC-001 | Guests have no filesystem, network, process, environment, clock or random imports; unknown imports fail closed. |
| SEC-002 | Authority cannot increase through delegation; ancestor revocation and aggregate budgets apply to descendants. |
| SEC-003 | Validate all guest pointers, lengths, signed integers, request frames and IPC sequencing before allocation or effect. |
| SEC-004 | No secret inheritance, public hostile upload endpoint or trusted PR execution; dependency and release scans required. |
| SEC-005 | Tampered or truncated transcripts are detected relative to a retained trusted manifest; no claim against root replacement. |
| REL-001 | Crash tests cover before transaction, before commit, after commit before reply, and stale worker generation. |
| REL-002 | Disk-full, log-write and database errors fail closed; successful acknowledgement follows durable commit. |
| REL-003 | Admission limits 8 active workers / 32 queued runs; bounded per-subject queue and no silent task drops. |
| NFR-001 | Linux x86_64 reference environment; macOS/Windows require Linux VM/WSL for system claims; offline demo after bootstrap. |
| NFR-002 | Project-attributable local storage stays below 15,000,000,000 bytes including tools, caches, worktrees and temporary exports. |
| NFR-003 | Structured logs exclude raw secrets and escape untrusted strings; inspector works keyboard-only with semantic HTML. |
| NFR-004 | Fresh-checkout build and all mandatory checks are reproducible; generated artifacts identify source/toolchain. |
| PERF-001 | TARGET: warm no-op execution p95 <= 50 ms at concurrency 1 on declared 4-vCPU/8-GiB Linux host; report actual hardware. |
| PERF-002 | TARGET: cancel/revoke acknowledgement to zero subsequent new local effect commits = zero violations; worker termination p95 <= 250 ms. |
| PERF-003 | TARGET: 8 active plus 32 queued tiny runs remain under 2 GiB aggregate resident memory; overload is explicitly rejected. |
| EVAL-001 | Every critical invariant has a negative control and an independent test; tests are not replaced by copied implementation logic. |
| EVAL-002 | Machine capture command, source, timestamps, exit code and output hashes; distinguish execution success from criterion evidence. |
| EVAL-003 | Independent read-only review precedes fixes; clean environment and final public release audit are required. |

## Invariants
No authority is inferred from a prompt, object name or guest-provided identity. Authority is the intersection of the active ancestor chain and run bindings. The same transaction checks authorization, reserves/charges lineage budgets, changes a local object and records the result. An effect commit linearizes at SQLite commit; revoke/cancel acknowledgements follow their commits. A previously committed effect is not undone by revocation. Duplicate ordinal plus different arguments is an error, not another effect. Offline replay never calls the live effect executor. Terminal run state cannot transition back to running except an explicit new recovery attempt for interrupted state with a new generation.

## Bounded scope and target defaults
Design capacity (not measured): 8 workers, 32 queued runs, 4 queued per subject; one worker per run. Default 2-second wall deadline, maximum 30 seconds; 10,000,000 fuel units; 64 MiB Wasm linear memory; one memory, bounded table at 10,000 entries; 16 MiB Wasm input size; 1 MiB IPC frame and per-object value; 128 effect calls and 4 MiB total logical read/write quota per run; maximum authority depth 8. Quota accounting includes replay policy defined in API_SPEC.md. Performance targets are not advertised results. Reference performance host: 4 vCPU, 8 GiB, local SSD, CPU model/kernel recorded; correctness tests do not require that host.

## Environment, reliability and scale
Linux x86_64 is the reference target; Linux arm64 is a later compatibility check. macOS and Windows may run pure policy/reference tests, but do not substantiate Linux worker containment. No Docker, PostgreSQL or model weights are required. SQLite lives on a local filesystem with documented fsync behavior, never NFS. Hardware power-loss guarantees remain dependent on filesystem/storage behavior. Crash tests validate process termination, not an exhaustive proof of power-loss correctness.

## Privacy, retention and usability
Synthetic demo data only; no resume, employer, private repository or contact material in product examples. Retain local run data for 7 days or 256 runs, whichever limit is reached first, under an overall 1 GB runtime-state cap; do not evict active runs or unexported critical failure evidence automatically. Owner explicitly exports a sanitized bundle. Logs default to IDs, lengths, statuses and hashes, not input contents. Local databases are not encrypted by the app: use OS access controls/full-disk encryption where required. The offline inspector uses semantic headings/tables, visible focus, no remote assets and no executable interpolation of guest text.

## Edge cases and failures
Reject missing objects, duplicate JSON keys, malformed or negative pointer ranges, unsupported ABI, unknown config fields, large tables/memories, recursive authority beyond depth 8, expired ancestors, duplicate operation IDs with changed payload, disk-full, DB busy after bounded wait, stale worker replies and deadline races. Explain queue rejection rather than dropping work. Pending or ambiguous external effects are UNKNOWN, never silently treated as success. If an optional dependency is unavailable, core behavior remains testable; required runtime checks remain NOT RUN/BLOCKED rather than green.

## Completion
All applicable locked acceptance criteria need genuine source-bound evidence. Targets missed require measured reporting and an explicit release decision, not changing the target. Optional hosted/MCP/hardened-worker modes cannot block independent core development, and cannot be called tested while blocked.
