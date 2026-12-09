# API, data and ABI contracts

## Local control protocol v1
Transport: Unix domain stream socket under owner-only data directory. Four-byte unsigned big-endian length followed by UTF-8 JSON, maximum 1,048,576 bytes. Reject duplicate JSON keys, invalid UTF-8 and unknown schema fields; close on oversized length without allocating payload. One request/response outstanding per client connection initially. No HTTP/REST, OAuth or remote TCP in core.

Request: `{"v":1,"id":"opaque-client-request","method":"run.submit","params":{...}}`.
Success: `{"v":1,"id":"...","ok":true,"result":{...}}`.
Failure: `{"v":1,"id":"...","ok":false,"error":{"code":"DENIED","message":"bounded diagnostic","retryable":false}}`.
Codes: INVALID, UNSUPPORTED_VERSION, NOT_FOUND, DENIED, EXPIRED, REVOKED, LIMIT, OVERLOADED, CONFLICT, REPLAY_MISMATCH, STALE_GENERATION, DEADLINE, STORAGE, INTERNAL. No raw SQL, private paths or secret values in messages. Retry only OVERLOADED (bounded backoff 50/100/200 ms) or an identical idempotent control request after transport loss; do not retry INVALID/DENIED/CONFLICT.

| Method | Required parameters | Result / semantics |
|---|---|---|
| object.register | owner-generated object_id, staged digest, decoded size, mutable boolean | digest, size; owner operation only; CLI `object import PATH` stages <=1 MiB without base64 framing |
| module.register | staged digest, size, ABI version | SHA-256 and validated imports; CLI `module import PATH` stages a <=16 MiB file before this wire request |
| grant.issue | subject, object operation map, expires_at_ms, max_calls, max_bytes, optional parent_id | grant_id; depth<=8; child is subset; owner-only |
| grant.revoke | grant_id | revocation transaction sequence; subtree effectively denied |
| run.submit | module_digest, input_object_id, grant_id, limits, idempotency_key | run_id, queued; key binds canonical request digest |
| run.status | run_id | state, generation, bounded summary; owner-only |
| run.cancel | run_id | committed cancellation sequence; idempotent terminal response |
| run.recover | run_id | new generation only for interrupted deterministic run, <=2 attempts |
| run.export | run_id, redaction_profile | sanitized immutable bundle path; owner-only export |
| health | none | ready + bounded queue/worker/storage summary, no secret paths |

Module and object streaming import are CLI/direct control-plane operations (16 MiB and 1 MiB respective caps): file copied/hashed locally under private staging, then `module.register` or `object.register` uses its hex digest and size. For objects the server copies verified bytes into its SQLite transaction before acknowledging registration; staged file removal follows commit. Duplicate object IDs with different bytes or mutability are CONFLICT. Server validates that staging file is owner-created, regular, no symlink, within staging root and matches digest; never accepts arbitrary server paths from guest/remote data. For a future remote client define a separate chunked upload protocol rather than violating the 1 MiB frame limit.

## Core Wasm ABI cairnrun_v1
Core Wasm module, one exported memory (max 64 MiB) and `run() -> i32`. Export return 0 means requested computation completed; nonzero means guest failure. Unknown imports rejected. Start function executes only after fuel, memory and deadline limits are installed. No WASI imports or inherited ambient environment. Pinned engine configuration disables threads/shared memory; NaN canonicalization enabled for reproducible floating results. Host functions validate signedness and checked range arithmetic, then copy request bytes once before sending to broker.

```text
cairnrun_v1.input_read(seq:i32, offset:i32, dst:i32, len:i32) -> i32
cairnrun_v1.object_read(seq:i32, handle:i32, offset:i32, dst:i32, len:i32) -> i32
cairnrun_v1.object_write(seq:i32, handle:i32, src:i32, len:i32) -> i32
cairnrun_v1.emit(seq:i32, src:i32, len:i32) -> i32
```

All calls use monotonically increasing nonnegative `seq` starting at 0. A duplicate prior seq with identical request identity returns the recorded result only after current authority checks; a different payload or skipped ordinal is CONFLICT. Run ID and generation come from the bound worker channel, never guest memory. Handle 0 is immutable run input; handles 1..N are explicit run-local object mappings. `object_write` replaces one bounded object blob; it cannot mutate arbitrary files. `emit` appends a bounded result event, not terminal output directly. Nonnegative return is byte count; negative return maps documented ABI error numbers 1..14 in the same error-code order above, except fatal protocol/runtime faults trap the guest. Reads past end return fewer bytes; invalid negative offsets are INVALID. Read payload and write payload count against max_bytes, every unseen successful call against max_calls; identical live replay charges neither again. Denied/invalid calls increment a separate capped invalid-request counter. Recovered previously committed responses do not imply permission after revocation.

## Worker IPC
Same 4-byte framing; supervisor constructs a fresh socketpair and binds its receiving endpoint to `(run_id,generation)`. Guest cannot choose either. Worker request contains call ordinal, operation, handle, offset/length and bounded copied bytes; no credential/capability string. Broker verifies active generation and checks grants independently of worker parsing. Result includes journal sequence and committed/replayed distinction. No worker-provided final result can supersede a cancelled/fenced state.

## Database and transaction model
Schema source: migrations/001_initial.sql. Primary keys enforce run+ordinal idempotency and subject+idempotency-key admission. Store SHA-256 argument digests over a deterministic length-prefixed encoding of operation, handle, offset and bytes; do not hash arbitrary JSON string order. Grant IDs and run IDs are owner-generated opaque identifiers, not authorization by themselves. Validate IDs as ASCII [A-Za-z0-9_-]{1,64}.

A grant chain is at most depth 8, acyclic and bound to one subject. Objects and operations must be subsets at every delegation; expiration cannot extend parent; child maxima cannot exceed parent maxima. Actual usage is charged atomically to every ancestor, so sibling grants share the root ceiling. Policy limits and quota usage use checked nonnegative integers. Expiry uses server UTC and monotonic runtime deadlines; detect material clock rollback relative to persisted last_seen_ms and become unready rather than extending authority. Existing grants are rechecked on recovery.

SQLite WAL + synchronous FULL + foreign_keys ON, local filesystem. Begin IMMEDIATE; validate live run and full authority lineage; compare/replay existing ordinal or validate next ordinal; check ancestor usage; mutate object/append event; update all usage; COMMIT; then reply. Failures roll back. Local object write/result atomicity is not arbitrary external exactly-once delivery.

## Configuration
TOML example in config/default.toml. Unknown keys rejected. Paths resolve relative to explicit data_root, never guest strings. Environment: CAIRNRUN_DATA_DIR, CAIRNRUN_SOCKET, CAIRNRUN_LOG_LEVEL (info default). No mandatory API key. Optional MCP/live provider settings belong to a separately documented adapter, with secrets in environment or OS secret storage and never logged. Protocol and database versions advance explicitly; migrations are checksummed and require backups.

## Data sources and retention
All core examples are generated from a committed deterministic seed and small original fixtures. No third-party private dataset, user resume or employer data. Default 7-day/256-run retention plus 1 GB state cap; active runs and unexported failures protected from automatic eviction. Benchmarks retain raw samples under an explicit evidence budget. Export includes redaction declaration and hashes of retained bytes; a redacted replay may be inspection-only if required payloads were removed.

### Explicit input/output authority
Handle 0 requires read authority for the exact immutable input object. Admission also binds an optional output object handle; `emit` requires write authority over that object and appends within its 1 MiB ceiling. Missing output mapping means DENIED, not an implicit log capability. `emit` content is never printed unescaped. All unseen successful input/read/write/emit calls consume lineage call and byte budgets. The model ABI uses the stable error order above; protocol errors need not reveal which ancestor denied access.
