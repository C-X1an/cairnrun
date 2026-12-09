# CairnRun technical architecture

## Context, processes and trust
The local owner uses a Rust CLI over a private Unix socket. A supervisor owns queue admission and worker lifetimes. A single broker writer serializes authority checks, state transitions and local effects into SQLite. Each run gets a new Wasmtime worker process, inherited IPC channel and fresh Store. No WASI module is linked. A guest sees run-local integer handles, not file paths, bearer credentials or arbitrary host calls.

```mermaid
flowchart LR
  Owner[Trusted local owner] --> CLI[CLI / optional local adapter]
  CLI --> S[Supervisor]
  S --> W[Per-run Wasmtime worker]
  W --> G[Untrusted Wasm guest]
  G -->|bounded host calls| W
  W -->|inherited run-bound channel| B[Authority and effect broker]
  B --> D[(Local SQLite journal + objects)]
  D --> E[Sanitized transcript export]
  E --> I[Offline inspector / replay]
```

```mermaid
flowchart TB
  subgraph trusted[Trusted host control plane]
    S[Supervisor: bounded queue and generations]
    B[Broker: single transaction owner]
    DB[(SQLite: grants / runs / objects / events)]
    S --> B --> DB
  end
  subgraph worker[Trusted runtime process; untrusted guest inside]
    R[Wasmtime + validated ABI]
    G[Guest linear memory]
    G --> R
  end
  S -->|spawn; bound channel| R
  R -->|length-framed request| B
  G -. no WASI / sockets / paths .-> X[No ambient host I/O]
```

The worker-process boundary isolates lifecycle/failure and supports resource accounting; it is NOT by itself OS protection against a native Wasmtime escape. The host OS, Wasmtime, Rust dependencies and broker are trusted. Optional Linux native-worker containment is a separate, explicitly tested profile. No guest can invoke a process or forge run identity through the supported ABI.

## Components and removal tests
| Component | Requirement | Simpler alternative | Decision | Removal loses |
|---|---|---|---|---|
| Wasmtime | FR-001/004, SEC-001 | Native subprocess with a blacklist | Reuse a maintained Wasm implementation | Language-level sandbox and fuel/linear-memory boundary |
| Custom narrow ABI/broker | FR-002/003 | Direct WASI preopens | Exact object authority, lineage accounting, transactional effects | The primary enforceable authority semantics |
| Child worker | FR-004, REL-001 | Execute inside supervisor | Isolate traps/lifecycle and enable external kill | Independent watchdog/worker-crash containment; not a native exploit boundary |
| SQLite writer | FR-005, REL-002 | JSONL and ad-hoc file updates | One DB owns effects, results and quotas atomically | Commit/result atomicity and recovery simplicity |
| Generation fencing | FR-006/007 | Kill process and assume no replies | Persist and check generation at commit | Defense against stale/in-flight worker work |
| Bounded scheduler | REL-003 | Unbounded threads/tasks | 8 active /32 queued, per-subject queues | Memory/backpressure bounds |
| Offline inspector | FR-009 | Logs only | Small generated static HTML | Reviewer-visible causal explanation; no app server required |
| Optional MCP | Integration only | CLI protocol | Thin adapter after core; cannot grant new authority | Agent interoperability, not core enforcement |

No PostgreSQL, Redis, Kafka, Kubernetes, remote queue, microVM layer, web frontend framework, custom database or custom crypto is justified for core.

## Effect sequence and concurrency
```mermaid
sequenceDiagram
  participant G as Guest
  participant W as Worker
  participant B as Broker writer
  participant D as SQLite
  G->>W: call(seq, handle, payload)
  W->>W: validate bounds; copy guest bytes once
  W->>B: run/generation bound by channel + bounded request
  B->>D: BEGIN IMMEDIATE
  B->>D: verify run, generation, lineage, expiry, ordinal
  alt identical committed ordinal and currently authorized
    B->>D: read original result; no new charge/effect
  else next unseen ordinal
    B->>D: check ancestor quotas; charge + mutate object + journal result
  end
  B->>D: COMMIT
  D-->>B: committed
  B-->>W: bounded result
  W-->>G: result or stable error
```

All live broker operations including revoke/cancel share one bounded writer queue. A transaction checks the full ancestor chain, not a cached bool. Revocation commits an inactive marker and returns only after COMMIT. Every effect committed later sees the new marker; a prior commit can reply afterward and is labelled already-committed, not a post-revocation effect. Cancellation changes run state and generation in a transaction, then terminates/reaps the worker. Stale replies cannot change terminal state. The deadline is independently enforced by the supervisor even if a host call blocks; broker waits have deadlines and bounded queue capacity.

Scheduling uses round-robin non-empty subject queues with FIFO per subject, maximum 4 queued per subject and 32 globally. At most 8 active workers. This bounds admission but is not a general fair-share CPU guarantee. Each worker has fuel, memory limits and a wall deadline. Denied requests are bounded separately (32 invalid requests terminate the run) so denial spam cannot bypass work limits.

## State, replay and consistency
```mermaid
stateDiagram-v2
  [*] --> queued
  queued --> running: acquire worker slot + generation
  queued --> cancelled: owner cancels
  running --> succeeded: final result persisted
  running --> failed: trap / limit / invalid ABI
  running --> cancelled: cancel transaction
  running --> interrupted: worker or supervisor dies
  interrupted --> queued: authorized recovery; attempts below 2
  interrupted --> failed: revoked / mismatch / attempts exhausted
  succeeded --> [*]
  failed --> [*]
  cancelled --> [*]
```

Startup takes a single-instance data-directory lock, runs forward-only checksummed migrations, verifies database integrity, marks previously running attempts interrupted and increments generations. The recovery command re-executes the SAME module/input/engine configuration from the beginning. Recorded successful host calls are replayed only if ordinal and argument digest match and current authority remains valid; unseen calls execute normally. Reads are journaled as bytes, avoiding mutable-input drift. Any divergent call fails REPLAY_MISMATCH. No CPU instruction pointer checkpoint is claimed.

Offline replay runs with an effect provider that can only read the exported immutable transcript, cannot open the live DB and cannot mutate anything outside its new output directory. All observable nondeterminism is excluded in the core ABI. Fuel determinism is claimed only for the same pinned engine/configuration and guest; different runtime versions may change costs. The output artifact and sequence must match, not wall-clock duration.

## Data flow and storage
```mermaid
flowchart LR
  A[Trusted import: module bytes] --> H[SHA-256 identity]
  H --> M[Immutable module file]
  O[Trusted object import] --> DB[(Objects + grants + runs)]
  DB --> B[Transactional effect broker]
  B --> J[Journaled argument digest + response bytes]
  J --> T[Sanitized transcript + manifest]
  T --> R[Effect-free replay]
```

Modules are copied from owner-supplied paths into a private digest-named directory using atomic rename after write/fsync; module ingestion is not a guest API. DB contains bounded object blobs, grants and event/result blobs. SQLite foreign keys are enabled, journal_mode=WAL, synchronous=FULL, busy_timeout=250ms. Use bundled supported SQLite and confirm actual runtime version. Checkpoint only outside active write transaction; monitor WAL growth. Never place the DB on NFS. Online backup API creates consistent backups; restoration is tested from exported backup, not by copying a live DB alone.

## Protocols, configuration and lifecycle
See API_SPEC.md for exact frames/ABI/schema. Local control socket directory mode 0700, socket 0600; peer identity is local OS identity, not a guest string. No core TCP listener. Worker receives only a sanitized environment (LANG=C, TZ=UTC and explicitly required runtime paths); no HOME tokens, SSH agent, cloud keys or Codex credentials. Work directories are private and disposable; only digest-addressed outputs survive. All public text escapes guest content. Metrics are bounded counters/histograms, no raw object IDs in metric labels.

Graceful shutdown stops admission, cancels queued runs, gives active work a bounded grace <=2s then fences/kills it, flushes committed evidence and closes DB. Migrations back up first and fail closed; do not hand-edit schema. A failed migration leaves server unready. CLI errors use stable codes and nonzero exit statuses. Compatibility version is protocol 1 and ABI cairnrun_v1; unknown versions fail explicitly.

## Deployment topology
```mermaid
flowchart TB
  subgraph host[Single Linux owner-controlled host]
    CLI[Local CLI]
    S[Supervisor / broker]
    W[Up to 8 worker processes]
    DB[(Local SSD state)]
    CLI --> S --> W
    S --> DB
  end
  DB --> EX[Sanitized static export]
  EX --> Pages[Optional read-only static showcase]
```

Hosted showcase serves only reviewed static exports. It never accepts arbitrary uploaded code. A real worker service requires an explicitly authorized dedicated Linux VM and separate operational review. One-host measurements are not distributed deployment evidence.
