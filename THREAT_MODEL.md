# Threat model

Method: STRIDE-oriented threat enumeration plus explicit authority/resource invariants. This model is a design artifact, not proof of security.

Assets: host files and credentials; object confidentiality/integrity; effect journal; worker budget; owner availability; truthful public evidence. Actors: trusted owner, malicious guest author, hostile input/model output, untrusted dependency/PR, and an external observer of public exports. Trust zones: owner/control plane; worker runtime; guest memory; read-only exported evidence. Native runtime/host compromise and root are residual assumptions, not solved threats.

| ID | Threat | Preconditions | Impact | Likelihood | Mitigation | Residual risk | Test/evidence |
|---|---|---|---|---|---|---|---|
| T-001 | Malicious guest tries arbitrary host I/O | Guest has supplied Wasm | Host data exfiltration | high | No WASI; exact imports only; no network hostcall | Engine/host compromise outside boundary | Real module attempts and import rejection |
| T-002 | Confused deputy / forged run ID | Guest controls hostcall payload | Cross-run object access | high | Identity bound to inherited channel; handles mapped per run | Broker mapping bugs | Cross-run and reused-handle tests |
| T-003 | Authority widening / stale ancestor | Child delegation or revocation race | Unauthorized effects | high | Subset constraints, full lineage check in same transaction | Same-user owner can change authority intentionally | Concurrent ancestor revoke negative controls |
| T-004 | Quota race and overflow | Two sibling workers active | Unbounded work/resource consumption | high | Checked integer arithmetic; all ancestor charges atomically | Host scheduling delays | Concurrent aggregate-quota property tests |
| T-005 | ABI integer/pointer/length attacks | Untrusted linear memory and IPC | Host panic, corruption or huge allocation | high | Check signedness, addition and bounds before copy; cap frame | Runtime/dependency vulnerabilities | Boundary fuzzing + mutated bound checks |
| T-006 | Runaway CPU/memory/compiler input | Large or looping guest | Availability loss | high | Input cap; compilation worker limits; fuel + epoch + supervisor deadline | Fuel is not a universal wall-time bound; kernel scheduling | Real loop/growth/compile-resource tests |
| T-007 | Crash duplicate effect | Crash after commit before reply | Repeated mutation / misleading result | high | Local object effect and result in one transaction; ordinal binding | Remote non-idempotent effects excluded | Injected crash points and independent reference state |
| T-008 | Cancellation / generation race | In-flight stale worker request | Effects after stop acknowledgement | high | Transactional generation and state fences | Already committed work not undone | Barrier tests for all orderings |
| T-009 | Transcript forgery / truncation | Attacker can edit exported files | Misleading evidence | medium | Sequence hashes + retained root manifest + rerun | Root/agent controlling both log and verifier can forge all | Tamper controls; independent CI reproduction |
| T-010 | Prompt injection in tool input | Model or repo supplies hostile text | Tool asks for excess authority | high | Treat text as data; no authority from model instruction | Authorized tool can still produce wrong output | Hostile text plus actual authority-denial tests |
| T-011 | Dependency / compiled artifact compromise | Untrusted dependency/cache | Native code execution | medium | Pinned lockfile; audits; no guest serialized native cache; private compile cache | Unknown supply-chain compromise | SBOM/license/audit and artifact-loader rejection |
| T-012 | Secrets and CI exfiltration | PR modifies code or build steps | Account compromise | high | No live keys; read-only PR token; no pull_request_target checkout | Maintainer error or repository write compromise | Workflow review; release allowlist; scans |
| T-013 | Inspector XSS / terminal escapes | Guest controls names and output | Reviewer browser/terminal effects | medium | HTML escape all content; CSP no scripts; encode controls | Browser/terminal implementation issues | Known-bad payload tests and browser inspection |
| T-014 | Disk full / WAL growth / audit failure | Storage exhaustion or IOERR | Incorrect success or denial of service | medium | State quotas; fail-closed commit; bounded logs; reserve headroom | Physical device failures | FULL/IOERR fault injection and restart |
| T-015 | Hostile same-UID/native process | Local account compromised or runtime escape | DB and worker compromise | medium | Trusted-host assumption; optional isolated UID/Linux containment | Core does not defend against malicious owner/root | Document limit; optional OS profile tests separately |
| T-016 | Replay against changed dependencies | Different runtime or object state | False reproducibility claim | medium | Bind module/input/ABI/engine config; reject mismatch | Cross-version deterministic equivalence not promised | Mismatch corpus and effect-free replay assertions |


## Security claims permitted
Permitted after testing: 'Under the pinned Wasmtime/host assumptions, this guest ABI offers only explicitly granted object effects and enforces the tested limits.' Not permitted: 'unhackable', generic 'secure', 'zero trust', 'stops prompt injection', 'container-escape proof', 'exactly once across arbitrary APIs', 'production hardened'. No malicious guest should run on a machine containing valuable secrets during development. Test attacks only against disposable, authorized local fixtures.

## Optional modes
Linux native-worker containment and MCP authorization are distinct attack surfaces, not presumed solved by core tests. Do not expose the owner Unix socket through TCP. An MCP adapter must bind authenticated owner context to pre-issued grants; model/tool arguments cannot mint authority. Remote OAuth tokens must never be passed through as a substitute for audience validation. Core has no network destination or arbitrary URL API, so SSRF is absent from core rather than superficially filtered.
