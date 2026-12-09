# CairnRun - project charter

**Thesis:** run a small untrusted WebAssembly tool against explicitly granted objects, then show exactly which local effects were allowed, denied, committed or replayed.

**User:** an agent/tool developer or reviewer who wants an inspectable boundary between model-produced tool code and host state. **Job:** safely evaluate a small plugin's requested effects without granting it a shell, home directory, network or arbitrary credentials. 'Safely' here means the specific tested boundary in THREAT_MODEL.md, not protection against a compromised host/runtime.

**Useful first workflow:** analyze a deterministic synthetic repository inventory, read only its assigned files represented as objects, and create a local findings artifact. A malicious variant requests another object's contents, attempts an unknown import, loops, or exceeds its budget. The runtime should deny or stop those operations while retaining an intelligible record. The same workflow needs no LLM or API account.

**Core deliverable:** Rust supervisor/broker, Wasmtime child workers, SQLite effect journal, exact-object authority, quota inheritance, crash recovery, transcript replay, CLI, static inspector, and independent tests. **Optional only after core:** a local MCP adapter, hardened Linux worker launcher, remote idempotent-effect adapter, and hosted read-only evidence demo.

**Product success:** a reviewer can explain an allowed effect and a rejected attempt in two minutes; an engineer can reproduce revocation and crash-boundary tests in a clean environment. No user-count, production-availability or industry-leading-performance assertion is part of success.

**Non-goals:** arbitrary Python/native binaries, generic shell access, microVM implementation, cluster scheduler, multi-region state, consensus, full workflow language, prompt-injection detection, an LLM framework, custom crypto, general filesystem sharing, or an Internet-facing arbitrary-code playground.

**Learning value:** capability attenuation, host ABI validation, concurrent state transitions, durable side effects, resource limits and falsifiable verification. **Maturity:** experimental until release evidence exists. The handoff contains an initial executable reference model and guard tooling, not the completed Rust runtime.
