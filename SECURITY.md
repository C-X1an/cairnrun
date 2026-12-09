# Security policy

CairnRun is an experimental, narrowly scoped Wasm execution reference. Read THREAT_MODEL.md and LIMITATIONS.md before running unfamiliar guests. Supported security fixes target the current development branch; no stable supported release has been established at handoff.

Report suspected vulnerabilities through the repository's private vulnerability-reporting feature when enabled. If private reporting is not enabled, open a minimal issue asking for a private channel without exploit details, credentials or sensitive artifacts. Do not include contact details taken from the owner's private resume. Maintainers should enable private reporting before a tagged release.

Do not test against third-party systems. Demonstrate issues with synthetic local objects. Runtime dependencies are security-critical: update supported patches, inspect advisories and rerun hostile-guest/ABI tests. A passing dependency scan is not an audit. No unsupported production security assurance is offered.
