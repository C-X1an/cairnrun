# ADR 003-replay: Re-execution with recorded host-call results

Status: accepted design, implementation pending.

## Context and drivers
Need explainable worker interruption recovery.

## Options
Native checkpoints, arbitrary workflow engine, retry whole effect.

## Decision
Replay from start with same engine/module/input identity, current authority checks, and fenced new generation.

## Consequences
No implicit rollback, nondeterminism limited, no arbitrary remote exactly-once.

## Risks
Replay mismatch and revocation across retries.

## Removal test
Removing this choice without a replacement loses the property in the context; do not retain components whose removal changes no required behavior.

## Revisit when
Need truly nondeterministic guest sources: record them as explicit authorized imports before supporting them.
