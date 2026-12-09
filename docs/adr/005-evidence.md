# ADR 005-evidence: Evidence is observable, not unfalsifiable

Status: accepted design, implementation pending.

## Context and drivers
Need reviewers to inspect claims and detect test defects.

## Options
Handwritten PASS tables or CI badge alone.

## Decision
Machine runner, locked criteria, known-bad controls, clean checkout and independent review.

## Consequences
Extra verification work; reproducibility beats slogans.

## Risks
An administrator can edit code, logs and hash together.

## Removal test
Removing this choice without a replacement loses the property in the context; do not retain components whose removal changes no required behavior.

## Revisit when
Use external signed CI attestations for stronger provenance without claiming mathematical prevention of fabrication.
