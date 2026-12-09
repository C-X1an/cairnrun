# ADR 004-product-scope: One host and no LLM dependency

Status: accepted design, implementation pending.

## Context and drivers
Need highest marginal engineering proof, not distributed service count.

## Options
Kubernetes, Kafka, Redis, hosted model API.

## Decision
Bounded local scheduler, CLI and static report.

## Consequences
Local reproducibility and low cost; not multi-node HA.

## Risks
Single host availability and throughput ceiling.

## Removal test
Removing this choice without a replacement loses the property in the context; do not retain components whose removal changes no required behavior.

## Revisit when
Measured demand, not hypothetical scale, requires remote scheduling.
