# ADR 002-local-effects: Single SQLite effect boundary

Status: accepted design, implementation pending.

## Context and drivers
Need local effect and response atomicity, not magical exactly-once remote calls.

## Options
Flat files plus custom WAL, PostgreSQL, external object store.

## Decision
Store bounded objects, quota and journal in one transaction through one writer.

## Consequences
Simple crash semantics; limits object sizes and writer throughput.

## Risks
Disk-full, SQLite bugs and filesystem durability assumptions.

## Removal test
Removing this choice without a replacement loses the property in the context; do not retain components whose removal changes no required behavior.

## Revisit when
Measured writer contention or object-size requirements justify another store only with new atomicity semantics.
