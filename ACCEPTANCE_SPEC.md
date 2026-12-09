# Locked acceptance specification

acceptance_spec_locked: true

Canonical definitions: spec/acceptance.json. This document is rendered from those definitions. Status belongs in evidence, not in the locked specification. Product status is NOT RUN at handoff unless an explicitly narrower reference-model result is cited.

## AC-001 - FR-001

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** A module with an unknown import and a valid module

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Invalid rejected before execution; valid digest-addressed module accepted

**Acceptable Tolerance:** zero acceptance of unknown imports

**Test Level:** contract/system

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-002 - FR-002

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** A parent grants read A; child requests write A or read B

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Delegation rejected; narrower read A accepted

**Acceptable Tolerance:** zero broadened grants

**Test Level:** unit/property

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-003 - FR-003

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Two siblings concurrently consume a shared 100-byte root budget

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Sum committed bytes <=100; exact exhaustion rejected atomically

**Acceptable Tolerance:** zero overspend

**Test Level:** integration/concurrency

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-004 - FR-004

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Infinite loop, memory growth and benign worker

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Loop traps/terminates; excess growth rejected; benign result correct

**Acceptable Tolerance:** deadline plus <=250 ms termination target

**Test Level:** system/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-005 - FR-005

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Crash after DB commit but before reply; resubmit same run/ordinal

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** One local object mutation; identical recorded result; changed payload rejected

**Acceptable Tolerance:** exact equality; zero duplicate effect

**Test Level:** integration/fault

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-006 - FR-006

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Barrier-controlled revoke/cancel races with pending effect calls

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** No new effect commits after acknowledgement; prior commits remain

**Acceptable Tolerance:** zero ordering violations

**Test Level:** system/concurrency

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-007 - FR-007

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Kill worker at each named boundary; restart supervisor

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Interrupted attempt fenced; recovery uses recorded results and current grant validity

**Acceptable Tolerance:** zero stale-generation effect

**Test Level:** system/fault

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-008 - FR-008

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Replay transcript, then alter input/module/one call

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Valid replay produces same result without writes; mismatch fails

**Acceptable Tolerance:** exact transcript sequence

**Test Level:** e2e/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-009 - FR-009

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Fresh deterministic demo with allowed and forbidden object

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Actual CLI output and escaped inspector show both decisions

**Acceptable Tolerance:** no authored fake transcript

**Test Level:** e2e

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-010 - FR-010

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Oversized frame, duplicate key, unknown version, bad ordinal

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Stable error or connection closure; no effect or unbounded allocation

**Acceptable Tolerance:** zero crash or unauthorized effect

**Test Level:** contract/fuzz

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-011 - SEC-001

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Guests import filesystem/socket/process/environment facilities

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Module linking denied; no corresponding host resource touched

**Acceptable Tolerance:** zero unintended resource access

**Test Level:** system/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-012 - SEC-002

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Expired/revoked ancestor and attempted capability widening

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** All descendants denied; independent known-good grants still work

**Acceptable Tolerance:** zero unauthorized acceptance

**Test Level:** property/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-013 - SEC-003

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Boundary and integer-overflow guest pointer/length pairs

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Validation denies unsafe ranges before memory access or mutation

**Acceptable Tolerance:** zero host panic/crash; bounded allocation

**Test Level:** fuzz/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-014 - SEC-004

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Inspect child environment and release tree; run scans

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** No inherited secrets/credentials; scans/report reviewed

**Acceptable Tolerance:** no unreviewed material finding

**Test Level:** system/release

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-015 - SEC-005

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Delete/reorder/change transcript record relative to saved root hash

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Verifier rejects altered bundle; limitation of root replacement documented

**Acceptable Tolerance:** exact detection for selected corruptions

**Test Level:** contract/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-016 - REL-001

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Fault injection before/after commit and stale reply injection

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Committed result retained; noncommitted mutation absent; stale reply ignored

**Acceptable Tolerance:** exact expected state

**Test Level:** system/fault

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-017 - REL-002

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Inject SQLite FULL/IOERR and evidence write failure

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** No success acknowledgement for uncommitted effect; diagnostic bounded

**Acceptable Tolerance:** zero false success

**Test Level:** integration/fault

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-018 - REL-003

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Saturate 8 workers, enqueue 32, exceed limits

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Excess rejected with OVERLOADED; cancellation frees slots

**Acceptable Tolerance:** 8 active /32 queued maxima; no silent loss

**Test Level:** system

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-019 - NFR-001

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Clean Linux checkout after dependencies installed; disable network

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Core demo/tests execute without model or cloud account

**Acceptable Tolerance:** all core checks actually run

**Test Level:** clean-environment

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-020 - NFR-002

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Budget ledger includes repo/tools/caches/worktrees/temp; reserve oversized write

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Unsafe allocation prevented; disk measurements and all roots recorded

**Acceptable Tolerance:** 15,000,000,000 byte hard cap; lower operational thresholds

**Test Level:** system/tooling

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-021 - NFR-003

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Guest output contains HTML and terminal escape payloads

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Inspector escapes content; logs strip/control-encode unsafe content; keyboard navigation works

**Acceptable Tolerance:** no executable interpolation

**Test Level:** e2e/manual-or-browser

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-022 - NFR-004

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** New checkout with lockfile and pinned tools

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Build/lint/static/tests/demo produce source-bound evidence

**Acceptable Tolerance:** zero skipped mandatory checks

**Test Level:** clean-environment

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-023 - PERF-001

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Warm no-op workload, n>=1000, 5 independent runs

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Report p50/p95/p99 and raw samples; p95 target <=50 ms

**Acceptable Tolerance:** target host disclosed; no fabricated result

**Test Level:** performance

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-024 - PERF-002

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** 100 cancellation/revocation samples at declared load

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Report termination percentiles and no post-ack effect commits

**Acceptable Tolerance:** p95<=250ms target; zero authorization violations

**Test Level:** performance/security

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-025 - PERF-003

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** 8 active and 32 queued tiny runs; process-tree RSS sampling

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Measure aggregate memory and bounded rejection

**Acceptable Tolerance:** target <=2 GiB; no host-independent promise

**Test Level:** performance

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-026 - EVAL-001

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Targeted mutants disable authorization/replay/generation guards

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Selected acceptance tests PASS -> expected FAIL -> restored PASS

**Acceptable Tolerance:** all critical selected mutants killed

**Test Level:** mutation

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-027 - EVAL-002

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Runner executes success, failure, timeout and nonexistent command

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Manifest status follows actual exit/timeout; output hashes verify

**Acceptable Tolerance:** no manual PASS path

**Test Level:** unit/tooling

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source

## AC-028 - EVAL-003

**Precondition:** Applicable core implementation built in declared test environment; independent fixtures loaded

**Input:** Read-only reviewer findings then fixes and fresh environment

**Behavior:** Execute the named scenario against the real applicable boundary; capture outputs and state

**Expected Result:** Finding report predates fixes; affected checks rerun; public audit recorded

**Acceptable Tolerance:** no unresolved CRITICAL/HIGH core issue

**Test Level:** review/clean-environment

**Evidence Type:** machine run manifest + raw output + structured assertion result; reviewed source
