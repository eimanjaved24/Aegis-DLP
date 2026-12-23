# Central Security Engine: Test Results

Scope: **Phase 1** only. Run on a Linux sandbox against the 2026-12-14 snapshot of the repository, Node 22, PGlite
(in-process PostgreSQL) with migrations 0001 to 0075 applied. Serial execution (`--test-concurrency=1`).

**These are synthetic fixtures against a local PostgreSQL emulation.** They are not Windows agent validation, not a
run against hosted Supabase, and not a test of the live Express ingestion routes (Phase 2).

## New tests (87, all passing)

| File | Tests | What it covers |
|---|---|---|
| `test/centralNormalizers.test.js` | 42 | ids (UUIDv5 reference vector), path hashing across spellings, one representative row for **each of the 13 source tables** (plus both phishing flavours), the attribution matrix (confirmed / inferred / device-level / unresolved, service accounts, per-source rules), timestamp fallback and rejection, unknown event types, rejected rows, a throwing mapper contained, network orientation and dropped values, privacy (poisoned rows in every source: no path/name/URL/masked value/document/printer/title in the output), cross-source key alignment, a 3,900-row fuzz (300 hostile rows per source table) that asserts "never throws and every emitted event validates" |
| `test/centralValidation.test.js` | 10 | every validation rule, unknown/forbidden fields, attribution consistency, bounds, "never throws" (including hostile getters and circular metadata) |
| `test/centralSchema.test.js` | 19 | migration is last, additive, idempotent, adds no trigger and alters nothing existing; **no drift** between application vocabularies and the table's CHECKs; every (table, module) pair accepted and a mismatch refused; the table refuses sensitive metadata keys, inconsistent attribution, raw paths as hashes, bad times, off-scale severity, oversized metadata; FK + cascade; `canonical_ingest_batch` idempotent / atomic / bounded; rejection ledger; retention; grants; RLS: `read_only` sees nothing, `auditor` reads, nobody writes, functions server-only |
| `test/centralIngest.test.js` | 16 | rows from **all 13 real tables** (built with the manager's own `toXRow` builders under the real constraints) normalised and stored: exactly one event per row, each pointing at a real source row of the same device; **source tables byte-identical before and after**; re-ingest and overlapping reads add nothing; no sensitive strings in the stored rows; attribution strength visible in the store; the exfiltration scenario's evidence lines up on canonical keys (same content hash across file monitor and browser, same path identity, browser destination = resolved network host, USB copy records its origin as a hash); rejection ledger with structured logs; **database outage throws, nothing half-written, retry stores each row once**; failure after the ledger write; 1,250 rows batched; empty batch; late-arriving events ordered by event time with lag preserved |

### Do the tests detect regressions? (mutation check)
Seven deliberate regressions were introduced one at a time; each made tests fail, then was reverted (87/87 restored):

| Regression | Tests failing |
|---|---|
| console user promoted to "confirmed" | 21 |
| raw source path leaked into metadata | 2 |
| `ON CONFLICT DO NOTHING` removed (no dedupe) | 7 |
| attribution-consistency CHECK weakened | 1 |
| path hash made case-sensitive | 2 |
| persistence errors swallowed | 3 |
| service account treated as a person | 1 |

Bugs the tests found in the new code while writing it: the validator could throw on a hostile `metadata` object
(fixed; it now contains the failure as a rejection); printer names were being carried although nothing needs them
(removed, data minimisation).

## Whole server suite
90 test files in 3 serial chunks: **1,717 tests, 1,716 passed, 1 failed**.

The one failure is a **pre-existing flaky test, not caused by this work**: `test/uebaDb.test.js`, suite
"data quality in the database path" (a different subtest fails on different runs: the cursor-advance test and the
`pre_ueba` test). Evidence: with migration 0075 removed it also fails intermittently (1 of 6 runs without 0075,
2 of 6 with it). The first subtest asserts a sync cursor id between two rows inserted at nearly the same instant,
and ties are broken by random UUIDs. It was left unmodified (outside this module).

## Not verified
* Behaviour on hosted Supabase (not applied).
* The live ingestion routes (nothing calls the engine yet).
* Real agent data, real Windows behaviour.
* Performance at volume (only a 1,250-row batch run was exercised, functionally, not timed as a benchmark).
* `admin` / `super_admin` read access under MFA (aal2): asserted from the policy text only; the test harness's
  auth stub cannot produce an aal2 session.

## Phase 2 run (2026-12-17, Linux, PGlite, synthetic data)
* Central tests: 109 passed, 0 failed (includes a POST to each of the 13 live agent routes, outage/retry, late row,
  poison row, replay, permissions, 0076 upgrade).
* Full server suite, run in parts: 1,739 passed, 0 failed.
* Not run: hosted Supabase, real Windows agent, load test.

## Phase 3 run (2026-12-17, Linux, PGlite, synthetic data)
* Central tests: 116 passed, 0 failed.
* Full server suite, run in parts: 1,746 passed, 0 failed.
* Not run: enrichment on a Supabase project.

## Phase 4 run (2026-12-17, Linux, PGlite, synthetic data)
* Central tests: 137 passed, 0 failed.
* Full server suite, run in parts: 1,767 passed, 0 failed.
* Not run: classification on a Supabase project.

## Phase 5 run (2026-12-17, Linux, PGlite, synthetic data)
* Central tests: 175 passed, 0 failed (38 for correlation: every rule, scoring and identity caps, configuration, the USB / sensitive file /
  copy / upload / network scenario, idempotent re-run, late events, expiry, pruning, merging, permissions).
* Full server suite, run in parts: 1,805 passed. One timing-sensitive UEBA test (`events that reached the source before the sync was first
  enabled...`) failed once under parallel load and passed on rerun and twice alone; no UEBA code changed.
* Not run: correlation on a Supabase project, real USB/browser/network data, load test.

## Phase 6 run (2026-12-19, Linux, PGlite, synthetic data)
* Central tests: 193 passed, 0 failed (17 for incidents: policy, one incident per scenario, idempotent re-run, alert shape, update without
  notification, escalation once per level, reopen and dismissal, weak groups, skipped groups, stale and repeated decisions, untouched triggers and
  sources, permissions, the 0080 data correction).
* Full server suite, run in parts: 1,823 passed, 0 failed.
* Not run: a Supabase project, the real notifier or Alert Center, real USB/browser/network data.

## Phase 7 run (2026-12-19, Linux, PGlite, synthetic data)
* Central tests: 205 passed, 0 failed (12 for UEBA: 1:1 links, either side first, agreement of the two normalizations using the real UEBA
  sync, coverage reporting, context and incident context, every ueba_ table unchanged, static coupling guard, permissions).
* Full server suite, run in parts: 1,835 passed, 0 failed.
* Not run: a Supabase project, real data.

## Phase 6 follow-up run (2026-12-20, Linux, PGlite)
* Added `incidentSourcesDrift.test.js` (database constraint, route filter list and frontend labels must match; verified to fail on the old files).
* Central tests plus the new test: 206 passed, 0 failed. No other test loads `routes/incidents.js`; the route's syntax was checked, but it was not
  run against a live server.

## Phase 8 run (2026-12-21, Linux, PGlite, synthetic data)
* Central tests: 222 passed, 0 failed. New: `centralSoc.test.js` (8 function tests and 5 API tests: roles, MFA, 401, cursors, filters, 400s, 404s, generic 500)
  and `centralView.test.js` (4 tests: labels cover every word the engine can emit, health, headline numbers, confirmed versus inferred).
* Full server suite, run in parts: 1,853 passed, 0 failed.
* Frontend: `vite build` succeeded, `oxlint` reported no errors, and every screen rendered without error using real function output (react-test-renderer, run once, not kept as a test).
* Bugs found by these tests and fixed: a user listed twice in incident context; the source filter rejecting the phishing sources.
* Not run: a real browser, a Supabase project.
