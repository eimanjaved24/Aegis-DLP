# Central Security Event Processing Engine: Architecture

Status: **Phase 1 of 9 implemented.** This document describes the target architecture and marks what exists.
See `CENTRAL_ENGINE_GAP_ANALYSIS.md` for the honest status and `CENTRAL_ENGINE_MIGRATION_PLAN.md` for the transition.

## Responsibilities (target)

```
 agents ──> existing ingestion routes ──> source tables ──> existing incidentize triggers ──> incidents / alerts / notifications
                                              │                                                      ▲
                                              │ (Phase 2: cursor sync, shadow mode first)            │ links, never replaces
                                              ▼                                                      │
        [1 canonical normalise] ─> [2 validate] ─> [3 dedupe + persist] ─> [4 enrich] ─> [5 classify + severity]
                                                         │                                    │
                                                         ▼                                    ▼
                                           canonical_security_events         [6 correlate] ─> [7 incident decision] ──┘
                                                         │
                                                         └──> UEBA gets canonical references + context (Phase 7); UEBA keeps baselines, deviations and user risk
```

| Stage | Phase | Status |
|---|---|---|
| 1 Normalise (13 sources -> one model) | 1 | **Done**: `lib/central/normalizers.js` |
| 2 Validate | 1 | **Done**: `lib/central/validation.js` (mirrors the table's CHECKs) |
| 3 Dedupe + persist, rejection ledger | 1 | **Done**: `canonicalEventService.js`, `canonical_ingest_batch`, `canonical_record_rejections` |
| Feed from every source | 2 | Not started |
| 4 Enrichment | 3 | Not started |
| 5 Classification + severity | 4 | Not started (`severity`, `severity_basis` columns exist, NULL) |
| 6 Correlation | 5 | Not started (`correlation_id` exists, NULL) |
| 7 Incident decision / alert integration | 6 | Not started |
| UEBA hand-off | 7 | Not started |
| SOC views | 8 | Not started |

## What belongs where (central engine vs UEBA)
* **Central engine**: one shared event model; deterministic, rule-based, explainable decisions about *this* event and
  *related* events within a bounded window; cross-source correlation; incident grouping.
* **UEBA (unchanged)**: behavioural baselines, historical deviation, persistent anomalies, user risk score,
  behavioural alerts.
* **Rule to avoid double counting (to be enforced in Phase 7):** a signal contributes to user risk through exactly one
  of them; the other only references it.

## Phase 1 design decisions
1. **A projection, not a replacement.** Source tables and their triggers are untouched; the canonical row references
   its source row. Forensic evidence stays where it is.
2. **Idempotency by construction.** Unique `(source_table, source_row_id)` plus a deterministic UUIDv5 `event_id`.
   Retrying, overlapping reads and restarts cannot create a second event.
3. **No silent loss.** A row that cannot be normalised is recorded (reason only) and returned; a database failure
   throws and the caller keeps the rows; the batch is atomic.
4. **Normalisation is pure.** No database or network inside a normalizer; time and identity decisions are explicit
   and flagged; unknown event types are kept (`other.unknown`), not dropped.
5. **Privacy by minimisation.** Hashes instead of paths, no names/URLs/values, enforced in three layers.
6. **Honest identity.** Attribution has an explicit strength; weak identities cannot be mistaken for confirmed ones.
7. **Reuse.** UEBA's time-plausibility and identity helpers are reused so the two layers agree on what a plausible
   timestamp and a service account are.
8. **Bounded access paths.** Indexes by device, user, file hash, path hash, destination host and time so Phase 5 can
   correlate inside bounded windows without scanning history.

## Components (Phase 1)
| File | Role |
|---|---|
| `lib/central/constants.js` | vocabularies; mirrored by CHECKs in 0060 (a test fails on drift) |
| `lib/central/util.js` | pure helpers: path hash, UUIDv5, host/IP/hash cleaners, metadata scrubber |
| `lib/central/normalizers.js` | 13 mappers + shared assembler (`normalizeSourceRow`, `normalizeBatch`) |
| `lib/central/validation.js` | `validateCanonicalEvent` (never throws), `rejectionReason` |
| `lib/central/canonicalEventService.js` | `ingestSourceRows`, `CanonicalPersistError`, in-process counters |
| `supabase/migrations/0059_canonical_security_events.sql` | tables, constraints, indexes, RLS, functions |

## Observability (Phase 1)
Counters from `getMetrics()`: received, normalized, rejected, unidentified, inserted, duplicates, persist_failures,
batches, last_batch_ms. Rejections are logged as one JSON line each (`canonical_event_rejected`). Queue depth,
retries and per-stage latency need the Phase 2 pipeline and are not implemented.

## Phase 2: feeding the pipeline
`lib/central/sync.js` reads each source table from a persisted cursor (server receipt time, id) and passes rows to
`ingestSourceRows()`. Agent routes are unchanged. Outage: cursor stays, rows are re-read. Late commit: 2-minute overlap,
24-hour sweep every 60th run. Refused row: retried alone, then ledgered as `db_rejected:<code>`.
`canonical_sync_replay(source)` re-reads after a normalizer fix.

## Phase 3: enrichment
`canonical_enrich_batch()` (migration 0062) writes one snapshot per event to `canonical_event_enrichments`; the event is
not changed. Runs after each sync when `CENTRAL_ENRICHMENT_ENABLED=true`, on events at least 60 s old.

| Context | Source | Note |
|---|---|---|
| Device, group | `endpoints`, `endpoint_groups` | current at enrichment time |
| Owner, department, criticality | `endpoint_asset_context` (new) | administrator-entered, empty by default |
| User | the event, else `user_sessions` | session matches are `inferred`; several users = unresolved |
| Application publisher | `user_activity_events` | same device and process name |
| Domain reputation | blocklist hits in `phishing_url_events` | absence does not mean safe |
| IP reputation, threat intelligence | none | listed as `unavailable` |

## Phase 4: classification and severity
`classification.js` decides category, threat type, sensitivity, policy outcome, severity, confidence and reasons for every
canonical event; `canonical_event_classifications` stores them and severity is copied onto the event. See
`CENTRAL_CLASSIFICATION_AND_SEVERITY.md`. Source rules keep working; their results are inputs.

## Phase 5: correlation
`correlation.js` runs seven rules (`correlationRules.js`) over newly classified events, per device, and stores groups and evidence
(migration 0064). No incidents or alerts yet. See `CROSS_SOURCE_CORRELATION_DESIGN.md`. Order of the background steps after each sync:
enrich, classify, correlate.

## Phase 6: incidents
`incidentDecision.js` decides which correlation groups become incidents and `canonical_incident_apply` writes them once, into the existing
`incidents` and `alerts` tables. Existing triggers, notifier and Alert Center are unchanged. See `CENTRAL_INCIDENT_INTEGRATION.md`.
Order of the background steps: sync, enrich, classify, correlate, decide incidents.

## Phase 7: UEBA
Context only: references, identity confidence, severity, correlation and incident membership, linked 1:1 to UEBA events (`canonical_ueba_links`).
No risk number crosses, and no UEBA code or table changes. See `CENTRAL_UEBA_INTEGRATION.md`.

## Phase 8: Security Intelligence screens
Read-only API (`routes/central.js`) over `canonical_soc_*` functions (migration 0067), and a console tab with Overview, Event timeline, Correlated
incidents and Processing failures. See `CENTRAL_SOC_DASHBOARD.md`.
