# Central Security Engine: Migration Plan

Principle: **the existing detection, incident and alert path keeps working at every step.** Each phase is additive,
reversible, and has a rollback. Nothing is applied to hosted Supabase by this work.

## Phase 1 (done): canonical event store

| Item | Detail |
|---|---|
| Migration | `0059_canonical_security_events.sql`: tables `canonical_security_events`, `canonical_event_rejections`; functions `canonical_ingest_batch`, `canonical_record_rejections`, `canonical_events_prune` |
| Touches existing objects? | **No.** No ALTER/DROP of any non-`canonical_` object, no trigger added or replaced (asserted by a test) |
| Idempotent | Re-applying is a no-op (tested) |
| Runtime effect | **None yet.** No route or job calls the engine in Phase 1 |
| Rollback | `drop function if exists public.canonical_events_prune(timestamptz, integer); drop function if exists public.canonical_record_rejections(jsonb); drop function if exists public.canonical_ingest_batch(jsonb); drop table if exists public.canonical_event_rejections; drop table if exists public.canonical_security_events;` Safe at this stage: nothing depends on them |
| Deploy | Apply 0075 to the hosted project **only after** the earlier pending migrations are reconciled (see Gap Analysis, "Hosted drift"), then deploy the manager. The code in `lib/central` is inert until Phase 2 |

## Phase 2 (implemented): cursor sync, ingest routes unchanged
1. Apply `0075_canonical_security_events.sql`, then `0076_canonical_sync.sql` (test project first).
2. Restart the manager with `CENTRAL_SYNC_ENABLED=false` and confirm existing features work.
3. Set `CENTRAL_SYNC_ENABLED=true`. The first run backfills `CENTRAL_SYNC_BACKFILL_DAYS` (default 30).
4. Check `select * from canonical_sync_status();` until `missing` is 0 and `last_error` is null.
5. Rollback: set the variable to false; the SQL rollback is in the header of 0076.

The engine runs in shadow mode: it creates no incidents, alerts or notifications.

## Phases 3 to 9
Not started. Constraints already decided that later phases must respect:

* **Incident transition.** Per-source incident triggers stay. The correlation engine creates **one correlated
  incident per correlated group and links the source incidents to it** (join table) instead of replacing or
  suppressing them. This avoids duplicate incidents and duplicate notifications by construction. `incidents.source`'s
  CHECK has been rewritten in migrations 0025, 0031, 0036, 0040, 0043 and 0056; do not repeat that pattern for a
  `correlated` source without a design decision.
* **Lifecycle vocabulary.** Existing incident statuses are `open / investigating / resolved / false_positive`. The
  assignment lists Updated / Escalated / Acknowledged / Reopened / Dismissed. Prefer mapping onto the existing four
  plus an evidence/history record over widening the constraint.
* **Severity.** `alerts.severity` is `info / warning / critical` and `incidents` has no severity column. The
  five-level scale needs a mapping layer or new column plus a documented mapping from the three-level alert scale.
* **Retention.** `canonical_events_prune` must be extended to retain events that support an open or recent incident.
* **UEBA.** UEBA already normalises 9 of the 13 sources. The canonical layer must not feed UEBA a second copy of the
  same risk (double counting); Phase 7 has to define a single owner per signal.

## Rollback strategy summary
Phase 1: drop the five objects above. Phase 2 (when built): stop the sync job; the store is additive. Later phases
that add incident links: drop the link table; source incidents were never altered.

## Phase 3 (implemented)
Apply `0077_canonical_enrichment.sql` (test project first), then set `CENTRAL_ENRICHMENT_ENABLED=true`.
It needs the Phase 2 sync to be on. Rollback SQL is in the header of 0077.

## Phase 4 (implemented)
Apply `0078_canonical_classification.sql` (test project first), then set `CENTRAL_CLASSIFICATION_ENABLED=true`.
Needs Phase 2. Phase 3 is optional but recommended first. Rollback SQL is in the header of 0078.

## Phase 5 (implemented)
Apply `0079_canonical_correlation.sql` (test project first), then set `CENTRAL_CORRELATION_ENABLED=true`. Needs Phase 2 and Phase 4
(Phase 3 recommended, for device criticality). 0079 replaces one earlier function (`canonical_events_prune`); the rollback header says how to restore it.

## Phase 6 (implemented)
Apply `0080_canonical_incidents.sql` (test project first). It widens `incidents_source_check` and corrects Phase 5 data.
1. Set `CENTRAL_INCIDENTS_ENABLED=true`, leave `CENTRAL_INCIDENT_ALERTS=false`. Check `incidents where source = 'correlation'` and `canonical_incident_history`.
2. When satisfied, set `CENTRAL_INCIDENT_ALERTS=true` to start the notifications.
3. Rollback: set both to false; the SQL rollback (including deleting the correlated incidents and their alerts) is in the 0080 header.
Existing per-source triggers are not modified, so no trigger replacement or rollback is needed.

## Phase 7 (implemented)
Apply `0081_canonical_ueba_context.sql` (needs the UEBA migrations and 0075 to 0080), then set `CENTRAL_UEBA_LINK_ENABLED=true`.
Check `select * from canonical_ueba_link_status(now() - interval '1 day');`. Nothing in UEBA changes, so there is nothing to roll back there.
Rollback SQL is in the 0081 header.

## Phase 8 (implemented)
1. Apply `0082_canonical_soc_views.sql` (test project first). It adds read-only functions and replaces `canonical_incident_context` (0081) so each user appears once.
2. Run `apply-phase8-wiring.ps1` (five one-line edits), restart the manager, refresh the console. No setting is needed; the tab shows for admin, auditor and super_admin.
3. Rollback: remove the five lines (or revert the two files) and drop the functions listed in the 0082 header.

## Outbound e-mail source (implemented)
1. Apply `0090_canonical_email_dlp_source.sql` (needs 0058, 0074, 0075, 0076, 0079, 0083 and 0085), then restart the manager. No new setting.
2. If the manager is restarted first, only the e-mail sync reports an error until 0090 is applied; the other sources continue.
3. To go back: return to a manager without the source, then follow the rollback notes in the migration.

## Webcam source (implemented)
1. Apply `0085_canonical_webcam_source.sql` (needs 0067, 0075, 0076 and 0079), then restart the manager. No new setting.
2. If the manager is restarted first, only the webcam sync reports an error until 0085 is applied; the other sources continue.
3. If 0075, 0076 or 0079 is run again later, run 0085 again after it. Rollback SQL is in the 0085 header.
