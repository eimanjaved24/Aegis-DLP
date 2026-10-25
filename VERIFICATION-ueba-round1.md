# UEBA-Lite Round 1 — verification

> **Renumbered at integration (integration/ueba-round-3):** the migrations this historical report names were renamed to avoid collisions with `main`: `0036_ueba_foundation` -> `0044`, `0037_ueba_baselines` -> `0045`, `0043_ueba_specialized_baselines` -> `0046` (and Round 2/3 anomaly migrations `0039`/`0040` -> `0047`/`0048`). SQL unchanged. The report below is kept as written.

Scope: data foundation only (normalized event model, storage, aggregation
queries, read API). No baselines, z-scores, anomaly detection, risk scoring or
alerts. Design, schema and API reference: `docs/ueba-foundation.md`.

## What changed

| | |
|---|---|
| New migration | `manager/supabase/migrations/0036_ueba_foundation.sql` |
| New tables | `ueba_events`, `ueba_sync_state` |
| New indexes | 5 on `ueba_events`; 1 keyset-scan index on each of the 7 source tables |
| New SQL functions | `ueba_cursor`, `ueba_source_batch`, `ueba_ingest_batch`, `ueba_list_events`, `ueba_activity_buckets` (service-role only) |
| New server code | `src/lib/ueba/{constants,identity,timestamps,normalize,sync,repository}.js`, `src/routes/ueba.js` |
| Modified | `src/index.js` (mount router, start sync), `.env.example` |
| New tests | `test/uebaNormalize.test.js`, `test/uebaDb.test.js`, `test/uebaRoutes.test.js`, `test/helpers/uebaDb.js` |
| Untouched | the agent, all agent ingest routes, every existing migration |

## Automated tests

```
cd manager/server
npm test
```

| | Before | After |
|---|---|---|
| Tests | 313 | 390 |
| Passing | 313 | 390 |
| Failing | 0 | 0 |

77 new tests, all passing; no existing test changed or failed.

| Spec area | Covered by |
|---|---|
| Event normalization, event-type mapping | `uebaNormalize` — every source → category, success semantics, db-accepted values |
| User / device mapping | `uebaNormalize` — canonicalisation, service accounts, unresolved users, cross-source identity |
| Timestamp handling | `uebaNormalize` — UTC, missing/malformed/future/implausible clocks, no-clock rejection |
| Missing data, unknown types | `uebaNormalize` — bare-minimum rows, `other.unknown`, unknown source |
| Duplicate handling | `uebaDb` — re-sync, direct duplicate ingest, cursor never rewinds |
| Database persistence | `uebaDb` — real migrated schema, constraints, RLS/grants, privacy of stored rows |
| Time-range queries | `uebaDb` — `[from, to)` boundaries, ordering, 90-day cap |
| Activity-category queries | `uebaDb` — category filter and per-category helpers |
| Grouping | `uebaDb` — per hour and per day, UTC and `Asia/Karachi` |
| Pagination | `uebaDb`, `uebaRoutes` — keyset walk visits each event once |
| Bounded / indexed queries | `uebaDb` — caps, rejections, `EXPLAIN` uses the intended indexes |
| Data quality | `uebaDb` — malformed rows counted and skipped, `pre_ueba`, deleted device keeps history |
| API auth / authorization | `uebaRoutes` — 401, no-profile 403, `read_only` 403, admin without MFA 403 |
| API validation / safety | `uebaRoutes` — 400s, response envelope, no content in responses, no write routes |

PGlite runs every migration (0001–0036) in order, so the migration itself is
verified to apply on top of the existing schema.

A bug found and fixed during testing: the sync's overlap window could re-read
the same rows forever when more rows fell inside it than one run's batch
budget. Fixed by filtering already-synced rows in SQL (`p_skip_existing`).

## Manual verification (real Supabase + real agent)

1. Migration 0036 applied; `UEBA_SYNC_ENABLED=true`; manager restarted.
2. Sync ran: `[ueba-sync] added 600 normalized event(s)`; `ueba_events`
   populated from `file_events` and `pii_scan_events`.
3. Source-attribution check: every pre-existing `file_events` row had a null
   user (recorded by an older agent build; the queue flushed in one batch).
   These correctly appear as `user_unresolved`, 0 `service_account`.
4. Agent reinstalled from current code. A new Desktop file created and
   renamed produced `file_events.user_name = DESKTOP-RPPVNRT\Affaf`.
5. Sync result for those events: `user_id = desktop-rppvnrt\affaf`,
   `identity_source = event`, `file.create` / `file.rename`,
   `file_access`, `file_category = desktop`, no path or file name stored.

Not exercised against real data: print, browser-upload, phishing, clipboard
and screen-text sources (no events generated; clipboard/screen need policies).
Those paths are covered by the automated tests only.

## Known limitations (carried into Round 2)

1. `browser_upload_events`, `pii_scan_events`, `phishing_url_events` carry no
   user, so their UEBA rows are unresolved and excluded from per-user queries.
2. Clipboard / screen-text rows exist only for sensitive findings, and only
   when the corresponding policy is enabled — not general usage.
3. No Aegis source exists for general application usage, customer/profile
   access or endpoint authentication; the schema accepts them, nothing fills them.
4. Rows recorded by agents older than migration 0023 have no user, permanently.
5. No retention/pruning for `ueba_events`.
6. UEBA reads are not written to `audit_logs`.
7. Per-user history is minutes old on the test machine; baselines need days.

Full list: `docs/ueba-foundation.md`, "Known limitations".

## Operating it

- Apply `0036` first, then set `UEBA_SYNC_ENABLED=true` (off by default) and
  restart the manager.
- Check health: `select source, rows_synced, rows_rejected, last_error from ueba_sync_state;`