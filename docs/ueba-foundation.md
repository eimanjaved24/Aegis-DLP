# UEBA-Lite — Round 1: data foundation

Scope: a consistent, indexed, privacy-minimal stream of user activity for later
baseline work. **No** baselines, z-scores, anomaly detection, risk scores,
behavioural alerts or escalation exist in this round.

## What it is

Existing Aegis events live in seven differently-shaped tables. A background
sync reads them in bounded batches, normalizes each row in Node, and stores a
compact copy in one table, `ueba_events` (migration `0036_ueba_foundation.sql`).

| Source table | Canonical `event_type` | `activity_category` | User on source? |
|---|---|---|---|
| `file_events` | `file.create/delete/rename/modify/move/copy` | `file_access` | yes (`user_name`) |
| `clipboard_events` | `clipboard.copy/paste/paste_blocked` | `clipboard_activity` | yes |
| `screen_text_events` | `screen_text.detected` | `application_usage` | yes |
| `print_events` | `print.blocked/attempted` | `other_security_activity` | yes |
| `browser_upload_events` | `browser.upload_selected` | `file_access` | **no** |
| `pii_scan_events` | `pii.detected` | `other_security_activity` | **no** |
| `phishing_url_events` | `phishing.url_detected` | `other_security_activity` | **no** |
| anything unrecognised | `other.unknown` (raw type kept in `metadata`) | `other_security_activity` | — |

The schema also accepts `customer_profile_access`, `authentication_activity`
and `after_hours_activity`. **No Aegis source produces them today**; they are
reserved so a future source needs an adapter, not a migration.

Code: `manager/server/src/lib/ueba/` (`normalize.js` is pure and reusable by
baseline code; `sync.js`, `repository.js`), route `src/routes/ueba.js`.

## Canonical event

`event_id, user_id, identity_source, device_id, event_type, activity_category,
occurred_at, source, source_event_id, application_name, file_category,
file_extension, customer_profile_id, success, metadata, quality_flags,
normalizer_version, created_at`

* `user_id` — the event's own Windows account, trimmed + lower-cased
  (`acme\alice`). `NULL` with `identity_source = 'unresolved'` when the source
  has no user or the account is a service account. `endpoints.logged_in_user`
  is **never** used to fill gaps (it is who is logged in *now*; see 0023).
* `device_id` — `endpoints.id` at event time, no FK: history survives a deleted
  endpoint.
* `occurred_at` — UTC. Missing / malformed / future (>5 min ahead) /
  pre-2000 source clocks fall back to the row's ingest time and are flagged.
* `success` — whether the user's action completed (`blocked` → false).
* `quality_flags` — every judgement the normalizer made: `user_unresolved`,
  `service_account`, `device_unknown`, `timestamp_missing|future|implausible`,
  `unknown_event_type`, `pre_ueba`.
* **Not stored:** file paths/names, document names, masked values, URLs, window
  titles, clipboard/OCR text. `source` + `source_event_id` point back to the
  source row.

## Data quality

* Duplicates: `unique (source, source_event_id)`; re-reading is a no-op.
* Malformed rows (no id / no usable timestamp): not stored, **counted** in
  `ueba_sync_state.rows_rejected` and logged (`[ueba-sync] ...` — ids and
  reasons only). Unknown types and unresolved users are kept, flagged.
* Events from before UEBA was enabled: first sync starts `UEBA_BACKFILL_DAYS`
  back (default 30); rows that reached the source before the sync's first run
  are flagged `pre_ueba`.

## Running it

1. Apply `0036_ueba_foundation.sql`.
2. Set `UEBA_SYNC_ENABLED=true` (off by default) and restart the manager.
   `UEBA_SYNC_INTERVAL_SECONDS` (default 60), `UEBA_BACKFILL_DAYS` (default 30).

Per run, per source: at most 20 batches × 500 rows. The agent and the agent
ingest routes are untouched. Three added source-table indexes (`synced_at`/
`created_at`, `id`) serve the sync's keyset scan.

## API (read-only)

Auth: Supabase bearer token; role `admin`, `auditor` or `super_admin`
(admin roles also need MFA, `aal2`). `read_only` → 403. Stricter than the
detection-log pages because these rows describe named people.

| Route | Purpose |
|---|---|
| `GET /api/ueba/events` | events, all users (optional `user_id`) |
| `GET /api/ueba/events/:userId` | one user's events |
| `GET /api/ueba/activity/:userId` | counts per hour/day per category |

`:userId` is URL-encoded and canonicalised (`ACME%5CAlice` → `acme\alice`).

**Common params:** `from`, `to` — ISO-8601 (offset honoured, else UTC); default
the last 7 days; window ≤ 90 days; `from` inclusive, `to` exclusive.

**Events params:** `category`, `event_type`, `device_id`, `application`
(case-insensitive exact), `limit` (default 100, max 500), `cursor`.
Response: `{ data: [event…], limit, from, to, next_cursor }` — `next_cursor` is
`null` on the last page. Pagination is **keyset**, not page numbers (differs
from the `page/pageSize` of older routes: stable under inserts, no deep-offset
scans).

**Activity params:** `bucket` = `hour` (window ≤ 31 d, default) | `day`
(≤ 366 d), `category`, `tz` (IANA zone, default `UTC`; buckets align to local
hours/days). Response: `{ data: [{ bucket_start, activity_category,
event_count }], user_id, bucket, tz, from, to }`.

Errors: 400 `{error}` for bad input, 401 no/invalid token, 403 role/MFA.

## Known limitations (inputs for Round 2)

1. **Identity gap.** `browser_upload_events`, `pii_scan_events` and
   `phishing_url_events` carry no user, so their rows are `unresolved` and
   excluded from per-user queries. Fix needs `user_name` added to those tables
   and agent payloads (as 0023 did for `file_events`).
2. **Clipboard and screen-text rows are findings only.** The agent reports
   sensitive-content hits, not every copy/paste or window, so Round 3 sees
   "sensitive clipboard activity", not clipboard frequency in general.
3. **No source exists** for general application usage, customer/profile
   access, or endpoint authentication. `login_history` is console-admin
   sign-in, a different identity namespace, and is not mapped.
4. **No retention/pruning**, like every other event table.
5. `phishing_url_events` has no ingest timestamp, so `pre_ueba` there is judged
   on the agent's `occurred_at`; offline-buffered rows may be flagged wrongly.
6. A `file_events` delete later folded into a move (`superseded_by`) after it
   was already synced stays in `ueba_events`.
7. Malformed rows inside the 2-minute overlap window can be re-counted in
   `rows_rejected` on consecutive runs.
8. Access to UEBA data is not written to `audit_logs` (its `action` list is a
   CHECK constraint; adding to it is a one-line follow-up).
