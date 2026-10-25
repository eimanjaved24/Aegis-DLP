# UEBA-Lite — Round 2: user & core activity baselines

Scope: **describe a user's normal behaviour** from the Round 1 event stream
(`ueba_events`) and persist it. No z-scores, deviation, anomaly detection, risk
scores, alerts or escalation exist in this round, and none of the later
baselines (clipboard frequency, customer profile, after-hours, daily activity)
are built. Foundation: `docs/ueba-foundation.md`.

## What it is

```
ueba_events (Round 1) ──ueba_baseline_aggregate()──▶ facts + statistics (one SQL pass, one user)
                                  │
                        rules.js decides a status
                                  │
                ueba_baseline_store() ──▶ ueba_user_baselines (1 row / user)
                                         └▶ ueba_baseline_stats (1 row / measured behaviour)
```

Code: `manager/server/src/lib/ueba/baseline/` (`config`, `rules`, `repository`,
`service`, `scheduler`), route `src/routes/uebaBaselines.js`, migration
`0045_ueba_baselines.sql`. Round 1's identity, normalizer, repository error
type and auth middleware are reused unchanged; there is no second event model.

## Calculation rules

| Rule | Behaviour |
|---|---|
| Observation window | Whole **local days** `[start, end)`, `window_days` long (default 30, allowed 7–90). `end` is the start of the current local day: the in-progress day is never included. Day boundaries follow `tz` (default UTC). Both are per-request / per-env configurable and stored on the baseline. |
| Statistic | For every measured behaviour: mean and **sample** standard deviation (n−1) of its **daily count**, plus max, 95th percentile, event total, active days, and its share of its group. |
| Missing days | Counted as **0**. Every local day from the user's first valid event in the window to the window end is an observation, so a mean is never an average of active days only. |
| New users | Measured from their first valid event, not from the window start: a user who appeared 8 days ago has 8 observations, not 30 with 22 zeros. |
| Sufficiency | `ready` needs **all** of: ≥ `min_events` (50), ≥ `min_observed_days` (10 since Round 3, was 7; days from first event to window end), ≥ `min_active_days` (5). Otherwise `insufficient_data` with every failed rule in `status_reason`. A minimum longer than the window is clamped to it. |
| Insufficient data | A header row is stored (so "no baseline" ≠ "not enough data") with **no statistics**. They are re-checked sooner (`retry_hours`, 6). Statistics are never estimated from thin data. |
| Inactive users | Known to UEBA but no usable event in the window → `inactive`, no statistics. Active only today (nothing complete yet) → `insufficient_data / no_complete_day_yet`. |
| Never-seen users | Not found (404). Nothing is persisted, so arbitrary ids cannot create rows. |
| Duplicates | Impossible in the source: `ueba_events` is unique on `(source, source_event_id)` (0044). Re-syncing never changes a baseline (tested). |
| Invalid timestamps | Events flagged `timestamp_missing/future/implausible` have an `occurred_at` that is the *ingest* time, not the real time. They are left out of day-based statistics and **counted** in `excluded_event_count`. Other flags (`pre_ueba`, `device_unknown`, `user_unresolved`…) do not exclude anything. |
| Missing user id | Events with no user (`identity_source = unresolved`) are never counted for anyone. A blank/service-account id given to the API is a 400. |
| Outliers | **Kept.** An extreme real day raises the standard deviation and `max_daily`; deciding whether it is unusual belongs to the anomaly engine. |
| Bounded size | Application, file location and file type breakdowns keep the top N (default 20, max 50) by total; the tail folds into `__other__`. Missing values are `__unknown__`. At most ~100 rows per user. |
| Refresh | `next_refresh_at` = calculated + `refresh_hours` (24) — or `retry_hours` for `insufficient_data`. |

## Baselines

All keys are `activity_type` + `metric_key`; every one is a per-day count.

**`overall_activity`** — `total`; `category:<activity_category>` (one per category seen);
`block:00-06|06-12|12-18|18-24` (local time of day; descriptive only — *not* an
after-hours definition).

**`application_usage`** — an application observation is an event that names an
application, or an `application_usage` event that does not (→ `__unknown__`).
`total`; `distinct_apps` (distinct applications per day); `app:<name>` (lower-cased
process name; top N + `app:__other__` + `app:__unknown__`). `share` = fraction of
all application observations.

**`file_access`** — events in the `file_access` category. `total`;
`operation:create|modify|delete|rename|move|copy`; `location:<location type>`;
`type:<extension>` (both top N + `__other__`/`__unknown__`); `distinct_types`
(distinct location/extension combinations per day).

## Database (migration `0045_ueba_baselines.sql`)

| Object | Purpose |
|---|---|
| `ueba_user_baselines` | one current row per user: `user_id, status, status_reason, window_days, tz, observation_start/end, first/last_event_at, calculated_at, next_refresh_at, sample_count, active_days, observed_days, excluded_event_count, thresholds, rules_version, revision` |
| `ueba_baseline_stats` | one row per behaviour: `baseline_id, user_id, activity_type, metric_key, baseline_mean, baseline_stddev, sample_count, event_count, active_days, max_daily, p95_daily, share`; composite FK `(baseline_id, user_id)` keeps the denormalised user honest; cascade delete |
| Indexes | `ueba_user_baselines_user_unique`, `ueba_user_baselines_next_refresh_idx`, PK `(baseline_id, activity_type, metric_key)`, `ueba_baseline_stats_lookup_idx (user_id, activity_type, metric_key)` — reads of events reuse Round 1's `(user_id, occurred_at)` indexes |
| Functions (service role only) | `ueba_baseline_aggregate`, `ueba_baseline_store` (atomic; modes create/update/upsert), `ueba_baseline_get`, `ueba_baseline_candidates` |
| RLS | read for admin / auditor / super_admin + MFA (as `ueba_events`); no client write privileges |

One baseline per user (replaced in place, `revision` incremented); no history
table in this round.

## API

Auth: Supabase bearer token. **Reads** (`GET`): `admin`, `auditor`, `super_admin`.
**Writes** (`POST`): `admin`, `super_admin` only. Admin roles also need MFA
(`aal2`). `read_only` → 403. `:userId` is URL-encoded and canonicalised like
Round 1 (`ACME%5CAlice` → `acme\alice`). Only one user's data is ever returned.

| Route | Purpose | Success | Errors |
|---|---|---|---|
| `POST /api/ueba/baselines/:userId` | build the first baseline | 201 baseline | 400 input, 404 user never seen, 409 exists |
| `GET /api/ueba/baselines/:userId` | current baseline + statistics | 200 | 404 none |
| `POST /api/ueba/baselines/:userId/recalculate` | rebuild / replace | 200 baseline | 400, 404 none, 429 + `Retry-After` (cooldown, default 60 s) |
| `GET /api/ueba/baselines/:userId/statistics?activity_type=&metric_key=` | the anomaly engine's input rows | 200 | 400, 404 none |

POST body (optional): `{ "window_days": 7-90, "tz": "<IANA zone>" }`. Nothing
else is read — thresholds are server configuration, so a caller cannot obtain a
`ready` baseline from thin data. A recalculation without a body keeps the
baseline's stored window and time zone.

Baseline response: the `ueba_user_baselines` fields above plus
`statistics: [{ activity_type, metric_key, baseline_mean, baseline_standard_deviation, sample_count, event_count, active_days, max_daily, p95_daily, share }]`
(empty unless `status = ready`).

### Contract for the anomaly engine (Teammate 2)

Each row of `GET …/statistics` (or `service.getStatisticalInputs(userId, {activityType, metricKey})` in-process):

```json
{
  "user_id": "acme\\alice",
  "activity_type": "file_access",
  "metric_key": "location:removable",
  "baseline_mean": 3.75,
  "baseline_standard_deviation": 3,
  "sample_count": 16,
  "observation_window": { "start": "2026-09-06T00:00:00+00:00", "end": "2026-10-06T00:00:00+00:00", "days": 30, "tz": "UTC" },
  "supporting": { "event_count": 60, "active_days": 10, "max_daily": 6, "p95_daily": 6, "share": 0.6 }
}
```

* `observed_value` is supplied by the caller: **the count of that behaviour in
  the same kind of unit** — events per local day, in the baseline's `tz`.
* `sample_count` = number of **daily observations** behind mean and stddev (the
  *n* of a z-score), not events. The baseline header's `sample_count` is events.
* `baseline_standard_deviation` is the **sample** standard deviation and is
  `null` when only one day was observed; it may be `0` (perfectly regular).
  Consumers must handle both.
* Look up `(user_id, activity_type, metric_key)`; absence of a key means the
  behaviour **never occurred** in the window (mean 0), not missing data — except
  keys folded into `__other__`. `status != ready` ⇒ no rows: do not score that user.
* Baselines describe history; compare only after `observation_end`, and treat a
  baseline older than `next_refresh_at` as stale.

## Running it

1. Apply `0045_ueba_baselines.sql` (after `0036`); `UEBA_SYNC_ENABLED=true` so events exist.
2. The API works immediately. For automatic baselines set
   `UEBA_BASELINE_REFRESH_ENABLED=true`: every `UEBA_BASELINE_REFRESH_INTERVAL_SECONDS`
   (3600) it builds baselines for users with events in the last day and rebuilds
   those past `next_refresh_at`, ≤ `UEBA_BASELINE_REFRESH_BATCH` (25) users per
   tick, sequentially. It runs in the manager, never in the agent.
3. Tuning variables are listed in `manager/server/.env.example`.

Health: `select status, count(*) from ueba_user_baselines group by 1;`

## Privacy and logging

Nothing new about content is stored: application names are process names already
in `ueba_events`; file breakdowns use only the coarse location type and extension
(Round 1 never stored paths or names). Logs carry outcome, event and day counts —
never a user id or behaviour. Error responses never echo the user id.

## Open decisions

1. **Filter file-system noise out of the file-access baseline? (team decision,
   not implemented.)** Today every file event counts. On a real developer
   machine ~40% of events had no extension and most of the rest were tool churn
   (`.lck`, `.lock`, `.tmp`, `.pyc`, `.pdb`, `.cache`, `.crdownload`, VM files),
   which inflates means and standard deviations. Options, trade-offs, open
   questions and where the change would go are in `README.md` section 16.

## Known limitations

1. **Application usage is only what Aegis observes.** The sources that name an
   application are screen-text findings (foreground process) and clipboard
   findings (destination process), and only for sensitive hits. The application
   baseline therefore describes "applications seen alongside security-relevant
   activity", not full usage, until an agent usage source exists (Round 1 limit 2–3).
2. **Distinct files cannot be counted** — no path or hash is stored. `distinct_types`
   (location × extension) is the closest available measure.
3. File baselines come from `file_events` only; `browser_upload_events` has no user.
4. Most users in a young deployment will be `insufficient_data`; thresholds are
   configurable but were chosen to prefer no baseline over a noisy one.
5. No baseline history: a recalculation overwrites the previous numbers.
6. Recalculation/creation is not written to `audit_logs` (its action list is a
   CHECK constraint; same follow-up as Round 1 limit 8).
7. The "new users" refresh scan reads the last day of events; fine at current
   volume, revisit with a per-user "first seen" table if that grows large.
8. Statistics assume day-granular behaviour in one time zone per baseline.
