# UEBA-Lite Round 3: specialized baselines

Extends the Round 2 engine (`docs/ueba-baselines.md`); nothing is replaced. The same create /
recalculate / refresh paths, the same `ueba_baseline_stats` table and the same statistics contract
now also carry four specialized modules. Like Round 2 this **describes history only**: no z-scores,
anomaly detection, risk scores or alerts (Teammate 2 / final integration own those).

Migration `0046_ueba_specialized_baselines.sql`. Rules version 2.

## The rule that shapes everything: a missing day is not a zero day

Round 2's `overall_activity` zero-fills every local day from the user's first event. The specialized
modules count a day only if it was **observed**:

| module | a day is observed when |
|---|---|
| daily_activity, after_hours | the user has an event that day, **or** the agent heartbeated in >= `UEBA_BASELINE_MIN_LIVE_HOURS` (4) distinct hours that local day on a device the user was seen on |
| clipboard_frequency | the user has a clipboard event, **or** the same heartbeat evidence **and** the clipboard policy was effective |
| customer_profile_access | the user has a profile event, **or** the upstream feed delivered events for *someone* that day |

Other days are **gaps**: excluded from mean/stddev, counted in `gap_days`, never turned into zeros.
`sample_count` of a specialized row = observed days. `telemetry_status`: `verified` (no gaps in the
span), `partial` (some gaps), `none`, `no_source`, `unconfigured`.

**Evidence starts at deployment.** Aegis only kept the latest heartbeat (`endpoint_health`,
`endpoints.last_seen_at`), so past quiet days cannot be proven. `ueba_endpoint_liveness` (one row per
endpoint per UTC hour, written from the heartbeat route, retention `UEBA_LIVENESS_RETENTION_DAYS`=100)
accumulates from now on. Until it does, a daily-activity baseline is over **active days only** and
overstates typical activity; `details.data_quality` says so (`complete` | `partial_coverage` |
`active_days_only`).

Module `status`: `ready` | `insufficient_data` | `unavailable` (no telemetry/source: never "zero") |
`unconfigured` (needs working hours). Header status and module statuses are independent: a module can
be ready while the core baseline is not, and its rows are served accordingly.

## Modules

**clipboard_frequency** (`clipboard_activity`): metrics `total`, `event:copy|paste|paste_blocked`,
`block:00-06|06-12|12-18|18-24`; hourly mean profile in `details.hourly_mean`. Aegis records clipboard
events **only for sensitive findings while the clipboard policy is on**, so this is sensitive-clipboard
frequency (`details.scope`), not all copy/paste. Ready: >= 10 observed days; verified zero activity is a
valid (0, 0) baseline. No evidence at all -> `unavailable` / `no_clipboard_telemetry`. Counts only; no
content is stored anywhere in Aegis for this.

**customer_profile_access**: metrics `total`, `outcome:success|failed|unknown`, `distinct_profiles`
(per day), `block:*`; `details`: distinct profiles, events without a profile id, success/failed totals and
`profile_access_histogram` (profiles opened once / 2-5 / 6+ times; counts only, no identifiers).
**Aegis has no source for this telemetry.** Nothing is fabricated: with no feed the module is
`unavailable` / `no_upstream_source` / telemetry `no_source`.

*What the upstream module must provide* (call `ingestCustomerProfileAccess(events, { client })` from
`lib/ueba/customerProfile.js`; <= 1000 per call, idempotent on `event_id`):

| field | |
|---|---|
| `event_id` | required, string <= 64, unique per event |
| `occurred_at` | required ISO-8601; the upstream clock (future/implausible values are rejected) |
| `user` | `DOMAIN\user`; omitted -> stored `unresolved`, counts toward nobody |
| `outcome` | `success` \| `failed` (omitted -> unknown, never assumed success) |
| `profile_ref` | opaque customer/profile id; **HMAC-SHA256 hashed immediately** with `UEBA_PROFILE_HASH_KEY` (>= 16 chars; ingestion refuses without it); omitted -> flagged `profile_id_missing` |
| `operation` | `view` \| `search` \| `export` \| `edit` \| `other` (optional) |
| `device_id` | endpoint UUID (optional) |

There is deliberately no HTTP ingest route. Until something calls this function the baseline reports no
source; do not describe profile-access monitoring as working before a real feed exists.

**after_hours** (`after_hours_activity`): metrics `total` (after-hours events/day), `non_workday`,
`outside_hours`, `daily_share` (mean fraction of a day's scheduled events outside hours; over days with
events). `details`: scheduled / unscheduled events, `after_hours_days`, `after_hours_day_share`,
`schedule_sources`, `schedule_time_zones`, `partially_configured`, and **`established_pattern`**: true
when after-hours activity occurred on >= `UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS` (5) days *and* on
>= `..._PATTERN_SHARE` (30%) of observed days. A single late night is an event, not a pattern. Ready needs
>= 50 scheduled events and >= 10 observed days.

**daily_activity**: metrics `total`, `category:<cat>`, `block:*`; `details.hourly_mean`,
`verified_zero_days`, `data_quality`. Ready needs 50 events, 10 observed days, 5 active days.

Standard deviation everywhere = **sample** standard deviation (n-1) of the per-day values over observed
days; `null` for a single day (never ready). Outliers are kept. Events with guessed timestamps are excluded
and counted, as in Round 2.

## Working hours (no universal default)

Table `ueba_working_hours`: scope `org` | `user` | `endpoint`; `tz` (IANA), `workdays` (ISO 1=Mon..7=Sun),
`start` (inclusive) / `end` (exclusive) `HH:MM`; `end` < `start` = overnight shift. Resolved **per event**:
user > the event's endpoint > org > none. **With nothing configured the module is `unconfigured`** and no
after-hours statistics exist; nothing is guessed. Events whose schedule is missing are excluded and counted
(`unscheduled_events`). Local time is computed with PostgreSQL time-zone rules, so DST is handled (09:00
stays 09:00 local; tested across the US November change). Baseline *day* boundaries use the baseline's own
`tz` (default `UTC`), independent of the schedule's tz.

API (`routes/uebaWorkingHours.js`, same auth as baselines: reads admin/auditor/super_admin, writes
admin/super_admin, MFA, every change in `audit_logs`; no listing endpoint):

    GET|PUT|DELETE /api/ueba/working-hours/org
    GET|PUT|DELETE /api/ueba/working-hours/users/:userId
    GET|PUT|DELETE /api/ueba/working-hours/endpoints/:endpointId
    PUT body: { "tz": "Asia/Karachi", "workdays": [1,2,3,4,5], "start": "09:00", "end": "18:00" }

A change applies at the baseline's next (re)calculation; recalculate a user to apply it immediately.

## Lifecycle

Same entry points as Round 2 (`POST/GET /api/ueba/baselines/:userId`, `.../recalculate`, `.../statistics`;
scheduler). Core + specialized facts are computed from the same window and stored by **one atomic SQL
call** (`ueba_baseline_store` now also takes the module rows), so a failure leaves the previous baseline
intact and the scheduler simply retries. Idempotent: same data -> identical rows. A rules-version upgrade
(1 -> 2) makes older baselines due immediately. The scheduler also prunes the liveness ledger.
`min_observed_days` default raised 7 -> 10 (matches the statistical engine's `minSampleCount`);
`UEBA_BASELINE_MIN_OBSERVED_DAYS` still overrides.

Configuration added: `UEBA_BASELINE_MIN_LIVE_HOURS`, `UEBA_BASELINE_AFTER_HOURS_PATTERN_SHARE`,
`UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS`, `UEBA_LIVENESS_RETENTION_DAYS`, `UEBA_PROFILE_HASH_KEY`.

## Contract for the statistical / anomaly engine

`GET /api/ueba/baselines/:userId/statistics[?activity_type=&metric_key=]` -> `{ statistics: [...], modules: [...] }`.
Each row (Round 2 contract, plus `data_quality` on specialized rows):

    user_id, activity_type, metric_key,
    baseline_mean, baseline_standard_deviation (null for 1 day),
    sample_count (observed days),
    observation_window { start, end, days, tz },
    supporting { event_count, active_days, max_daily, p95_daily, share },
    data_quality { module, module_status, telemetry_status, observed_days, gap_days }   // specialized only

`activity_type` in: `overall_activity application_usage file_access` (need a ready core baseline) and
`clipboard_activity customer_profile_access after_hours_activity daily_activity` (need their module ready).
`observed_value` comes from the caller: the count for one local day (or day-block) of that metric.
Adapter to Teammate 2's `analyzeBehavior`: `baseline_mean`, `baseline_standard_deviation`, `sample_count`
as-is; `baseline_window = { start, end }` from `observation_window`. Verified: a real row passes through
`analyzeBehavior` + `detectAnomaly` unchanged. Callers should not score a metric whose module is not
`ready`, and should treat `partial` telemetry / `active_days_only` as lower confidence.

## Known limits

- Liveness evidence is forward-only; clipboard "monitored" is the policy state when the ledger row was
  written (first heartbeat each hour per manager process), not a per-second guarantee.
- A user on several devices counts a day as live if any device they were seen on heartbeated.
- Shared machines: liveness belongs to the device, not the person.
- Clipboard = sensitive findings only. No application-usage source, distinct files, baseline history or
  audit of baseline writes (unchanged from Round 2).
- Schedules are one window per day (no split shifts, no holidays).
