# UEBA-Lite daily pipeline — Round 1: daily observation aggregation

Migrations `0049_ueba_daily_observation.sql` (new, read-only SQL) and `0050_ueba_detection_access.sql`
(access fix). Code: `manager/server/src/lib/ueba/observation/`. Tests: `test/uebaDailyObservation.test.js`
(26 tests, real schema on PGlite). Nothing is applied to hosted Supabase; no job is started.

## What it does

Baselines (`docs/ueba-baselines.md`, `ueba-specialized-baselines.md`) describe a user's **daily count** per
metric. This layer produces the matching number for **one completed local day**, in exactly the shape
`detectionAdapter.scoreBaselineObservation` takes:

```
getDailyObservations(userId, 'YYYY-MM-DD', { client, now, config, syncCoverage? })
  -> { status, user_id, day, tz, window{start,end}, baseline_window, evidence, event_count,
       excluded_bad_timestamp, late_event_count, unbaselined_metric_count, sync?,
       metrics: [ { scoreable: true,  observation: { userId, activityType, metricKey, observedValue, window } }
                | { scoreable: false, activityType, metricKey, reason } ] }

listEligibleDays(statisticalRow, now, { settleSeconds, maxDays, after }) -> { days: [...], truncated }
```

`status`: `ok` · `no_baseline` · `baseline_not_ready` · `day_not_complete` · `day_inside_baseline` ·
`sync_incomplete` (with `sync.reason`: `sync_never_ran`, `sync_error`, `sync_behind`, `before_sync_coverage`).
Non-scoreable `reason`: `no_evidence` (zero without proof the day was observed) · `not_applicable`
(no value exists: after-hours `daily_share` on a day with no scheduled events) · `inconsistent_evidence`.

## Counting rules (identical to the baseline engine)

| Rule | Baseline | Daily observation |
|---|---|---|
| User id | canonical lower-case `domain\user`; unresolved rows never reach a user | same column, same canonicalisation |
| Excluded events | `quality_flags` ∩ {`timestamp_missing`,`timestamp_future`,`timestamp_implausible`} | same; counted in `excluded_bad_timestamp` |
| Duplicates | impossible (`unique(source, source_event_id)`) | same table |
| Day boundary | `date::timestamp at time zone tz` | same expression, so DST days are 23/25 h |
| Metric keys | 4 specialized + 3 core activity types, all sub-metrics | all of them, never mixed (`type:docx` ≠ `app:…`) |
| Top-N folding | tail keys become `<prefix>:__other__` | keys not kept by the baseline fold into `__other__`; `__unknown__` never folds |
| Key absent from the baseline | — | `in_baseline = false`: never scored, only counted (`unbaselined_metric_count`) |
| Zero-fill | every key, every day | every baseline key is returned, 0 when absent |

**Proof, not assertion:** the test `daily observations reproduce every baseline mean and standard deviation`
builds a real baseline (top-N 2, working hours, clipboard, after-hours, daily activity), computes the
daily observation of every day in its window, and checks `mean`, `stddev_samp` and `sample_count` of
all 40+ metrics against the stored baseline.

## Zero versus missing

A zero is a statement. It is only made when the day was observed:

* **Event evidence** — the user had at least one usable event that day, or
* **Liveness evidence** — ≥ `UEBA_BASELINE_MIN_LIVE_HOURS` heartbeat rows (`ueba_endpoint_liveness`) that
  local day on a device the user was seen on in the last 30 days; clipboard additionally needs the
  clipboard policy shown effective; customer-profile needs the upstream feed alive that day.
* **Event-stream evidence** (`syncCoverage.js`) — every source has a sync row, no recorded error, was
  enabled before the day (minus backfill), and has no unsynced row older than the day's end + settle.
  Otherwise the whole day is `sync_incomplete`, because "no events" may only mean "not synced yet".

**Deliberate difference from the baseline:** the baseline zero-fills *core* metrics (overall activity,
application, file) on every day since the user's first event, with no evidence check. Daily observations
require evidence for those too. Because the detector classifies by |z|, a zero on a day the laptop was
off would otherwise look like a sudden collapse and be scored ANOMALOUS.

## Completeness, lateness, idempotency

* A day is complete when it ended ≥ `UEBA_OBSERVATION_SETTLE_SECONDS` (default 3600) ago.
* The function is read-only and deterministic for a given database state. Re-scoring a day stays
  idempotent downstream because the anomaly store keeps the first classification (`ueba_anomaly_results`
  is unique per user/activity/`occurred_at`).
* Events that reach `ueba_events` after `day_end + settle` are not hidden: `late_event_count` reports
  them. They change a later re-count but never an already stored classification.

## Security findings fixed in this round (migration 0050)

1. **Over-broad read access.** `ueba_anomaly_results`, `ueba_persistent_anomalies` and
   `ueba_persistent_anomaly_members` were readable by *any* authenticated role (including `read_only`),
   although they name people and describe their behaviour; `ueba_events` and baselines are admin /
   auditor / super_admin only. Policies now use the same rule (role + MFA mandate). 0047 and 0048 were edited to define the strict policy
   themselves, because re-applying their old text after 0050 (a normal step of a migration repair) would silently
   reopen the read access; 0050 is the forward fix for databases that already ran the old text. **Hosted: 0047's old
   policy is live, so 0050 must be applied** (see the deployment plan in `ueba-integration.md`).
2. **Residual write privileges.** Those tables still carried `INSERT/UPDATE/DELETE/TRUNCATE` for
   `authenticated` (only `anon`/`public` were revoked). RLS blocks row writes, but `TRUNCATE` is not
   subject to RLS. Revoked, as 0045 already does for baselines.
3. Both new SQL functions are `security invoker`, `EXECUTE` for `service_role` only (tested for `anon` and
   `authenticated`). Inputs are validated (`22023` on bad day, zone, key array size, lookback, settle).

Nothing in `src/routes` exposes the new layer; no route was added.

## Findings for the next rounds (not changed here)

* **The baseline refresh swallows yesterday.** A baseline is rebuilt every 24 h with `to = now`, so its
  window ends at *today's* local midnight. Right after a refresh, yesterday is inside the baseline window
  and the adapter refuses it (`window_inside_baseline`). A day can therefore only be scored between its
  end and the next baseline refresh; a missed run loses the day. Round 3 needs either to run detection
  before the refresh in the same cycle, or a baseline lag (build baselines to `now − N days`). Not changed here
  because it alters baseline behaviour.
* `ueba_specialized_aggregate` counts liveness with `count(*)` per endpoint-hour, so two devices heartbeating
  in the same hour count as two live hours. Mirrored on purpose (exact equivalence); it makes the 4-hour
  threshold easier to meet for multi-device users.
* Persistence defaults (24 h window, 3 anomalies) can never be met by daily observations; Round 3 validates
  `UEBA_PERSISTENCE_WINDOW_SECONDS` (7 days).
* Browser-upload, PII and phishing events carry no user, USB / Bluetooth / network tables are not ingested,
  and there is no customer-profile or authentication telemetry: those metrics do not exist for any user.

## Local commands

```
cd manager/server
npm install
node --test test/uebaDailyObservation.test.js     # this round
npm test                                          # everything (about 4 minutes)
```
