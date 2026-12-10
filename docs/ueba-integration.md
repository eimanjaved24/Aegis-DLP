# UEBA-Lite — integration of baselines and anomaly detection

Branch `integration/ueba-round-3` (base `main` e23983e) brings together:

| Branch | Tip | Delivers |
|---|---|---|
| `feature/ueba-specialized-baselines` | 6f3e9c2 | event foundation (`ueba_events` + sync), core baselines, specialized baselines, working hours, agent liveness, routes |
| `UEBA-R3-Persistence-Anomaly` | 929e082 | statistical engine, anomaly classification + storage, persistent anomaly episodes, sweeper, evaluation harness |

Neither half was rewritten. This page records what connects them, what was changed to make them coherent,
and what is still missing. The per-round contracts remain the reference for each layer:
[`ueba-foundation.md`](ueba-foundation.md), [`ueba-baselines.md`](ueba-baselines.md),
[`ueba-specialized-baselines.md`](ueba-specialized-baselines.md), [`ueba-statistical-contract.md`](ueba-statistical-contract.md),
[`ueba-anomaly-contract.md`](ueba-anomaly-contract.md), [`ueba-persistence-contract.md`](ueba-persistence-contract.md).

## Pipeline

```
file/print/browser-upload/pii/phishing/clipboard/screen-text events
  └─ sync.js (UEBA_SYNC_ENABLED) ─────────────▶ ueba_events                       0044
       └─ baseline/service.js (UEBA_BASELINE_REFRESH_ENABLED or API)
            ─▶ ueba_user_baselines + ueba_baseline_stats + ueba_baseline_modules 0045, 0046
                 └─ detectionAdapter.scoreBaselineObservation(client, observation)   ◀── NEW
                      analyzeBehavior → detectAnomaly → processAnomaly
                      ─▶ ueba_anomaly_results                                       0047
                      ─▶ ueba_persistent_anomalies (+ members)                      0048
                           └─ uebaPersistenceSweeper (UEBA_PERSISTENCE_SWEEPER_ENABLED): expiry/recovery
```

`lib/ueba/detectionAdapter.js` is the only new runtime code. It is deliberately **not** exported from
`lib/ueba/index.js`: that module is the dependency-free surface of the detection rounds, while the adapter
needs the baseline layer, which loads the service-role client.

### Later stages (UEBA completion Phases 2-5, added 2026-12-09)

The pipeline above now continues past the persistence episodes. Each stage is documented on its own page:

```
ueba_anomaly_results + ueba_persistent_anomalies
  └─ risk job (lib/ueba/risk/scheduler.js, UEBA_RISK_JOB_ENABLED), per user, in this order:
       1. scoreUser                 ─▶ ueba_user_risk_scores + ueba_user_risk_state          0052  (ueba-risk-scoring.md)
       2. evaluateUserAlerts        ─▶ ueba_behavioral_alerts (+ occurrences, bridge row)     0053  (ueba-behavioral-alerts.md)
       3. evaluateUserEscalations   ─▶ ueba_risk_escalations                                  0054  (ueba-risk-escalation.md)
       progress / watermark         ─▶ ueba_risk_pipeline_progress                            0055  (ueba-risk-pipeline.md)
  └─ API: /api/ueba/risk/*, /api/ueba/anomalies, /api/ueba/persistent-anomalies, /api/ueba/escalations,
          /api/ueba/users/:userId/summary, /api/ueba/alerts*                                 (ueba-risk-pipeline.md)
```

Observations are now produced by the daily detection job (`UEBA_DETECTION_JOB_ENABLED`,
[`ueba-detection-job.md`](ueba-detection-job.md)); the "no observation producer" gap below is closed.

## The contract, field by field

| Baseline output (`getStatisticalInputs`) | Detection input | Rule |
|---|---|---|
| `user_id` (canonical, lower-case `domain\user`, ≤ 256) | `user_id` (≤ 128) | Same canonical id on both sides. Ids over 128 characters are refused (`user_id_too_long`); none are expected from Windows accounts. |
| `activity_type` + `metric_key` | `activity_type` | `total` → the activity type itself (`file_access`); any other metric → `<activity_type>:<metric_key>` (`file_access:type:docx`). Over 128 characters: prefix + stable hash. So two metrics never share an anomaly row or an episode, and per-activity threshold / persistence overrides keyed `file_access` apply to the headline metric. |
| `baseline_mean`, `baseline_standard_deviation` of a **daily count** | same names | Copied. A `null` standard deviation is refused (`baseline_stddev_missing`), never turned into 0. |
| `sample_count` = days (core: days since first event; specialized: *observed* days) | `sample_count` | Same unit as the detector's `minSampleCount` (10). A 7-day window makes a `ready` baseline that the detector still reports as `INSUFFICIENT_DATA` — by design. |
| `observation_window { start, end, days, tz }` | `baseline_window { start, end }` | Echoed. `tz` decides what "one day" is for the observation. |
| statuses `ready` / `insufficient_data` / `inactive`; module `unavailable` / `unconfigured` | — | Only rows of a `ready` baseline (core) or a `ready` module (specialized) are ever scored; otherwise `{ scored: false, reason: 'baseline_not_ready' }`. Nothing is stored for them. |
| — | `observed_value`, `window` | Supplied by the caller: the count of that metric for **one completed local day** (in the baseline's `tz`, 23–25 h across DST), starting at or after the baseline window's end (`window_inside_baseline` otherwise), and not in the future (`day_not_complete`). |
| — | `occurred_at` (anomaly row) | The day's end. Re-scoring a day is idempotent: the first classification is kept and persistence counts are re-derived, never incremented. |

Statistical statuses that cannot be classified (`INSUFFICIENT_DATA`, `ZERO_VARIANCE`, `INVALID_INPUT`) are
stored as such by Round 2 and never counted toward persistence (tested end to end).

Clock conventions differ between the halves (`now` is a `Date` in the baseline layer, a function returning a
`Date` in the detection layer); the adapter takes a `Date` and converts.

### Persistence rules must match daily observations

Baselines describe **daily** counts, so a metric yields at most one observation per day. The persistence
defaults (3 anomalies within 86 400 s) were designed for sub-daily observations and **can never be met** by
daily ones. `scoreBaselineObservation` reports this as `persistence_reachable: false`. For daily baselines set,
for both the scoring caller and the sweeper (they must use the same rules):

```
UEBA_PERSISTENCE_WINDOW_SECONDS=604800   # 7 days
UEBA_PERSISTENCE_MIN_ANOMALIES=3
```

This was left as configuration rather than a changed default, so Round 3's documented defaults and tests
stand. Deciding the production values is open.

## What was changed during integration

| Change | Why |
|---|---|
| Migrations renumbered 0044–0048, SQL byte-identical | `main` already uses 0036–0043. See below. |
| `normalize.js`: print outcome `allowed` → `print.allowed` | `main`'s 0038 added the outcome after the foundation branch was cut; allowed prints were becoming `other.unknown`. No hosted rows were affected (print rows synced: 0 as of 2026-10-22). |
| `liveness.js`: 5-minute per-endpoint back-off after a failed write | A failed write (e.g. migration missing) was retried — with a full `policies` read — and logged on **every** 30 s heartbeat. Still logged (`[ueba-liveness]`), still never blocks or fails the heartbeat (`void recordUebaLiveness(...)`, not awaited, never throws). |
| `uebaPersistenceSweeper.js`: in-flight guard | The sync and baseline schedulers never overlap runs; the sweeper could. |
| `index.js`, `.env.example`, `README.md` | Both halves registered once; settings from both branches, no duplicates. |
| `detectionAdapter.js` + `test/uebaIntegration.test.js` | The missing link and its tests. |

## Background jobs (all opt-in, registered once in `src/index.js`)

| Job | Enable with | Needs | Overlap guard |
|---|---|---|---|
| event sync | `UEBA_SYNC_ENABLED=true` | 0044 | yes |
| baseline refresh (+ liveness pruning) | `UEBA_BASELINE_REFRESH_ENABLED=true` | 0045, 0046 | yes |
| persistence sweep | `UEBA_PERSISTENCE_SWEEPER_ENABLED=true` | 0047, 0048 | yes (added) |
| heartbeat liveness write | always (heartbeat route) | 0046 | per-hour cache + failure back-off |
| daily detection (added later) | `UEBA_DETECTION_JOB_ENABLED=true` | 0047–0051 | DB lease `ueba_daily_detection` |
| risk pipeline: score → alerts → escalation (completion Phase 5) | `UEBA_RISK_JOB_ENABLED=true` (+ `UEBA_RISK_INTERVAL_SECONDS`, `UEBA_RISK_USER_BATCH`, `UEBA_RISK_MAX_BATCHES`, `UEBA_RISK_LOCK_TTL_SECONDS`, `UEBA_RISK_INITIAL_DELAY_SECONDS`, `UEBA_RISK_STOP_TIMEOUT_SECONDS`; engine settings `UEBA_RISK_*`, `UEBA_ALERT_*`, `UEBA_RISK_ESCALATION_POLICY`) | 0052–0055 | DB lease `ueba_risk_scoring` |

There is **no** job that produces observations (see limitations). The server has no graceful-shutdown hook
today; every timer is `unref()`'d.

## Migrations

| New | Was | Depends on | Hosted (read-only check, 2026-10-22) |
|---|---|---|---|
| `0044_ueba_foundation.sql` | `0036_ueba_foundation.sql` | 0007–0031 source tables, `current_user_role()` | objects present; 30 659 `ueba_events` |
| `0045_ueba_baselines.sql` | `0037_ueba_baselines.sql` | 0044 | objects present; 2 baselines |
| `0046_ueba_specialized_baselines.sql` | `0043_ueba_specialized_baselines.sql` | 0045, `audit_logs`, `endpoints` | objects present, final 20-arg `ueba_baseline_store` |
| `0047_ueba_anomaly_results.sql` | `0039_ueba_anomaly_results.sql` | `session_meets_role_requirements()` | table present, 0 rows |
| `0048_ueba_persistent_anomalies.sql` | `0040_ueba_persistent_anomalies.sql` | 0047 | **not applied** |

Order rationale: the two chains are independent (0047/0048 do not reference baseline objects), so both
orders are valid. This one puts the only migration hosted is missing last, keeping hosted history contiguous.

Idempotency: every file uses `if not exists` / `create or replace` / `drop … if exists` and re-applies
cleanly **in order** (tested: 0044–0047 with data, then 0048, then all five again). Two caveats:
re-running **0045 alone** after 0046 would put back 0045's `ueba_baseline_get` body and add the old
`ueba_baseline_store`/`ueba_baseline_candidates` overloads until 0046 runs again; and 0046 rewrites
`audit_logs_action_check` with the full list of actions — any action added to `audit_logs` later must
restate that list (no action was added on `main` since 0018).

### Hosted deployment plan (NOT executed)

Hosted migration history (`supabase_migrations.schema_migrations`) could not be read: this environment has
only the REST API (service-role key); the CLI is not linked and no database password is available. The
UEBA objects were evidently created outside the numbered history (their old numbers collide with `main`'s).

1. Read the ledger: `supabase link` then `supabase migration list`, or in the SQL editor
   `select version, name from supabase_migrations.schema_migrations order by version;`
2. If 0044–0047 are absent from it and the schema matches (function signatures were checked read-only and
   match), record them without running: `supabase migration repair --status applied 0044 0045 0046 0047`.
3. Apply 0048 only (`supabase db push`, or the SQL editor then `repair --status applied 0048`).
4. Only then set `UEBA_PERSISTENCE_SWEEPER_ENABLED=true` (and the persistence window above).

## Known gaps and limitations

- **No observation producer.** Nothing yet computes a user's completed-day count per metric with exactly the
  baseline's semantics (bad-timestamp exclusion, top-N folding into `__other__`, specialized gap rules,
  working-hours for after-hours) and calls `scoreBaselineObservation` on a schedule. That needs a SQL
  function mirroring `ueba_baseline_aggregate` / `ueba_specialized_aggregate` for one day — a separate task.
- **No customer-profile or authentication telemetry** exists in Aegis. `customer_profile_access` reports
  `unavailable / no_source`; `authentication_activity` has no baseline module. Nothing was simulated.
- After-hours stays `unconfigured` until working hours are set; daily-activity quiet days are verified zeros
  only from liveness evidence, which accumulates from deployment (hosted: since 2026-10-20).
- `browser_upload_events`, `pii_scan_events`, `phishing_url_events` carry no user, so they never reach a
  user's baseline; `main`'s newer USB, Bluetooth and network event tables are not ingested by UEBA.
- **Access policy mismatch (decision needed):** `ueba_events` / baselines are readable by
  admin/auditor/super_admin only, but `ueba_anomaly_results` and `ueba_persistent_anomalies` are readable by
  **any** authenticated role (`session_meets_role_requirements()`), although they name people and describe
  their behaviour. Left unchanged here; aligning them is a one-policy forward migration.
- No API routes for anomaly results or episodes; no risk score, behavioural alerts or escalation.
  *(Update 2026-12-09: the risk score, behavioural alerts, escalation, their job and the API routes for
  anomalies, episodes, scores, alerts and escalations now exist (completion Phases 2-5); see
  [`ueba-risk-pipeline.md`](ueba-risk-pipeline.md). The access-policy mismatch above was resolved by 0050.)*
