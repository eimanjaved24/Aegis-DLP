# UEBA-Lite — Persistent Anomaly Detection (Round 3)

**Code:** `manager/server/src/lib/ueba/` — `persistenceConfig.js`, `persistentAnomaly.js` (exported from `index.js`); `manager/server/src/lib/uebaPersistenceSweeper.js`
**Migration:** `manager/supabase/migrations/0048_ueba_persistent_anomalies.sql`
**Tests:** `manager/server/test/uebaPersistence*.test.js`, `test/helpers/uebaPersistenceDb.js`
**Builds on:** [`ueba-anomaly-contract.md`](ueba-anomaly-contract.md) (Round 2) and [`ueba-statistical-contract.md`](ueba-statistical-contract.md) (Round 1). Nothing from those rounds was changed.

**Scope:** decide whether anomalous behaviour is *repeated or sustained* for one user and one activity, and keep that as a record a later round can read. Not here: user risk score, behavioural alerts, escalation, baselines, z-scores, a second classifier, API routes.

```js
const { analyzeBehavior, detectAnomaly, processAnomaly } = require('./lib/ueba');

const statistical = analyzeBehavior(observation, baseline);          // Round 1
const anomaly = detectAnomaly(statistical);                          // Round 2
const outcome = await processAnomaly(supabase, anomaly);             // Round 3: stores + evaluates
// outcome.persistence is the record for the next round (or null)
```

## 1. How counting stays correct

The count is **never incremented**. `processAnomaly` first stores the Round 2 result (Round 2's idempotent insert: one row per `user_id + activity_type + occurred_at`, first classification wins), then calls the SQL function `ueba_evaluate_persistence`, which **re-derives** the episode from stored rows in one transaction:

> qualifying results of this user + activity, with `now − window < occurred_at ≤ now`, level in the counted levels, and not already claimed by a *different* episode.

Consequences:

| Situation | Why it is safe |
|---|---|
| Same anomaly processed twice / duplicate delivery | Same stored row → same count; the evaluation reports `changed: false` and writes nothing |
| Delayed event | Counted if its time is inside the window; ignored if already outside it |
| Out-of-order events | The count does not depend on arrival order |
| Process restart | No state is kept in the Node process |
| Store succeeds, evaluation fails | The result is on record; `processAnomaly` returns `{ processed: false, stored: true, stage: 'evaluate' }`; a retry (always safe) or the next sweep repairs the episode |
| Two workers for the same user + activity | A transaction-scoped advisory lock serialises them; a partial unique index allows only one open episode |

A result belongs to **at most one** episode (`ueba_persistent_anomaly_members.anomaly_result_id` is UNIQUE), so a recovered episode's anomalies can never be counted toward the next one.

## 2. Identity

An episode is identified by **`user_id` + `activity_type`**. Activities and users never mix. The classification is part of the record (`latest_anomaly_level`, plus `anomalous_count` / `suspicious_count`). **`device_id` is not used: Round 2 results do not carry one** (see limitations).

## 3. Rules and defaults (`persistenceConfig.js`, all configurable)

| Rule | Default | Meaning |
|---|---|---|
| `windowSeconds` | 86400 (24 h) | Rolling window: lower bound exclusive, upper inclusive. 60 s – 30 days |
| `minAnomalies` | 3 | Qualifying anomalies needed. **Minimum 2**: one anomaly is never persistent |
| `countedLevels` | `['ANOMALOUS']` | Add `'SUSPICIOUS'` to let suspicious observations count. `NORMAL`, `INSUFFICIENT_DATA`, `ZERO_VARIANCE`, `INVALID_INPUT` can never count |
| `minDistinctPeriods` | 1 (off) | Anomalies must fall in at least this many distinct fixed UTC periods |
| `periodSeconds` | 3600 | Length of such a period (epoch-aligned buckets; no user working hours assumed) |
| `recoveryNormalObservations` | 3 | Consecutive NORMAL observations after the last anomaly = recovered |

Overrides: `resolvePersistenceConfig({ rules, activityRules })` or environment variables (`.env.example`): `UEBA_PERSISTENCE_WINDOW_SECONDS`, `_MIN_ANOMALIES`, `_COUNT_SUSPICIOUS`, `_RECOVERY_NORMALS`, `_PERIOD_SECONDS`, `_MIN_DISTINCT_PERIODS`, `_ACTIVITY_RULES` (JSON). Invalid values throw; a period rule the window can never satisfy is refused. Per-activity rules inherit the global ones.

## 4. States and transitions

| State | Meaning | Enters when | Leaves when |
|---|---|---|---|
| `TRACKING` | ≥ 1 qualifying anomaly in the window, threshold not reached | first qualifying anomaly with no open episode | threshold met → `PERSISTENT`; no qualifying anomaly left in window → `EXPIRED` |
| `PERSISTENT` | `count ≥ minAnomalies` **and** anomalies in `≥ minDistinctPeriods` periods | the evaluation that meets the rule | `RECOVERED` (enough NORMALs after the last anomaly) or `EXPIRED` (no qualifying anomaly left in window) |
| `RECOVERED` | closed, `close_reason = returned_to_normal` | `recoveryNormalObservations` consecutive NORMALs after the last anomaly — **only for episodes that are or were persistent** | never (terminal) |
| `EXPIRED` | closed, `close_reason = window_elapsed` | window holds no qualifying anomaly (e.g. events stopped) | never (terminal) |

Notes:
- Once `PERSISTENT`, an episode stays so while at least one qualifying anomaly remains in the window, even if the window count drops below the threshold (no flapping). It ends by recovery or expiry.
- A `TRACKING` episode is *not* reset by NORMAL observations in between: anomalies with normals between them still add up inside the window. It only ends by expiry.
- Closed episodes are never deleted or rewritten and keep their members. A later anomaly starts a **new** episode with a new `persistence_id`; a result older than the newest closed episode's `last_detected_at` (a late arrival) is history and does not start one.
- `INSUFFICIENT_DATA`, `ZERO_VARIANCE`, `INVALID_INPUT` are stored (Round 2 policy) but neither count nor recover.
- Nothing stays active forever: expiry is time-window based and evaluated on every event **and** by the scheduled sweep.
- `transition` values returned by an evaluation: `created`, `became_persistent`, `updated`, `recovered`, `expired`, or `null` (nothing changed).

## 5. Database (migration 0048)

- `ueba_persistent_anomalies` — one row per episode; fields in section 7. Check constraints enforce coherence (state vs `closed_at`/`close_reason`, count split, ordering, threshold ≥ 2).
- `ueba_persistent_anomaly_members(persistence_id, anomaly_result_id, added_at)` — evidence links to `ueba_anomaly_results`; no raw event content is copied.
- Indexes: one open episode per `(user_id, activity_type)` (partial unique); open-episode sweep by `last_detected_at`; `PERSISTENT` list; closed-episode watermark; per-user history; and `ueba_anomaly_results_flagged_key_idx` (partial, `user_id, activity_type, occurred_at` for SUSPICIOUS/ANOMALOUS) which serves the window count.
- Function `ueba_evaluate_persistence(...)`: parameters validated in the database too; evaluation time is a parameter (never `now()`); `EXECUTE` only for `service_role`.
- RLS/grants as 0047: authenticated + `session_meets_role_requirements()` may read; no client write policy; anon/public revoked.
- All timestamps are `timestamptz` (UTC). `observation_window_*` is the window of the evaluation that last *changed* the row (unchanged evaluations write nothing).

## 6. Service contract (`require('./lib/ueba')`)

| Function | Returns |
|---|---|
| `processAnomaly(supabase, anomalyResult, { config, now, sourceEventId })` | `{ processed, stored, evaluated, reason, stage?, error?, transition, changed, persistence }` |
| `evaluatePersistence(supabase, { userId, activityType }, { config, now })` | `{ evaluated, reason, transition, changed, persistence }` (expiry/recovery check for one key) |
| `evaluateOpenPersistence(supabase, { limit, config, now })` | `{ listed, evaluated, changed, failed, transitions, error }` (bounded sweep, oldest `last_detected_at` first, default 200, max 1000) |
| `getPersistenceState(supabase, userId, { activityType, statuses, limit })` | `{ records, error }`, newest episode first |
| `listActivePersistentAnomalies(supabase, { activityType, includeTracking, limit })` | `{ records, error }`, `PERSISTENT` only unless `includeTracking` |
| `getAnomalyActivity(supabase, { userId, activityType?, windowSeconds, levels?, now })` | `{ count, most_recent_at, window_start, window_end, error }` — independent observations in the window |

`processAnomaly` reason codes (`processed: false` unless noted): `not_an_anomaly_result`, `invalid_anomaly_status`, `no_identity`, `no_event_time`, `db_error` (with `stage` `store` or `evaluate`). `processed: true, evaluated: false`: `level_not_counted` (SUSPICIOUS not configured to count), `unclassified_level` (INSUFFICIENT_DATA / ZERO_VARIANCE / INVALID_INPUT). Bad *data* never throws; bad options or arguments throw `TypeError`. Callers log reason/stage codes, never values.

**Scheduled evaluation:** `startUebaPersistenceSweeper(supabase)` (same pattern as the offline sweeper) is wired in `src/index.js` but **opt-in**: `UEBA_PERSISTENCE_SWEEPER_ENABLED=true` (+ `_SWEEP_INTERVAL_SECONDS`, default 300; `_SWEEP_BATCH`, default 200). No API routes were added: nothing in the current architecture needs them yet.

## 7. Output contract for Round 4 (risk scoring)

Every function above returns persistence records of exactly this shape (`PERSISTENCE_RECORD_FIELDS`, frozen objects, all times ISO 8601 UTC):

| Field | Type | Meaning |
|---|---|---|
| `persistence_id` | uuid | episode id (new id for every new episode) |
| `user_id`, `activity_type` | string | identity |
| `status` | `TRACKING` \| `PERSISTENT` \| `RECOVERED` \| `EXPIRED` | |
| `is_active` | boolean | status is TRACKING or PERSISTENT |
| `is_persistent` | boolean | status is PERSISTENT |
| `first_detected_at`, `last_detected_at` | time | earliest / latest qualifying anomaly of the whole episode |
| `became_persistent_at` | time \| null | when the rule was first met |
| `closed_at`, `close_reason` | time/`returned_to_normal`/`window_elapsed` \| null | when the closure was *noticed*, and why |
| `observation_window_start`, `observation_window_end` | time | window of the last change |
| `window_seconds`, `persistence_threshold`, `min_distinct_periods` | int | the rule it was evaluated under |
| `qualifying_anomaly_count` | int | independent qualifying anomalies in that window |
| `anomalous_count`, `suspicious_count` | int | split of the count above |
| `distinct_period_count` | int | distinct periods those anomalies span |
| `total_anomaly_count` | int | all anomalies ever attached to the episode |
| `latest_anomaly_level` | `SUSPICIOUS` \| `ANOMALOUS` | level of the most recent anomaly |
| `latest_anomaly_result_id` | uuid \| null | its row in `ueba_anomaly_results` |
| `created_at`, `updated_at` | time | |

Evidence: `ueba_persistent_anomaly_members` joined to `ueba_anomaly_results`. Round 4 should **read** these records (usually `listActivePersistentAnomalies`) and must not re-count anomalies; run `evaluateOpenPersistence` first if a read must reflect elapsed time. Suggested inputs for a score: `status`, `qualifying_anomaly_count` vs `persistence_threshold`, `anomalous_count`, duration `last_detected_at − first_detected_at`, `latest_anomaly_level`.

## 8. Contract assumptions that need integration testing

- Teammate 1's baseline engine must feed `analyzeBehavior()`; nothing here depends on their storage. **Nothing calls `processAnomaly` automatically yet** — the final integration layer must call it for each classified observation, with a stable observation time (`observed_at`, or the window end) per user + activity: that time is the idempotency key.
- Observation times must be comparable to the server clock. A result stamped in the future is stored but not counted until its time arrives.
- Observation granularity (hourly buckets vs per event) is not fixed by Round 1/2; the defaults (3 in 24 h) assume roughly hourly observations and must be revisited when real data flows.
- Migration 0048 (written as 0040) was verified on PGlite with all migrations applied, **not** on a live Supabase project. As of the integration (2026-10-22) the hosted project already has 0047 (anomaly results) but **not** 0048; apply 0048 before enabling the sweeper.

## 9. Known limitations

- No `device_id` (not in the Round 2 contract or table). Adding it needs a column in both tables and a key change.
- Recovery is measured from the episode's last anomaly. A late NORMAL observation that happened *before* a later anomaly does not retroactively split an episode (anomaly counting itself is order-independent).
- Two different events with the same user, activity and timestamp collapse into one observation (Round 2's key; `source_event_id` is not part of it).
- `closed_at` is when an evaluation noticed the closure, so it can lag by up to the sweep interval.
- The sweep handles at most `limit` open episodes per run (oldest first); beyond that, the rest wait for the next run.
- Concurrency control (advisory lock, partial unique index) is correct by construction but PGlite has one connection, so true parallel contention was not exercised.
- Defaults are not tuned on real data and the Round 2 evaluation harness has not been extended to persistence rules.
- The repo has no linter or type checker configured; syntax was checked with `node --check`.
