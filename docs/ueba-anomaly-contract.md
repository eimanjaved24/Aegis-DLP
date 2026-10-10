# UEBA-Lite — Anomaly Detection (Round 2)

**Code:** `manager/server/src/lib/ueba/` — `anomalyDetector.js`, `anomalyConfig.js`, `anomalyStore.js`
**Migration:** `manager/supabase/migrations/0039_ueba_anomaly_results.sql`
**Tests:** `manager/server/test/uebaAnomaly*.test.js`, `test/helpers/uebaAnomalyFixtures.js`
**Builds on:** [`ueba-statistical-contract.md`](ueba-statistical-contract.md) (Round 1). The detector never computes a z-score; it reads the result `analyzeBehavior()` already produced.

**Scope:** classify one statistical result as `NORMAL`, `SUSPICIOUS` or `ANOMALOUS`, and store the outcome so a later round can look at repeated behaviour. Not here: persistent-anomaly logic, user risk score, behavioural alerts, escalation, baseline generation.

```js
const { analyzeBehavior, detectAnomaly, saveAnomalyResult } = require('./lib/ueba');

const statistical = analyzeBehavior(observation, baseline);   // Round 1
const anomaly = detectAnomaly(statistical);                    // Round 2
await saveAnomalyResult(supabase, anomaly);                    // optional storage
```

## 1. Input: what the detector consumes

The result object of `analyzeBehavior()`. Fields actually read:

| Field | Used for |
|---|---|
| `statistical_status` | gate: only `VALID` is classified |
| `primary_score`, `method` | the signed score to classify and which threshold pair applies |
| `user_id`, `activity_type` | identity, and the per-activity threshold lookup |
| `observed_value`, `observed_at` / `observation_window`, `baseline_mean`, `baseline_standard_deviation`, `sample_count`, `deviation`, `deviation_direction`, `z_score` | copied through, never recalculated |

The detector depends on nothing else. A baseline produced by any engine works as long as `analyzeBehavior()` accepts it, so integrating the real baseline engine requires no change here.

## 2. Classification rules

Applied to `|primary_score|`, both directions count:

| Condition | `anomaly_level` |
|---|---|
| `\|s\| < suspicious` | `NORMAL` |
| `suspicious <= \|s\| < anomalous` | `SUSPICIOUS` |
| `\|s\| >= anomalous` | `ANOMALOUS` |

- The lower bound of each band is inclusive; comparisons are exact (no epsilon). A score that is mathematically 3 but computed as `2.9999999999999996` is `SUSPICIOUS`; this is covered by a test.
- `-3.4` is as anomalous as `+3.4`. The signed `primary_score`, `z_score` and `deviation_direction` (`above`/`below`/`equal`) are preserved so consumers know which way behaviour moved. `absolute_score` is the magnitude that was compared.
- `method` selects the threshold pair, because the scores are not equivalent: plain z (`zscore`) and median/MAD robust z (`robust_z`) have separate pairs.

### Statuses that are not classified

A missing or unreliable baseline is **never** reported as an anomaly.

| Round 1 status | `anomaly_level` | `reason` |
|---|---|---|
| `INSUFFICIENT_DATA` | `INSUFFICIENT_DATA` | `baseline_not_reliable_yet` |
| `ZERO_VARIANCE` | `ZERO_VARIANCE` (deviation and direction kept) | `zero_variance_not_classified` |
| `INVALID_INPUT` | `INVALID_INPUT` | `statistical_result_invalid` |
| missing/unknown status | `INVALID_INPUT` | `statistical_status.unrecognized` |
| not an object | `INVALID_INPUT` | `statistical_result.not_an_object` |
| `VALID` but score missing / NaN / infinite / not a number | `INVALID_INPUT` | `statistical_result.primary_score.not_finite` |
| `VALID` but bad `user_id` / `activity_type` / `method` | `INVALID_INPUT` | `statistical_result.<field>.invalid` |

The detector never throws on bad data and never lets NaN/Infinity into its output (non-finite numbers are echoed as `null`). It throws `TypeError` only for programmer errors (bad `config`, `now` or `options`).

**Known limitation:** a user whose baseline is perfectly constant (σ = 0) and who suddenly deviates is `ZERO_VARIANCE`, not an anomaly, because z is undefined. Whether that should count is a later decision; the deviation and direction are in the result for it.

## 3. Output

Every result has the same keys, valid or not (frozen object).

| Field | Meaning |
|---|---|
| `user_id`, `activity_type`, `observed_value`, `observed_at`, `observation_window` | echoed (only if well formed) |
| `baseline_mean`, `baseline_standard_deviation`, `sample_count`, `deviation`, `deviation_direction`, `z_score` | copied from the statistical result (`z_score` stays the plain signed z) |
| `method`, `primary_score`, `absolute_score` | the score that was classified; `null` when not classified |
| `anomaly_level` | `NORMAL` \| `SUSPICIOUS` \| `ANOMALOUS` \| `INSUFFICIENT_DATA` \| `ZERO_VARIANCE` \| `INVALID_INPUT` |
| `threshold_used` | `{ method, suspicious, anomalous, source }`; `source` is `default` or `activity_override`; `null` when not classified |
| `statistical_status` | the Round 1 status that was seen |
| `reason` | code for the non-classified levels, otherwise `null` |
| `calculated_at` | ISO time from the injected clock (`options.now`) |

Anomaly level and alert severity are deliberately separate concepts: there is no severity, risk score or alert field here, and a test enforces it.

## 4. Thresholds and configuration

Thresholds exist only in `anomalyConfig.js` and the environment, never in the detector or the statistics layer. They are initial, **untuned** defaults.

| Method | suspicious | anomalous |
|---|---|---|
| `zscore` | 2 | 3 |
| `robust_z` | 2.5 | 3.5 |

The project spec names a single default threshold of 2.5 for plain z; here it falls inside the suspicious band (2–3). Mention this to the supervisor if the single-threshold wording matters.

Environment (all optional; documented in `manager/server/.env.example`):

```text
UEBA_ZSCORE_SUSPICIOUS / UEBA_ZSCORE_ANOMALOUS
UEBA_ROBUST_Z_SUSPICIOUS / UEBA_ROBUST_Z_ANOMALOUS
UEBA_ACTIVITY_THRESHOLDS   JSON: { "<activity_type>": { "<method>": { "suspicious": n, "anomalous": n } } }
```

Load with `loadAnomalyConfigFromEnv()` and pass it as `detectAnomaly(stat, { config })`; with no `config` the defaults apply. A pair must be finite, `suspicious > 0` and `anomalous > suspicious`. **Invalid values throw; they are never silently replaced by defaults.**

One detector serves every activity type (`application_usage`, `file_access`, `clipboard_activity`, `customer_profile_access`, `authentication/activity`, `after_hours_activity`, `other_security_activity`, or anything else). Per-activity thresholds are optional overrides per method; an override for one method never affects the other. Activity names are looked up with `hasOwnProperty`, so names such as `constructor` cannot hit inherited properties.

## 5. Storage

Table `public.ueba_anomaly_results` (migration **0039**; 0037–0038 are left free for parallel work — renumber if 0039 is taken at merge time).

- **Every level is stored**, including `NORMAL`. "Consecutive anomalies" can only be answered if the normal observations that break a streak are on record, and a missing baseline must show up as such, not as a gap.
- One row per `(user_id, activity_type, occurred_at)`, where `occurred_at` is the observation time or the end of its window. Saving the same observation twice is a no-op (**first classification wins**).
- Only numbers and codes are stored. No raw event content.
- The database itself enforces integrity: the level must agree with the score and thresholds, classified rows are complete, non-classified rows carry no score, no NaN/Infinity anywhere, windows are well formed.
- `source_event_id` is a nullable uuid with no foreign key, so it can point at the canonical UEBA event table without a hard dependency.
- RLS follows the repo pattern (migration 0031): authenticated + `session_meets_role_requirements()` can read; no write policy; anon/public revoked; only the server's service-role client writes.

Store API (`anomalyStore.js`, uses the server's supabase client, which the caller passes in):

| Function | Behaviour |
|---|---|
| `saveAnomalyResult(supabase, result, { sourceEventId })` | `{ saved: true }`, or `{ saved: false, reason }` for `no_identity`, `no_event_time`, `not_an_anomaly_result`, `db_error`. Nothing is silently dropped; log the reason code, not values. |
| `listAnomalyResults(supabase, { userId, activityType, levels, from, to, limit })` | Newest first. `userId` is required, `from` inclusive, `to` exclusive, `limit` default 100 and at most 1000. There is no unbounded scan. Bad arguments throw `TypeError`. |
| `anomalyResultToRow(result)` | Pure mapping, exported for tests and callers that batch. |

## 6. Authorization and security

- No HTTP route is added in this round; the service is internal. A route that exposes results (expected under the `/api/ueba` area) must use the existing authentication/role middleware, and return only the stored columns.
- Inputs are validated and never coerced; an invalid result is `INVALID_INPUT`, not an anomaly.
- The detector and store do no logging themselves. Callers should log level and reason codes using the server's `console.error('[ueba] …')` convention. No user data appears in reason codes.

## 7. What the persistent-anomaly round (Round 3) consumes

The rows of `ueba_anomaly_results`, ordered by `occurred_at`. How each planned question maps onto the table (these are descriptions, not implemented here):

| Question | Use |
|---|---|
| How many anomalies has this user generated? | count rows for `user_id` with `anomaly_level` in the flagged levels |
| How many in the last X hours? | the same, with `occurred_at >= now() - X` |
| How many were consecutive? | walk a user's rows in `occurred_at` order (per activity if wanted); a `NORMAL` row ends a streak, and the non-classified rows are visible so Round 3 decides whether they break a streak or are skipped |
| How many for the same activity? | filter on `activity_type` |
| When was the most recent anomaly? | max `occurred_at` among flagged rows (the partial index `ueba_anomaly_results_flagged_time_idx` serves this) |

`listAnomalyResults` is the bounded read primitive for these; counting and streak logic belong to Round 3.
