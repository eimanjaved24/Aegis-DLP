# UEBA-Lite — Statistical Foundation (Round 1)

**Code:** `manager/server/src/lib/ueba/` &nbsp;·&nbsp; **Tests:** `manager/server/test/ueba*.test.js` + `test/helpers/uebaFixtures.js`
**Scope:** compare one observation against one baseline and report *statistics*. It does **not** classify anything as normal / suspicious / anomalous, raise alerts, score users, or build baselines. Those are later rounds.

```js
const { analyzeBehavior } = require('./lib/ueba');

const result = analyzeBehavior(observation, baseline, { config, now });
```

`analyzeBehavior` is an internal service (no HTTP route). It is pure and deterministic, never throws on bad *data* (that is `INVALID_INPUT`), and never returns NaN/Infinity.

## 1. Input contract

The engine is independent of how any baseline producer stores or computes its data. It only needs plain objects with these fields.

### Observation (what just happened)

| Field | Type | Required | Notes |
|---|---|---|---|
| `user_id` | string | yes | 1–128 chars, no control characters |
| `activity_type` | string | yes | same rules; the engine does not restrict the vocabulary (see §5) |
| `observed_value` | number | yes | finite JS number; strings, `null`, booleans, `NaN`, `Infinity` are rejected, never coerced |
| `observed_at` | ISO 8601 string or `Date` | one of `observed_at` / `window` | string must carry `Z` or an offset; real calendar values only |
| `window` | `{ start, end }` | one of the two | same time rules; `start <= end` |

### Baseline (what is normal for this user and activity)

| Field | Type | Required | Notes |
|---|---|---|---|
| `baseline_mean` | number | **yes** | finite |
| `baseline_standard_deviation` | number | **yes** | finite, `>= 0` (0 is allowed and handled) |
| `sample_count` | integer | **yes** | `>= 0`; number of samples the mean/σ were computed from (e.g. days or hours). Same unit as `observed_value`'s bucket |
| `baseline_window` | `{ start, end }` | no | period the baseline covers; echoed, not used in the math |
| `user_id`, `activity_type` | string | no | if present they **must match** the observation, otherwise `INVALID_INPUT` (stops one user's baseline being applied to another) |
| `baseline_median` + `baseline_mad` | number, number `>= 0` | no | supply **both or neither**; enables the robust z-score |
| `baseline_percentiles` | `[{ p, value }]` | no | `p` in 0–100 strictly increasing, `value` non-decreasing, at least 2 knots; enables percentile rank |
| `baseline_transform` | `'none'` \| `'log1p'` | no (default `none`) | the space all baseline statistics are expressed in (see below) |

**`baseline_transform: 'log1p'`.** Count data is skewed. If the baseline producer computes its mean/σ/median/MAD/percentiles on `log1p(value)`, it declares `'log1p'`; the engine then applies `log1p` to `observed_value` so both sit in the same space. The engine never transforms baseline statistics. Deviation, z and the other scores are then in log space; the raw `observed_value` is still echoed, plus `transformed_observed_value`. An observed value `<= -1` is `INVALID_INPUT` under `log1p`.

## 2. Result

Every result has the same keys, valid or not (frozen object).

| Field | Meaning |
|---|---|
| `user_id`, `activity_type`, `observed_value`, `observed_at`, `observation_window` | echoed (only if they validated) |
| `transformed_observed_value` | observed value in the baseline's space |
| `baseline_mean`, `baseline_standard_deviation`, `sample_count`, `baseline_window`, `baseline_transform`, `min_sample_count` | what was used |
| `deviation` | `x − mean` (signed) |
| `absolute_deviation` | `\|x − mean\|` |
| `relative_deviation` | `deviation / \|mean\|`; `null` if the mean is ~0 |
| `deviation_direction` | `'above'` \| `'below'` \| `'equal'` |
| `z_score` | `(x − mean) / σ`; `null` when not defined (see §3) |
| `robust_z_score`, `robust_z_status` | `0.6745 · (x − median) / MAD`; status is a status below or `NOT_PROVIDED` |
| `percentile_rank`, `percentile_bound`, `percentile_status` | 0–100 rank; `percentile_bound` is `'at_most'`/`'at_least'` when x is outside the supplied knots (the rank is then a limit, not an estimate) |
| `method` | `'zscore'` (default) or `'robust_z'`: which score is primary |
| `primary_score` | `z_score` or `robust_z_score` according to `method` |
| `statistical_status` | status of the primary method (below) |
| `errors` | stable error codes when `INVALID_INPUT` (no values echoed), otherwise `[]` |
| `calculated_at` | ISO time from the injected clock |

There is deliberately **no** severity, anomaly or risk field.

## 3. Statuses and edge-case behaviour

`statistical_status` precedence when several apply: **`INVALID_INPUT` > `INSUFFICIENT_DATA` > `ZERO_VARIANCE` > `VALID`.**

| Situation | Status | Scores | Deviation fields |
|---|---|---|---|
| Any contract violation, or a non-finite outcome (overflow) | `INVALID_INPUT` | all `null` | `null` |
| `sample_count < minSampleCount` (default 10) | `INSUFFICIENT_DATA` | all `null` | reported |
| σ ≈ 0, observed == mean | `ZERO_VARIANCE` | `z_score = null` | `deviation = 0`, direction `equal` |
| σ ≈ 0, observed > mean | `ZERO_VARIANCE` | `z_score = null` | positive, direction `above` |
| σ ≈ 0, observed < mean | `ZERO_VARIANCE` | `z_score = null` | negative, direction `below` |
| otherwise | `VALID` | computed | reported |

Why `null` for zero variance rather than 0 or ±Infinity: z is mathematically undefined there; 0 would hide a real change from a constant baseline and Infinity would poison later arithmetic. The deviation and its direction are always available, so the anomaly round can decide what "differs from a perfectly constant baseline" means.

"≈ 0" means `σ <= max(1e-9, 1e-12 · |mean|)` (configurable); the relative part absorbs floating-point noise on large means. The same tolerance decides `equal`.

Robust z: MAD ≈ 0 gives `robust_z_status = ZERO_VARIANCE` with no silent fallback. If `method` is `robust_z` and the baseline has no median/MAD, the result is `INVALID_INPUT` (`baseline.median_mad.required_for_method`), never a quiet fall back to plain z.

## 4. Configuration (statistical layer only)

`options.config` overrides `DEFAULT_CONFIG` (invalid config throws `TypeError`; it is a programmer error):

| Key | Default | Meaning |
|---|---|---|
| `method` | `'zscore'` | primary score: `'zscore'` or `'robust_z'` |
| `minSampleCount` | `10` | minimum `sample_count` (matches the spec's 10-working-day warm-up) |
| `zeroVarianceAbsEpsilon` | `1e-9` | absolute zero-spread tolerance |
| `zeroVarianceRelEpsilon` | `1e-12` | relative zero-spread tolerance |

Anomaly thresholds (e.g. the spec's 2.5) are intentionally **not here**. They belong to Round 2 so the math layer never needs rewriting.

## 5. What the Baseline Engine must provide

Minimum, per (user, activity, time bucket) it wants analysed:

```text
user_id                       string   (recommended: always include; enables the mismatch guard)
activity_type                 string   (recommended: always include)
baseline_mean                 number
baseline_standard_deviation   number   (>= 0; population or sample σ, but say which and keep it consistent)
sample_count                  integer  (number of samples behind mean/σ)
baseline_window               {start,end}   (recommended)
```

Optional, each unlocks one extra score:

```text
baseline_median + baseline_mad   -> robust z-score (resists a poisoned baseline)
baseline_percentiles             -> percentile rank
baseline_transform = 'log1p'     -> only if ALL statistics were computed on log1p(value)
```

The baseline producer does **not** need to adopt this engine's internals. If its field names differ, a thin adapter on its side (or at the call site) maps them. Nothing here depends on how baselines are stored.

**`activity_type` vocabulary:** the engine accepts any valid string. To avoid a mapping layer later, use the same category names as the UEBA event model: `application_usage`, `file_access`, `clipboard_activity`, `customer_profile_access`, `authentication/activity`, `after_hours_activity`, `other_security_activity`.

## 6. Precision, rounding, security

- All arithmetic is IEEE-754 double precision and **nothing is rounded inside the calculation**. `roundForDisplay(value, decimals = 4)` exists for presentation or persistence only: half away from zero, never returns `-0`, returns `null` for non-finite input. Persist the unrounded value if later rounds will recompute from it.
- Inputs are validated at the boundary and never coerced. `NaN`/`Infinity` cannot enter, and a calculation that overflows to a non-finite value becomes `INVALID_INPUT`.
- The engine does no logging. Callers should log `result.errors` (codes only) with the server's `console.error('[ueba] …')` convention. Error codes contain no user data, and invalid identities are not echoed.
- Test fixtures (`test/helpers/uebaFixtures.js`) are illustrative numbers for tests only. No baseline data is created or stored.

## 7. Round 2 readiness

The anomaly-detection round can now build directly on `analyzeBehavior`:

- Read `primary_score` (or `z_score` / `robust_z_score` / `percentile_rank`) and compare it to **its own** thresholds for normal / suspicious / anomalous (the spec's default z threshold is 2.5, configurable).
- Use `statistical_status` as the gate: only `VALID` results are scored; `INSUFFICIENT_DATA` means "still warming up", `ZERO_VARIANCE` means "constant baseline, use `deviation_direction` and `absolute_deviation`", `INVALID_INPUT` is a data-quality problem to surface, not an anomaly.
- Persistent-anomaly logic (e.g. CUSUM) can consume a sequence of these results; the `method` field and optional baseline statistics were added so further methods can be introduced without changing the result shape.

Not implemented here, by design: anomaly classification, persistent anomaly detection, user risk score, behavioral alerts and escalation, and all baseline creation (application, file, clipboard, customer-profile, after-hours, daily activity).
