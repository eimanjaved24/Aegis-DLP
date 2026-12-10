# UEBA user risk score

UEBA completion, Phase 2. Item 13 of the UEBA-Lite spec. Design context:
[`UEBA_COMPLETION_MASTER_PLAN.md`](UEBA_COMPLETION_MASTER_PLAN.md) §9.

An explainable, user-level behavioural risk score from 0 to 100, derived only
from evidence the UEBA pipeline has already stored. It is **not** the
per-event DLP `risk_score` of the source tables and never reads it.

| Piece | Where |
|---|---|
| Configuration | `manager/server/src/lib/ueba/risk/riskConfig.js` |
| Scoring engine (pure) | `manager/server/src/lib/ueba/risk/riskScore.js` `computeUserRisk` |
| Evidence reads | `manager/server/src/lib/ueba/risk/riskInputs.js` |
| Storage | `manager/server/src/lib/ueba/risk/riskStore.js` |
| One-user orchestration | `manager/server/src/lib/ueba/risk/index.js` `scoreUser` |
| Schema | `manager/supabase/migrations/0052_ueba_user_risk_scores.sql` |

Phase 2 provides the engine and storage only. Nothing calls `scoreUser` on a
schedule yet; the job, API and dashboard are Phases 5 and 6.

> **Phase 5 update (2026-12-09).** This engine is now run by the opt-in risk job
> (`UEBA_RISK_JOB_ENABLED`, off by default) in the order score → alerts → escalation, and
> read through the `/api/ueba/...` routes; see [`ueba-risk-pipeline.md`](ueba-risk-pipeline.md).
> Nothing in this engine was changed.

## Evidence

| Source | Used as |
|---|---|
| `ueba_anomaly_results` rows with level `SUSPICIOUS` / `ANOMALOUS` and `window_start < occurred_at <= as_of` | anomaly evidence |
| same table, levels `NORMAL` / `SUSPICIOUS` / `ANOMALOUS` | only to decide whether the user was observed at all (`classified_count`) |
| `ueba_persistent_anomalies` episodes that were PERSISTENT at `as_of` | persistence evidence |

Unclassified levels (`INSUFFICIENT_DATA`, `ZERO_VARIANCE`, `INVALID_INPUT`)
never contribute. A missing baseline is not risk.

**Severity and confidence are derived.** Anomaly rows have no severity or
confidence column (migration 0047), so:

* severity = level weight × magnitude, where magnitude = `absolute_score /
  threshold_anomalous` of that same row, capped (a row exactly at its anomalous
  threshold has magnitude 1; the per-row threshold already accounts for
  `zscore` vs `robust_z` and per-activity overrides);
* confidence = `sample_count / fullConfidenceSamples`, capped at 1.
  `sample_count` is the number of baseline days behind the row's mean and
  standard deviation, so an anomaly against a thin baseline counts less. A row
  without `sample_count` gets confidence 0 and is counted in
  `components.unknown_confidence`.

**Persistent as of `as_of`.** `became_persistent_at` and `closed_at` are
evaluation times (`p_now` of `ueba_evaluate_persistence`), not evidence times.
Members are added with `added_at = p_now` in the same evaluation, so the
evidence that made an episode persistent is the newest member added at or
before `became_persistent_at` (`persistence_trigger_at`). An episode counts at
`as_of` only when **all three** hold:

1. `persistence_trigger_at <= as_of` — it was persistent by then;
2. `closed_at` is null or `> as_of` — it was not closed by then;
3. `last_detected_at > as_of − window_seconds`, using the **episode's own**
   `window_seconds` — its rolling window still holds a qualifying anomaly.

Rule 3 is the persistence engine's own expiry rule (0048: no qualifying
anomaly left in the window → `EXPIRED`) applied at `as_of`, with the same
boundary (an anomaly exactly `window_seconds` old is outside). Without it, an
episode that nothing re-evaluates would count forever: the engine only
re-evaluates an episode when a new result for that same activity is stored,
or when the opt-in sweeper runs. A breakdown metric that drops out of the
baseline, for example, is never observed again. With rule 3 the score does
not depend on whether the sweeper runs; a test checks that the scores are
identical with and without it.

The rules are applied twice, identically: in SQL (`ueba_risk_inputs`) and
again in the engine (`acceptEpisode` in `riskScore.js`), so evidence passed in
any other way gets the same treatment. A test builds episodes exactly on each
boundary and checks that both layers accept the same set.

Because a closure is an evaluation time, an episode that **recovered** a few
hours after a day's end still counts for that day: conservative and
deterministic. It stops counting from the next scored day. Expiry has no such
lag, because rule 3 does not wait for the closure.

## Formula (scoring version 1)

```
per flagged row a:
  magnitude(a)  = min(absolute_score / threshold_anomalous, magnitudeCap)
  confidence(a) = min(1, sample_count / fullConfidenceSamples)        (0 if unknown)
  recency(a)    = 0.5 ^ (ageDays(a) / halfLifeDays)                    age to as_of
  x(a)          = levelWeight(level) × magnitude × confidence × recency × familyWeight

family(a)        = activity_type up to the first ':' (or '#' for hashed ids)
familyWeight     = aggregateFamilyWeight for overall_activity / daily_activity, else 1

F(family)        = min( Σ x(a) in the family, familyCap )
A                = Σ F(family)
P                = persistenceWeight × Σ familyWeight over families with a persistent episode
specificFamilies = non-aggregate families with F(family) + persistence(family)
                   >= diversityMinContribution
D                = min( 1 + diversityStep × max(0, specificFamilies − 1), diversityCap )
raw              = (A + P) × D
score            = round( 100 × (1 − e^(−raw / curveK)) )               0..100
```

| Level | Score (default bands) |
|---|---|
| low | 0–24 |
| medium | 25–49 |
| high | 50–74 |
| critical | 75–100 |

### How the requested factors map

| Factor | In the formula |
|---|---|
| Anomaly level | `levelWeight` |
| Score relative to threshold | `magnitude` |
| Confidence | `confidence` (baseline depth) |
| Frequency | `Σ x(a)` per family, bounded by `familyCap` |
| Persistence across days | `P` (episodes the persistence engine marked PERSISTENT: at least `minAnomalies` qualifying anomalies within its window — see below) |
| Recency | `recency` half-life decay |
| Distinct categories | diversity multiplier `D` |

**What "persistent" requires.** The engine's default rule (`persistenceConfig.js`)
is `minAnomalies` 3 within `windowSeconds`, and `minDistinctPeriods` is **1**: the
distinct-period rule is off unless configured, so the engine itself does not
require the anomalies to fall on different days. With daily detection, the
repetition across days comes from how detection runs: one result per activity
per completed day, deduplicated per `(user, activity, occurred_at)`. Three
anomalies therefore mean three different days. The detection job refuses to
start unless `windowSeconds > (minAnomalies − 1)` days
(`validateDailyPersistence`), so persistence is reachable with daily results.
Results written another way (several per day) could become persistent within
one day unless `UEBA_PERSISTENCE_MIN_DISTINCT_PERIODS` is raised.

A family counts toward diversity only if its own contribution (anomalies plus
persistence) is at least `diversityMinContribution` (default 0.25, a quarter
of one fresh, full-confidence ANOMALOUS row at its threshold; inclusive). A
faint trace of another behaviour, such as one 13-day-old SUSPICIOUS row worth
about 0.09, still adds its own contribution but does not raise the multiplier
for everything else. A persistent family (1.5) always counts. Setting 0
restores "any evidence counts". Each family in `components.families` records
`counts_for_diversity`.

## Defaults and environment

| Setting | Env variable | Default |
|---|---|---|
| Evidence window | `UEBA_RISK_WINDOW_DAYS` | 14 days |
| Recency half-life | `UEBA_RISK_HALF_LIFE_DAYS` | 7 days |
| SUSPICIOUS weight | `UEBA_RISK_SUSPICIOUS_WEIGHT` | 0.4 |
| ANOMALOUS weight | `UEBA_RISK_ANOMALOUS_WEIGHT` | 1 |
| Magnitude cap | `UEBA_RISK_MAGNITUDE_CAP` | 2 |
| Days for full confidence | `UEBA_RISK_FULL_CONFIDENCE_SAMPLES` | 21 |
| Per-family cap | `UEBA_RISK_FAMILY_CAP` | 3 |
| Aggregate family weight | `UEBA_RISK_AGGREGATE_FAMILY_WEIGHT` | 0.5 |
| Persistence weight | `UEBA_RISK_PERSISTENCE_WEIGHT` | 1.5 |
| Diversity step / cap | `UEBA_RISK_DIVERSITY_STEP` / `_CAP` | 0.15 / 1.6 |
| Min contribution for diversity | `UEBA_RISK_DIVERSITY_MIN_CONTRIBUTION` | 0.25 (0–100) |
| Curve constant k | `UEBA_RISK_CURVE_K` | 5 |
| Level bands | `UEBA_RISK_LEVELS` (JSON) | `{"medium":25,"high":50,"critical":75}` |
| Evidence rows per score | `UEBA_RISK_MAX_EVIDENCE_ROWS` | 2000 |

Invalid values throw when the configuration is loaded; they are never
silently replaced by defaults (same rule as `anomalyConfig.js`). Bands must be
integers with `1 <= medium < high < critical <= 100`; a SUSPICIOUS row may not
weigh more than an ANOMALOUS one.

A configuration passed in code (`scoreUser(..., { config })` or
`computeUserRisk(inputs, config)`) goes through the same `resolveRiskConfig`.
A **partial** object is completed with the defaults, and `{}` is the default
configuration. An **invalid** value throws a `TypeError` naming the setting
before any database access, so it can never produce a NaN score or be
reported as bad evidence. `config_hash` always describes the configuration
actually applied after completion.

Every stored score carries `scoring_version` (1) and `config_hash` (sha256
of the formula version and every parameter, key order independent). Change
`RISK_SCORING_VERSION` in `riskConfig.js` whenever the formula changes.

### Calibration (synthetic, default configuration)

| Scenario | Score | Level |
|---|---|---|
| Observed, nothing flagged | 0 | low |
| Nothing classifiable in the window | — | insufficient_data |
| 1 SUSPICIOUS today, \|z\| 2.5 | 6 | low |
| 1 ANOMALOUS today at its threshold | 18 | low |
| same, 10-day baseline | 9 | low |
| same, 13 days ago | 5 | low |
| 1 extreme ANOMALOUS, \|z\| 6 | 33 | medium |
| `file_access` + `overall_activity` anomalies the same day | 26 | medium |
| Persistent `file_access` (3 days) | 57 | high |
| Persistent `file_access` + one `clipboard_activity` anomaly | 70 | high |
| Persistent in two families + a third family's anomaly | 91 | critical |
| 40 breakdown metrics of one burst (family cap) | 45 | medium |

These are starting values chosen so that a single anomaly stays low,
persistence is needed for high, and breadth across behaviours plus
persistence reaches critical. They are not tuned on real data.

## No evidence, no invented risk

* A user with **no stored observation** is not scored and nothing is written
  (`scoreUser` returns `{ scored: false, reason: 'no_evidence' }`).
* A window with **no classified observation and no persistent episode** is
  stored as `status = 'insufficient_data'` with `score = null` and
  `risk_level = null` — never a 0. The database enforces that such a row has
  no score and no evidence counts.
* A score of **0** means the user was observed and nothing unusual was found.

## Duplicates cannot inflate a score

1. The anomaly store already keeps one row per `(user_id, activity_type,
   occurred_at)` (0047), and an anomaly result belongs to at most one episode
   (0048).
2. The engine counts every anomaly id and episode id once, even if passed
   twice (case-insensitive), and reports skipped duplicates.
3. One burst seen through many breakdown metrics of the same activity is
   bounded by `familyCap`; the aggregate families count at half weight and
   never add diversity; persistence counts families, not episodes.
4. Nothing is incremented. Every score is re-derived from the evidence, and
   summation order is fixed (rows sorted before summing), so the same evidence
   always gives the bit-identical result.
5. Storage is keyed by `(user_id, as_of, config_hash)` and carries an
   `evidence_hash`. Storing the same evidence again writes nothing; changed
   evidence for the same instant re-derives the row in place and increments
   `revision`. The write is one transaction serialised per user with an
   advisory lock, so concurrent writers produce one row.

## Storage (migration 0052)

`public.ueba_user_risk_scores` — history, one row per `(user_id, as_of,
config_hash)`:

| Column | Meaning |
|---|---|
| `user_id` | canonical account (`DOMAIN\user`), 1–128 chars |
| `as_of`, `window_start` | evidence instant (end of the latest scored local day) and window start |
| `status` | `scored` / `insufficient_data` |
| `score`, `risk_level` | 0–100 and its band; null when insufficient |
| `threshold_medium/high/critical` | bands in force; the database checks the level agrees with the score |
| `raw_score`, `anomaly_component`, `persistence_component`, `diversity_multiplier` | the formula's terms |
| `classified_count`, `flagged_count`, `anomalous_count`, `suspicious_count`, `persistent_episode_count`, `family_count` | evidence counts |
| `components` | explanation (≤ 8 KB): per-family totals, top 10 contributors with `anomaly_result_id`, persistent episodes, skipped rows, truncation, parameters |
| `evidence_hash`, `scoring_version`, `config_hash`, `revision` | identity and re-derivation tracking |
| `calculated_at`, `created_at`, `updated_at` | times |

Indexes: unique `(user_id, as_of, config_hash)`; `(user_id, as_of desc)`;
`(as_of desc)`.

`public.ueba_user_risk_state` — one row per user, the newest snapshot by
`as_of`: `latest_score_id`, `status`, `score`, `risk_level`, `as_of`,
`scoring_version`, `config_hash`, `level_since` (first `as_of` at the current
level), `previous_status/score/level/as_of` (the state this row replaced when it
last moved to a new snapshot), `updated_at`. An older snapshot (back-fill)
never moves the state backwards. Indexes: primary key `user_id`;
`(score desc nulls last, user_id)`; `(risk_level)`.

Functions (`service_role` only):

* `ueba_risk_inputs(user_id, as_of, window_seconds, max_rows)` — the bounded
  evidence read, newest rows first; `truncated` is reported when there are more
  than `max_rows` flagged rows.
* `ueba_risk_store(snapshot jsonb, now)` — the atomic write described above;
  returns `{snapshot, snapshot_changed, state_changed, previous, current}` for
  the escalation phase.

### Access

Single tenant: one Supabase project is one organisation; there is no tenant
column. Row level security is on for both tables with one SELECT policy each:
`current_user_role() in ('admin','auditor','super_admin') and
session_meets_role_requirements()` (the MFA mandate for admins), identical to
the other UEBA tables after 0050. `read_only` reads nothing. `anon` and
`public` have no privileges; `authenticated` cannot insert, update, delete or
truncate. Only the server (service role) writes.

## Using it

```js
const { scoreUser, loadRiskConfigFromEnv } = require('./lib/ueba');
const config = loadRiskConfigFromEnv();               // throws on invalid env
const r = await scoreUser(supabase, userId, { config }); // as_of = latest scored day
// r: { ok, scored, snapshot, snapshotChanged, stateChanged, previous, current }
//    | { ok: true, scored: false, reason: 'no_evidence' }
//    | { ok: false, stage: 'as_of'|'inputs'|'score'|'store', reason, error }
```

`scoreUser` never throws for data or database conditions; retrying is always
safe. Callers log stage and reason codes only, never user ids or values.

## Limitations

* **Customer profile access** has no data source yet, so that family never
  contributes; nothing is fabricated for it.
* **`ZERO_VARIANCE`** observations (a perfectly constant baseline followed by
  a change) are unclassified by the detector and therefore do not contribute.
  This is a known blind spot inherited from the anomaly layer.
* **Weights are uncalibrated on real data.** Change them through the
  environment; `config_hash` keeps old and new scores distinguishable.
* **Recovery lag.** A recovered episode keeps counting for the day it was
  closed (see "Persistent as of"), and stops on the next scored day. Expiry
  needs no closure (rule 3).
* **Scheduling.** No job runs the scorer yet (Phase 5). Scores are only as
  current as the detection job (`UEBA_DETECTION_JOB_ENABLED`, off by default).
  The persistence sweeper is not needed for expired episodes to stop counting.
  Without it, recovery is still only noticed when the activity is observed
  again.
* **Inactive users keep their last score as current.** `as_of` is the user's
  latest stored observation. A user who stops being observed (for example, an
  endpoint went offline) is not re-scored, so `ueba_user_risk_state` keeps
  their last score, at their last `as_of`, indefinitely: no new score,
  recency decay or expiry is applied. Display `as_of` next to every current
  score. Phase 5 adds the staleness/decay mechanism. `scoreUser` already
  accepts an explicit `asOf` (any instant up to now, for example the latest completed day end), and
  scoring that way applies recency decay and episode expiry. This is not
  caused by `insufficient_data`: a run that finds nothing classifiable does
  replace the current score.
* **Switching configuration changes which configuration the current state
  reflects.** Snapshots are keyed by `(user_id, as_of, config_hash)`, so
  scoring the same instant under configuration A, then B, then A again keeps
  all three results in history, but `ueba_user_risk_state` follows whichever
  configuration scored that instant **last** (A → B → A reports a state change
  at each step). Check `ueba_user_risk_state.config_hash` against the active
  configuration's hash before trusting a level. Run one configuration at a
  time in production.
* **Leaderboard ties** are ordered by score only in Phase 2; the Phase 5 API
  adds a stable keyset order.

## Tests

| File | Covers |
|---|---|
| `test/uebaRiskConfig.test.js` | defaults, validation, environment, hash, level bands |
| `test/uebaRiskScore.test.js` | each factor, caps, window, persistence-as-of (including each episode's own expiry window and its exact boundary), diversity threshold, partial/invalid config, malformed rows, duplicates, explanation, calibration; seeded property tests (bounds, determinism, order independence, monotonicity, recency, closed/expired episodes never counting) |
| `test/uebaRiskSchema.test.js` | migration 0052: idempotency, constraints, indexes, RLS (signed-in `read_only` sees nothing, `auditor` reads), grants |
| `test/uebaRiskStore.test.js` | `scoreUser` end to end on PGlite with the real persistence function: no-evidence, insufficient, scored → insufficient (history kept), idempotent reruns, concurrency, late evidence, state never backwards, config change, partial/invalid config, an episode whose activity stops being observed (with and without the sweeper), the EXPIRED lifecycle, SQL/JS episode-rule agreement at every boundary, truncation, failure reporting |
| `test/uebaIntegration.test.js` (changed) | 0052 added to the pinned UEBA migration list; the hosted-upgrade simulation (0044–0047 with data, then 0048 onwards, then all re-applied) now derives its exclusion list from that list, so it includes 0052 |
