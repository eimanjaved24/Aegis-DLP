# UEBA-Lite Round 2 — verification

> **Renumbered at integration (integration/ueba-round-3):** the migrations this historical report names were renamed to avoid collisions with `main`: `0036_ueba_foundation` -> `0044`, `0037_ueba_baselines` -> `0045`, `0043_ueba_specialized_baselines` -> `0046` (and Round 2/3 anomaly migrations `0039`/`0040` -> `0047`/`0048`). SQL unchanged. The report below is kept as written.

Scope: user baseline creation + activity, application-usage and file-access
baselines, refresh, API. No clipboard / customer-profile / after-hours / daily
baselines, z-scores, anomaly detection, risk scoring or alerts. Design, rules,
schema, API and the anomaly-engine contract: `docs/ueba-baselines.md`.

## What changed

| | |
|---|---|
| New migration | `manager/supabase/migrations/0037_ueba_baselines.sql` |
| New tables | `ueba_user_baselines`, `ueba_baseline_stats` |
| New indexes | `ueba_user_baselines_user_unique`, `ueba_user_baselines_next_refresh_idx`, `ueba_baseline_stats_lookup_idx` (+ PKs/uniques) |
| New SQL functions | `ueba_baseline_aggregate`, `ueba_baseline_store`, `ueba_baseline_get`, `ueba_baseline_candidates` (service role only) |
| New server code | `src/lib/ueba/baseline/{config,rules,repository,service,scheduler}.js`, `src/routes/uebaBaselines.js` |
| Modified | `src/index.js` (mount router, start refresh), `.env.example`, `test/uebaDb.test.js` (one assertion: "0036 is the last migration" → "0036 is in the chain") |
| New tests | `test/uebaBaselineRules.test.js`, `test/uebaBaselineDb.test.js`, `test/uebaBaselineRoutes.test.js`, `test/helpers/uebaBaselineDb.js` |
| Docs | `docs/ueba-baselines.md`, this file |
| Untouched | the agent, every agent ingest route, the Round 1 normalizer/sync/repository/routes, all existing migrations |
| Reused from Round 1 | `ueba_events` + its `(user_id, occurred_at)` indexes, quality flags, user canonicalisation, `UebaInputError`, auth middleware, RPC/service-role pattern, PGlite test harness |

## Automated tests

```
cd manager/server
npm test
```

| | Before | After |
|---|---|---|
| Tests | 390 | 488 |
| Passing | 390 | 488 |
| Failing | 0 | 0 |

98 new tests; no existing test failed. The only edit to an existing test is the
Round 1 assertion that 0036 is the *last* migration, which cannot stay true once
0037 exists.

| Spec area | Covered by |
|---|---|
| Valid user, first baseline, recalculation | `uebaBaselineDb` — header fields, conflict on second create, same id + revision bump + no stale statistics, stored window kept, cooldown |
| Insufficient data / inactive / new / never-seen | `uebaBaselineDb`, `uebaBaselineRules` — every rule boundary, no statistics persisted, nothing stored for unknown ids |
| Activity baseline | exact mean/stddev (hand-computed: 100 events over 16 days → 6.25 / 5), zero-filled missing days, categories, time blocks, outliers kept, time zone |
| Application baseline | repeated use, multiple apps, case-folding, unknown/blank name, top-N cap with lossless `__other__` |
| File baseline | repeated activity, operations/locations/types, missing category → `__unknown__`, 30,000-event volume, no paths/content in output |
| Data quality | duplicates (re-sync, direct insert), bad timestamps excluded + counted (direct and through the real normalizer), unresolved/missing user ids, insufficient samples |
| Contract | exact field set, filters, not-ready ⇒ no rows |
| Security / API | 401, no-profile 403, `read_only` 403, admin without MFA 403, auditor read-only, validation 400s, 404/409/429, cross-user isolation (also DB-level FK), response and error safety, RLS/grants/function privileges |
| Migration / performance | applies on top of 0001–0036 in PGlite; window query uses the user/time index (EXPLAIN); statistics rows bounded |
| Scheduler | builds missing, rebuilds only due, batch-bounded, per-user failure isolated |

Lint: the repository has no ESLint/TypeScript configuration, so there is no lint
or type check to run; every changed JS file passes `node --check`.

## Verification performed / not performed

* Performed: full suite on a clean install; the migration applied by PGlite
  (real PostgreSQL) on top of every earlier migration; baselines built from
  realistic synthetic event streams (ten active days, mixed categories, 30,000
  events, bad clocks, duplicates, two users, two time zones) with values checked
  against hand calculation; recalculation, insufficient-data, inactive and
  refresh paths.
* **Not performed:** a run against the real Supabase project or real agent data
  (not available in this session). Before relying on it: apply 0037, set
  `UEBA_BASELINE_REFRESH_ENABLED=true` (or `POST` one user), then
  `select user_id, status, status_reason, sample_count from ueba_user_baselines;`.
  Expect most users to be `insufficient_data` until days of history accumulate
  (Round 1 limit 7).

## Known limitations

See `docs/ueba-baselines.md` → "Known limitations". The ones that matter most for
Round 3: application usage is findings-only; distinct files cannot be counted;
no baseline history; creation/recalculation is not audit-logged.

## Remaining work (Round 3)

Clipboard frequency, customer-profile access, after-hours and daily-activity
baselines (each needs its own source data — Round 1 limits 2–3); consumption of
`ueba_baseline_stats` by the z-score / anomaly engine; baseline history if drift
analysis is wanted; audit-log entries for baseline writes.
