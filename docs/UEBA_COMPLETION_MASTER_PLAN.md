# UEBA Completion — Master Plan (Phase 1: audit and design)

Status: **Phase 1 complete — design only, nothing implemented.**
Audited revision: `main` at `e467e0d` (2026-12-06).
Scope: items 13–15 of the UEBA-Lite spec (User Risk Score, Behavioral Alert
Generation, Behavioral Risk Escalation) plus a dedicated SOC UEBA dashboard.
Companion checklist: [`UEBA_COMPLETION_CHECKLIST.md`](UEBA_COMPLETION_CHECKLIST.md).

Everything below marked **verified** was read in the source or run on this
revision. Everything marked **proposed** is design and does not exist yet.

---

## 1. Existing architecture (verified)

UEBA-Lite runs entirely inside the Express manager (`manager/server`) against
the Supabase Postgres database through the service-role supabase-js client
(`manager/server/src/lib/supabaseClient.js`). There is no agent-side UEBA code.

### 1.1 Pipeline

```
DLP source tables (file_events, print_events, browser_upload_events,
pii_scan_events, phishing_url_events, clipboard_events, screen_text_events)
   │  lib/ueba/sync.js  startUebaSync() → syncAll()
   │  RPC ueba_source_batch / ueba_ingest_batch (0044); normalize.js, identity.js
   ▼
public.ueba_events                      (0044; + customer-profile ingest 0046)
   │  lib/ueba/baseline/service.js  createBaseline / recalculateBaseline
   │  RPC ueba_baseline_aggregate (0045), ueba_specialized_aggregate (0046),
   │      ueba_baseline_store (0046 version supersedes 0045)
   ▼
public.ueba_user_baselines ─┬─ public.ueba_baseline_stats    (core: overall_activity,
                            │                                   application_usage, file_access)
                            └─ public.ueba_baseline_modules  (clipboard_frequency,
                                                              customer_profile_access,
                                                              after_hours, daily_activity)
   │  lib/ueba/observation/dailyObservation.js  getDailyObservations()
   │  RPC ueba_daily_observation (0049); syncCoverage.js gates unsynced days
   ▼
one observed value per (user, activity_type, metric_key, completed local day)
   │  lib/ueba/detectionAdapter.js  scoreBaselineObservation()
   │     → analyzeBehavior.js analyzeBehavior()   (statistics.js: computeDeviation,
   │                                               computeZScore, computeRobustZ)
   │     → anomalyDetector.js detectAnomaly()     (anomalyConfig.js thresholds)
   │     → persistentAnomaly.js processAnomaly()
   ▼
public.ueba_anomaly_results (0047)      every level stored, incl. NORMAL
   │  anomalyStore.js saveAnomalyResult()  upsert ON CONFLICT DO NOTHING
   │  RPC ueba_evaluate_persistence (0048)  re-derives episode in one transaction
   ▼
public.ueba_persistent_anomalies + public.ueba_persistent_anomaly_members (0048)
   ▲
   │  lib/uebaPersistenceSweeper.js  evaluateOpenPersistence()  (expiry / recovery)
   │
   ═══════════  END OF EXISTING PIPELINE  ═══════════
   ▼  (proposed attach point, §8–§10)
user risk score → behavioral alerts → risk escalation → dashboard
```

### 1.2 Driver: the daily detection job

`lib/ueba/detection/scheduler.js` `startUebaDetectionJob()` (started from
`src/index.js`) runs `detection/dailyDetection.js` `runDailyDetection()` in
bounded user batches under a database lease (`detection/lock.js` →
`ueba_job_lock_acquire/renew/release`, migration 0051, job name
`ueba_daily_detection`). After a fully drained run it calls the injected
`refresh` dependency (baseline refresh + liveness prune) and skips users that
still have unscored days. Comment at `detection/scheduler.js:37`: *"Not here:
risk scoring, alerts, escalation."*

### 1.3 Background jobs started in `src/index.js` (verified)

| Job | Module | Enabled by | Concurrency control |
|---|---|---|---|
| Offline sweeper | `lib/offlineSweeper.js` | always | in-process |
| Notifier (realtime on `alerts` INSERT) | `lib/notifier.js` | always | n/a |
| Network retention | `lib/networkRetention.js` | — | in-process |
| UEBA sync | `lib/ueba/sync.js` `startUebaSync` | env | in-process `running` flag |
| UEBA daily detection | `lib/ueba/detection/scheduler.js` | `UEBA_DETECTION_JOB_ENABLED` (default **false**) | DB lease (0051) + in-process |
| UEBA baseline refresh | `lib/ueba/baseline/scheduler.js` | `UEBA_BASELINE_REFRESH_ENABLED`; driven by detection job when that is on | — |
| UEBA persistence sweeper | `lib/uebaPersistenceSweeper.js` | `UEBA_PERSISTENCE_SWEEPER_ENABLED` (default **false**) | in-process `running` flag only (**no DB lease**) |

---

## 2. Verified completed components

| # | Component | Evidence |
|---|---|---|
| 1 | User baseline creation | `baseline/service.js` (`createBaseline`, `recalculateBaseline`, `getBaseline`, `getStatisticalInputs`), `baseline/repository.js`, table `ueba_user_baselines` |
| 2 | Activity baseline | `overall_activity` in `baseline/rules.js` (`CORE_TYPES`), `ueba_baseline_stats` |
| 3 | Application usage baseline | `application_usage` (metric keys `total`, `distinct_apps`, `app:<name>`, `app:__other__`) |
| 4 | File access baseline | `file_access` (`operation:*`, `location:*`, `type:*`) |
| 5 | Clipboard frequency baseline | module `clipboard_frequency` in `baseline/specialized.js` — counts **sensitive** clipboard events only (Aegis records clipboard events only for findings while the clipboard policy is on) |
| 6 | Customer profile access baseline | **Partial.** Contract + ingest exist (`customerProfile.js` `ingestCustomerProfileAccess`, RPC `ueba_ingest_profile_events`, 0046) but **no caller anywhere in `src/`**; module reports `unavailable` / `no_source` |
| 7 | After-hours baseline | module `after_hours`, `baseline/workingHours.js`, table `ueba_working_hours`, route `routes/uebaWorkingHours.js` |
| 8 | Daily activity baseline | module `daily_activity`; daily observation RPC `ueba_daily_observation` (0049) |
| 9 | Statistical deviation | `statistics.js` `computeDeviation`, `computeRelativeDeviation`, `computeDirection` |
| 10 | Z-score | `statistics.js` `computeZScore`, `computeRobustZ` (median/MAD, `MAD_SCALE = 0.6745`) |
| 11 | Anomaly detection | `anomalyDetector.js` `detectAnomaly`, `anomalyConfig.js`, `anomalyStore.js`, `detection/dailyDetection.js` |
| 12 | Persistent anomaly detection | `persistentAnomaly.js`, `persistenceConfig.js`, RPC `ueba_evaluate_persistence`, `uebaPersistenceSweeper.js` |

**Test run on this revision:** `node --test test/ueba*.test.js` → **714 tests,
713 pass, 1 fail.** The failure is
`uebaPipelineAcceptance.test.js` › *"local-day edges and a 25 h day are counted
exactly"*. Root cause (verified): the test calls `sync()` before
`enableSync()`, so `ueba_sync_state.enabled_at` takes the database's real
`now()` instead of the fixture date, and `observation/syncCoverage.js:31`
refuses the fixture day (2026-11-01) as `before_sync_coverage` once real time
passes 2026-11-01 + `backfillDays` (30). It is a **test time bomb** that started
failing on ~2026-11-06, not a pipeline defect. Fix is test-only (call
`enableSync()` first). Must be fixed before Phase 2 so the suite is a reliable
regression gate.

---

## 3. Missing components (verified absent)

| # | Component | Evidence of absence |
|---|---|---|
| 13 | User risk score | No table, no code. The only `risk_score` in UEBA code is the per-event DLP value copied into `ueba_events.metadata` (§5). |
| 14 | Behavioral alert generation | Nothing in `lib/ueba/` writes `alerts` or `incidents`; `persistentAnomaly.js:12` "does not raise alerts". |
| 15 | Behavioral risk escalation | No code, no table. |
| — | UEBA read API for anomalies / episodes | **No route** exposes `ueba_anomaly_results` or `ueba_persistent_anomalies`; existing UEBA routes cover only events, activity buckets, baselines, working hours. |
| — | SOC UEBA dashboard | No UEBA component, tab or API call in `manager/frontend/src`. |

---

## 4. Source files involved

### 4.1 Read by the new work (must not change behaviour)

```
manager/server/src/lib/ueba/anomalyStore.js         TABLE, COLUMNS, listAnomalyResults
manager/server/src/lib/ueba/anomalyConfig.js        ANOMALY_LEVEL, CLASSIFIED_LEVELS, thresholdsFor
manager/server/src/lib/ueba/persistentAnomaly.js    PERSISTENCE_RECORD_FIELDS, getPersistenceState,
                                                    listActivePersistentAnomalies, getAnomalyActivity
manager/server/src/lib/ueba/persistenceConfig.js    PERSISTENCE_STATUS, OPEN_STATUSES
manager/server/src/lib/ueba/detectionAdapter.js     detectionActivityType (activity_type format)
manager/server/src/lib/ueba/baseline/specialized.js MODULE, MODULE_ACTIVITY_TYPE
manager/server/src/lib/ueba/identity.js             canonicalUserIdForQuery
manager/server/src/lib/ueba/contract.js             isValidId, normalizeTime, isFiniteNumber
manager/server/src/lib/ueba/detection/lock.js       acquireLock, renewLock, releaseLock
manager/server/src/middleware/auth.js               requireAuth, requireRole
manager/server/src/lib/auditLog.js                  logAuditAction
manager/server/src/lib/alerts.js                    createAlert
manager/server/src/lib/notifier.js                  realtime dispatch on alerts INSERT
```

### 4.2 Existing files that later phases must edit (additively)

```
manager/server/src/index.js                 register routers, start the risk job   (Phase 5)
manager/server/src/lib/ueba/index.js        export new modules                     (Phase 2–4)
manager/server/src/lib/alerts.js            doc comment: new alert type            (Phase 5)
manager/server/test/uebaPipelineAcceptance.test.js   time-bomb fix (test only)     (Phase 2 pre-req)
manager/frontend/src/App.jsx                 new 'ueba' tab + role gate             (Phase 6)
manager/frontend/src/lib/api.js              UEBA API functions                     (Phase 6)
manager/frontend/src/components/AlertCenter.jsx  label for new alert type         (Phase 6)
```

---

## 5. Existing `risk_score` fields (verified) — not the UEBA user score

| Where | Meaning | Calculated | Stored | UEBA use |
|---|---|---|---|---|
| `risk_score` columns on DLP source tables (introduced/extended in 0022, 0031, 0033, 0035, 0036, 0037, 0038: PII scan, clipboard, screen text, file classification, phishing URL/email, print) | Per-**event** (or per-file) DLP content/phishing risk | Agent-side detectors / module scoring | Those source tables | `ueba_source_batch` (0044:217–227) selects it only for `pii_scan_events`, `clipboard_events`, `screen_text_events`; `normalize.js:117,145,160` copies it into `ueba_events.metadata.risk_score` |
| `ueba_events.metadata.risk_score` | Same per-event value, carried as metadata | `normalize.js` | `ueba_events.metadata` jsonb | **Not consumed** by baselines, statistics, detection or persistence |

Decision: the new UEBA score is a **user-level aggregate of behavioural
anomalies** and is stored in new tables with distinct names
(`ueba_user_risk_scores.score`, `ueba_user_risk_state.score`). It never reads
or reuses the per-event DLP `risk_score`. Feeding DLP content risk into the
behavioural score is explicitly **out of scope** (it would double-count DLP
incidents, which have their own incident pipeline).

---

## 6. Database tables and relationships (verified)

### 6.1 Tenancy

**There is no tenant model.** No migration contains `tenant`, `organization_id`
or `org_id`. A deployment is one organisation = one Supabase project. The only
"org" concept is `ueba_working_hours.scope = 'org'` (a single org-wide row).
See §16 for what this means for isolation.

### 6.2 Identity

| Concept | Table / key | Notes |
|---|---|---|
| Console operators (SOC users) | `public.profiles (id uuid → auth.users)`, `role public.user_role` enum `('super_admin','admin','auditor','read_only')` (0005) | Used for `acknowledged_by`, `resolved_by`, audit `actor_id` |
| **Monitored users** (UEBA subjects) | **No table.** `user_id text` = canonical Windows account (`DOMAIN\user`, trimmed, lower-cased — `identity.js normalizeUserId`), 1..256 chars | `ueba_user_baselines.user_id` is UNIQUE and acts as the de-facto user registry |
| Devices | `public.endpoints (id uuid)` | `ueba_events.device_id` (no FK) |

Note the length mismatch: `ueba_events`/`ueba_user_baselines.user_id` allow
256 chars; `ueba_anomaly_results`/`ueba_persistent_anomalies.user_id` allow 128.
New tables keyed on anomaly data use **128** (anything longer can never have an
anomaly row anyway).

### 6.3 UEBA tables

| Table | Migration | Key / uniqueness | FKs | Writers |
|---|---|---|---|---|
| `ueba_events` | 0044 | `event_id` PK; UNIQUE `(source, source_event_id)` | none | service role via RPC |
| `ueba_sync_state` | 0044 | `source` PK | — | service role |
| `ueba_user_baselines` | 0045 | `baseline_id` PK; UNIQUE `user_id`; UNIQUE `(baseline_id,user_id)` | — | RPC `ueba_baseline_store` |
| `ueba_baseline_stats` | 0045 | PK `(baseline_id, activity_type, metric_key)`; UNIQUE `(user_id, activity_type, metric_key)` | `(baseline_id,user_id)` → baselines CASCADE | RPC |
| `ueba_baseline_modules` | 0046 | PK `(baseline_id, module)` | `(baseline_id,user_id)` → baselines CASCADE | RPC |
| `ueba_endpoint_liveness` | 0046 | — | `endpoint_id` → endpoints CASCADE | RPC |
| `ueba_working_hours` | 0046 | partial UNIQUE per scope | `endpoint_id` → endpoints | RPC |
| `ueba_anomaly_results` | 0047 | `id` PK; UNIQUE `(user_id, activity_type, occurred_at)` | none | `anomalyStore.saveAnomalyResult` |
| `ueba_persistent_anomalies` | 0048 | `id` PK; partial UNIQUE `(user_id, activity_type)` WHERE open | `latest_anomaly_result_id` → anomaly_results SET NULL | RPC `ueba_evaluate_persistence` |
| `ueba_persistent_anomaly_members` | 0048 | PK `(persistence_id, anomaly_result_id)`; UNIQUE `anomaly_result_id` | both CASCADE | RPC |
| `ueba_job_locks` | 0051 | `job` PK | — | RPCs `ueba_job_lock_*` (service_role only) |

Key columns of `ueba_anomaly_results` (input to scoring): `user_id`,
`activity_type` (detection key: `<activity_type>` for metric `total`, else
`<activity_type>:<metric_key>`, hashed suffix if > 128 chars), `occurred_at`
(= end of the scored local day), `window_start/end`, `observed_value`,
`baseline_mean`, `baseline_standard_deviation`, `sample_count`, `deviation`,
`deviation_direction`, `z_score`, `method ('zscore'|'robust_z')`,
`primary_score`, `absolute_score`, `anomaly_level ('NORMAL','SUSPICIOUS',
'ANOMALOUS','INSUFFICIENT_DATA','ZERO_VARIANCE','INVALID_INPUT')`,
`threshold_suspicious`, `threshold_anomalous`, `threshold_source`, `reason`,
`calculated_at`, `created_at`.

Key columns of `ueba_persistent_anomalies`: `status ('TRACKING','PERSISTENT',
'RECOVERED','EXPIRED')`, `first_detected_at`, `last_detected_at`,
`became_persistent_at`, `closed_at`, `close_reason`, `qualifying_anomaly_count`,
`anomalous_count`, `suspicious_count`, `distinct_period_count`,
`total_anomaly_count`, `latest_anomaly_level`, `latest_anomaly_result_id`,
rule columns (`window_seconds`, `persistence_threshold`, `min_distinct_periods`),
`updated_at`.

Read RLS on all UEBA tables: `current_user_role() in ('admin','auditor',
'super_admin') and session_meets_role_requirements()` (0050 aligned 0047/0048).
No authenticated write policy; INSERT/UPDATE/DELETE/TRUNCATE revoked from
`authenticated`.

### 6.4 Existing alert / incident / audit / notification tables

| Table | Migration | Relevant shape | Constraint that blocks UEBA |
|---|---|---|---|
| `incidents` | 0013 (+source restated 0022…0043) | `endpoint_id uuid NOT NULL` → endpoints, `source` CHECK (latest 0043: usb, file_copy, clipboard, printing, browser_upload, phishing_url, pii_discovery, screen_text, phishing_email, bluetooth, network), `status ('open','investigating','resolved','false_positive')`, `resolved_by`, `resolution_note` | **`endpoint_id NOT NULL`** — a behavioural alert is about a person, not one endpoint; `source` has no `ueba` |
| `alerts` | 0013, type restated 0019 | `incident_id` → incidents SET NULL, `type` CHECK `('incident_created','agent_offline','policy_changed','uninstall_token_generated','tamper_attempt')`, `severity ('info','warning','critical')`, `acknowledged_at/by`; in `supabase_realtime` publication | No status / resolution / dedupe key; **readable by every authenticated role incl. `read_only`** (RLS `session_meets_role_requirements()` only) |
| `notification_rules` | 0017 | `alert_type` CHECK `('incident_created','agent_offline','policy_changed')` | Never extended — even 0019's `tamper_attempt` cannot be routed (pre-existing gap) |
| `notification_channels` | 0017 | email / webhook / desktop | — |
| `audit_logs` | 0018, action restated 0046 | `action` CHECK incl. `'incident.update','alert.acknowledge','ueba.working_hours_set','ueba.working_hours_delete'` | New UEBA actions need the CHECK restated |

---

## 7. Existing API and code patterns (verified)

* **Routers:** `express.Router()`, mounted under `/api` in `src/index.js`.
  UEBA routers declare `const readGuard = [requireAuth, requireRole(['admin',
  'auditor','super_admin'])]` and `writeGuard = [requireAuth,
  requireRole(['admin','super_admin'])]` (`routes/uebaBaselines.js`).
  `requireRole` also enforces MFA (`aal2`) for admin/super_admin.
* **Errors:** typed error classes (`UebaInputError`, `BaselineNotFoundError`,
  …) mapped to 400/404/409/429 in a local `fail()`; anything else logs
  `[ueba-…] <tag> failed: <message>` and returns `500 {error:'internal error'}`.
* **Pagination:** keyset with opaque `next_cursor`, `limit` default 100 max
  500 (`routes/ueba.js`). Default window 7 days, max 90 (`constants.js`).
* **Path user ids** are canonicalised with `identity.canonicalUserIdForQuery`.
* **Writes** only via the service-role client; complex/atomic writes via
  `security invoker` plpgsql RPCs granted to `service_role` only.
* **Config:** env variables parsed by a `load…FromEnv()` that **throws on
  invalid values** (never silently defaults) — `anomalyConfig.js`,
  `persistenceConfig.js`, `observation/config.js`, `baseline/config.js`.
* **Jobs:** opt-in `*_ENABLED`, `setTimeout/unref`, never throw, JSON log lines
  of codes and counts, **never user ids or values**; DB lease for jobs that
  must not overlap across instances.
* **Audit:** `logAuditAction(req, { action, targetType, targetId, oldValue,
  newValue })` after a successful write.
* **Tests:** `node:test` + PGlite (`@electric-sql/pglite`) with the real
  migrations applied (`test/helpers/migratedDb.js`, `uebaPersistenceDb.js`
  `supabaseOverDb()` shim); route tests start the router on `app.listen(0)`
  with stubbed auth (`test/uebaRoutes.test.js`); synthetic fixtures in
  `test/helpers/uebaAnomalyFixtures.js`, `uebaFixtures.js`; property tests in
  `uebaProperties.test.js`; evaluation harness `scripts/ueba-eval/`.

---

## 8. Existing frontend architecture (verified)

| Aspect | Finding |
|---|---|
| Framework | React **19.2**, Vite **8**, Tailwind CSS **4** (`@tailwindcss/vite`), `lucide-react` icons, `@supabase/supabase-js`. Lint: `oxlint`. **No test framework.** |
| Entry | `src/main.jsx` → `src/App.jsx` (`AuthProvider` → `AppShell`) |
| Routing | **No router.** `AppShell` keeps `const [tab, setTab] = useState('dashboard')`, builds a `tabs` array with role-gated entries (`INCIDENTS_ROLES`, `REPORTS_ROLES`, `AUDIT_LOG_ROLES`, …) and renders `{tab === 'x' && <XPage />}` |
| Navigation | Horizontal button bar in the header (`<nav>` in `App.jsx`), plus `<AlertCenter />` bell and `<DesktopNotifier />` |
| SOC dashboard | `components/Dashboard.jsx` (140 lines): `StatTile`s fed by direct Supabase reads (`incidents`, `print_events`) and `useAlerts` |
| Incidents / alerts | `components/IncidentsPage.jsx`, `IncidentDetailModal.jsx`, `incidentLabels.js`; `components/AlertCenter.jsx` + `hooks/useAlerts.js` (realtime on `alerts`) |
| Charts | **No chart library and no chart component on `main`.** No `<svg>` charts in `components/`. |
| Tables | No shared table component; each page renders its own `<table>` with Tailwind classes |
| Reusable UI | `StatTile.jsx`, `Modal.jsx`, `Toggle.jsx` |
| API client | `src/lib/api.js` `request()` — attaches the Supabase access token as Bearer, base `VITE_API_URL`, throws `Error(body.error)` |
| Auth | `hooks/useAuth.jsx` exposes `role`, MFA state; role gates in `App.jsx` mirror server `requireRole` sets |

**Unmerged frontend work that affects Phase 6:** `origin/dashboard` (2 commits
ahead of `main`, 50 files, +7 450/−324) introduces `src/console/ConsoleShell.jsx`,
`ConsoleDashboard.jsx`, `charts.jsx`, `useConsoleData.js`, `i18n.js`,
`prefs.js` and restyles legacy pages. If it merges, the navigation shell and a
chart module change. **The UEBA dashboard location depends on whether that
branch merges first** (see §20, risk R1).

**Proposed location:** a role-gated `ueba` tab ("UEBA") in `App.jsx`, gated by
`UEBA_ROLES = new Set(['admin','auditor','super_admin'])` (same set as the
server read guard), rendering `components/ueba/UebaPage.jsx` with sub-views.
If `origin/dashboard` lands first, register the same page in its
`ConsoleShell` instead and reuse `console/charts.jsx`.

---

## 9. Proposed: User Risk Scoring Engine (Phase 2)

> **Implementation note (Phase 2, 2026-12-06).** §9 below is the original
> proposal, kept unchanged as the planning record. The implemented engine
> differs in the points listed here; **the authoritative description of the
> implemented scoring is [`ueba-risk-scoring.md`](ueba-risk-scoring.md).** No
> requirement was dropped. Each change keeps the principles of §9.1.
>
> | Proposal (§) | Implemented | Why |
> |---|---|---|
> | §9.1 `insufficient_data` when the user has **no ready baseline** | `insufficient_data` when the window holds **no classified observation (NORMAL/SUSPICIOUS/ANOMALOUS) and no persistent episode** | Baseline readiness is not stored per user and time; a classified observation exists only when a ready baseline scored the day, so this is the stored equivalent. A user with no observation at all is not scored or written |
> | §9.2 `fullConfidenceSamples` default 28 | 21 | `sample_count` is at most the baseline window (30 days) and at least 10; 21 gives a three-week baseline full confidence |
> | §9.2/§9.3 diversity `D = 1 + 0.15 × (specificFamilies − 1)` over families with any evidence | Same multiplier, but a family counts only if its own contribution is at least `diversityMinContribution` (default 0.25) | A negligible, old trace of another behaviour should not raise the whole score (review finding N2) |
> | §9.3 `P = persistenceWeight × #episodes` | `P = persistenceWeight × Σ familyWeight` over **families** with a persistent episode | Several episodes of one burst (breakdown metrics) must not multiply persistence |
> | §9.3 curve `k` default 4 | 5 | Calibration against the §9.3 targets. With 4, one persistent family plus a single anomaly in a second family scores 78 (critical), which the targets reserve for breadth plus persistence. With 5 it is 70 (high). One fresh anomaly is 22 → 18 and still low. See the calibration table in `ueba-risk-scoring.md` |
> | §9.4 env `UEBA_RISK_LEVEL_WEIGHTS` | `UEBA_RISK_SUSPICIOUS_WEIGHT`, `UEBA_RISK_ANOMALOUS_WEIGHT`, plus `_MAGNITUDE_CAP`, `_AGGREGATE_FAMILY_WEIGHT`, `_DIVERSITY_STEP`, `_DIVERSITY_CAP`, `_DIVERSITY_MIN_CONTRIBUTION`, `_MAX_EVIDENCE_ROWS` | One scalar per variable, same validation style as `anomalyConfig.js`; every formula constant is configurable and part of `config_hash` |
> | §9.5 "PERSISTENT at t ⇔ `became_persistent_at ≤ t` and not closed" | Three rules: the **evidence** that made it persistent (newest member added by `became_persistent_at`) ≤ t; not closed by t; **`last_detected_at > t − window_seconds`** (its own window) | `became_persistent_at` is an evaluation time, not an evidence time. The expiry rule stops an episode that nothing re-evaluates from counting forever (review finding C1) |
> | §9.6 UNIQUE `(user_id, as_of, scoring_version)`, insert ON CONFLICT DO NOTHING | UNIQUE `(user_id, as_of, config_hash)`; identical evidence (`evidence_hash`) is a no-op, changed evidence for the same instant re-derives the row in place (`revision` + 1) | Two configs of the same version must not collide; late evidence for a day must not be silently dropped |
> | §9.6 level-band agreement "not a DB check" | It **is** a DB check: the bands in force are stored per row (`threshold_medium/high/critical`) and checked against score and level | Possible once the bands are stored on the row |
> | §9.6 `window_end` column | Not added: `as_of` is the window end | Redundant |
> | §9.6 state column `peak_score_7d` | **Not implemented** | Derivable from history; deferred to Phase 4/5, where escalation decides whether it needs it |
> | §9.6 state `previous_level` only | `previous_status`, `previous_score`, `previous_level`, `previous_as_of`, plus `status`, `scoring_version`, `config_hash` | Escalation needs the full transition |
> | §9.6 only RPC `ueba_risk_store` | Also `ueba_risk_inputs` (evidence read) | Keeps the window, the episode rules and the row cap in one bounded SQL query |
> | §9.6 store returns `{snapshot_id, created, …}` | Returns `{snapshot, snapshot_changed, state_changed, previous, current}` | Distinguishes "re-derived" from "new" |
> | §9.7 `computeUserRisk(inputs, config, asOf)` | `computeUserRisk(inputs, config, { now })`: `as_of` comes from the inputs, `now` only stamps `calculated_at`. A partial config is completed with defaults and an invalid one throws (N1). Plus `scoreUser()` orchestration in `risk/index.js` | Single source of `as_of`; no clock in the score |
> | §9.3 calibration "uses `scripts/ueba-eval/`" | Calibrated on hand-built scenarios in `test/uebaRiskScore.test.js`; not yet run through `scripts/ueba-eval/` | Open item in the checklist |

### 9.1 Principles

* Pure, deterministic function of **stored** rows + config + `asOf`; no clock
  reads inside (`asOf` injected, as in `ueba_evaluate_persistence`).
* Reads only `ueba_anomaly_results` (levels `SUSPICIOUS`, `ANOMALOUS`) and
  `ueba_persistent_anomalies`. Unclassified levels never contribute.
* Every number that moves the score is stored in `components` so the UI can
  show *why*.
* A user with **no ready baseline** gets status `insufficient_data` and
  `score = null` — never `0` (0 would claim "verified low risk").

### 9.2 Inputs and how the requested factors map to real data

| Factor | Available data (verified) | Proposed derivation |
|---|---|---|
| Severity | `anomaly_level`, `absolute_score`, `threshold_anomalous` | `levelWeight` (SUSPICIOUS 0.4, ANOMALOUS 1.0) × magnitude `m = clamp(absolute_score / threshold_anomalous, 0, 2)` |
| Confidence | **No confidence column.** Proxies: `sample_count` (days behind the baseline), `method` | `c = min(1, sample_count / fullConfidenceSamples)` (default 28) |
| Frequency | count of flagged rows in window | sum of per-anomaly contributions |
| Persistence | `ueba_persistent_anomalies.status`, `became_persistent_at`, `closed_at` | `+persistenceWeight` (default 1.5) per episode PERSISTENT at `asOf` |
| Recency | `occurred_at` | `r = 0.5 ^ (ageDays / halfLifeDays)` (default half-life 7 d) |
| Category diversity | family = `activity_type` prefix before `:` | multiplier `D = 1 + 0.15 × (specificFamilies − 1)`, cap 1.6 |

Families: `overall_activity`, `application_usage`, `file_access`,
`clipboard_activity`, `customer_profile_access`, `after_hours_activity`,
`daily_activity`. `overall_activity` and `daily_activity` are aggregates of the
others, so they contribute at `aggregateWeight` (default 0.5) and **do not
count toward diversity** — otherwise one burst would be counted twice.

### 9.3 Formula (defaults are starting values, to be calibrated in Phase 2)

```
window     = (asOf − windowDays, asOf]              windowDays default 14
x_a        = levelWeight(a) × m(a) × c(a) × r(a) × familyWeight(a)
F_family   = min(Σ x_a over the family, familyCap)  familyCap default 3
A          = Σ F_family
P          = persistenceWeight × #episodes PERSISTENT at asOf
D          = 1 + 0.15 × max(0, specificFamilies − 1)   (≤ 1.6)
raw        = (A + P) × D
score      = round(100 × (1 − e^(−raw / k)))        k default 4  → 0..100
risk_level = low 0–24 | medium 25–49 | high 50–74 | critical 75–100
```

`familyCap` stops a single noisy metric (many `file_access:type:*` breakdowns
of the same burst) from saturating the score; the saturating curve keeps the
score bounded and monotonic. Calibration targets (synthetic): one fresh
full-confidence ANOMALOUS → low; a persistent episode + anomalies in two
families → high; three families with persistence → critical. Calibration uses
the existing `scripts/ueba-eval/` harness.

### 9.4 Config

`lib/ueba/risk/riskConfig.js`, same style as `anomalyConfig.js`: frozen
defaults, `resolveRiskConfig()`, `loadRiskConfigFromEnv()` that throws on
invalid input. Env: `UEBA_RISK_WINDOW_DAYS`, `UEBA_RISK_HALF_LIFE_DAYS`,
`UEBA_RISK_LEVEL_WEIGHTS`, `UEBA_RISK_FAMILY_CAP`, `UEBA_RISK_PERSISTENCE_WEIGHT`,
`UEBA_RISK_CURVE_K`, `UEBA_RISK_FULL_CONFIDENCE_SAMPLES`,
`UEBA_RISK_LEVELS` (JSON, validated contiguous 0..100). A `scoring_version`
integer and `config_hash` (sha256 of the canonical config) are stored with
every score so history stays interpretable after tuning.

### 9.5 Snapshot time and history

`asOf` = the user's newest scored day end (`max(occurred_at)` of their
anomaly rows, any level — NORMAL rows are written for quiet days too). This
gives **one snapshot per user per scored day**, idempotent on rerun.
Because anomaly rows are immutable and episodes keep `first_detected_at`,
`became_persistent_at`, `closed_at`, the state as of any past day is
derivable (episode PERSISTENT at t ⇔ `became_persistent_at ≤ t` and
(`closed_at` is null or `> t`)), so **history can be back-filled** from
existing data (§11, item 10).

### 9.6 Storage (migration 0052, proposed)

`public.ueba_user_risk_scores` — append-only history:
`id uuid PK`, `user_id text (1..128)`, `as_of timestamptz`, `status
('scored','insufficient_data')`, `score smallint null check 0..100`,
`risk_level text null check in (low,medium,high,critical)`, `raw_score double`,
`anomaly_component double`, `persistence_component double`,
`diversity_multiplier double`, `flagged_count int`, `anomalous_count int`,
`suspicious_count int`, `persistent_episode_count int`, `family_count int`,
`components jsonb (≤ 8 KB: per-family totals, top-10 contributors with
anomaly_result_id + contribution, thresholds used)`, `window_start`,
`window_end`, `scoring_version int`, `config_hash text`, `calculated_at`,
`created_at`. UNIQUE `(user_id, as_of, scoring_version)`; indexes
`(user_id, as_of desc)`, `(as_of desc)`. CHECK: `status='scored'` ⇔ score and
level not null; level matches score band is **not** a DB check (bands are
config) — enforced in code and stored in `components.levels`.

`public.ueba_user_risk_state` — one row per user (leaderboard + escalation
input): `user_id PK`, `latest_score_id → ueba_user_risk_scores`, `score`,
`risk_level`, `as_of`, `level_since timestamptz`, `previous_level`,
`peak_score_7d`, `updated_at`. Index `(score desc)`, `(risk_level)`.

RPC `ueba_risk_store(p_snapshot jsonb, p_now timestamptz)` — inserts the
snapshot ON CONFLICT DO NOTHING and updates the state row under a
transaction-scoped advisory lock per user (pattern of 0048); returns
`{snapshot_id, created, previous: {score, risk_level, as_of}, current: {...}}`
so escalation (Phase 4) sees the transition atomically. Never moves `as_of`
backwards. RLS/grants identical to 0047/0050.

### 9.7 Code (proposed)

```
lib/ueba/risk/riskConfig.js   defaults, validation, env loader, levelFor(score)
lib/ueba/risk/riskScore.js    computeUserRisk(inputs, config, asOf) — pure
lib/ueba/risk/riskInputs.js   loadRiskInputs(client, userId, asOf, config) — bounded reads
lib/ueba/risk/riskStore.js    storeRiskSnapshot, getRiskState, listRiskHistory, listRiskLeaderboard
lib/ueba/risk/index.js        barrel
```

---

## 10. Proposed: Behavioral Alert Generation (Phase 3)

> **Implementation note (Phase 3, 2026-12-06).** §10 below is the original
> proposal, kept unchanged. The implementation differs as listed here; **the
> authoritative description is [`ueba-behavioral-alerts.md`](ueba-behavioral-alerts.md).**
> The three owner decisions taken before coding are marked *(owner)*.
>
> | Proposal (§) | Implemented | Why |
> |---|---|---|
> | §10.2 trigger inputs "episode transitions to PERSISTENT", anomaly rows, "level enters high/critical" | All triggers read Phase 2's artefacts: the risk state and `ueba_risk_inputs` at its `as_of` (episodes that **count** at `as_of`, flagged rows in the risk window) | One evidence source with the score; no second scoring system. An episode that became persistent and expired between two evaluations raises no alert (documented limitation) |
> | §10.2 `risk_escalation` trigger in the list | Not in 0053's CHECK; Phase 4's migration adds it | Only this phase's values |
> | §10.2/§10.3 `correlation_key` text column, partial unique on it | Grouping columns `(user_id, trigger_type, activity_type)` with a partial unique index (`activity_type = ''` for user-level triggers) | No ambiguous concatenation of user ids |
> | §10.3 one `dedupe_key UNIQUE` per alert | Kept, **plus** `ueba_behavioral_alert_occurrences` keyed by `dedupe_key`: every condition recorded once, ever | With one key per alert, a grouped condition re-evaluated twice would be counted twice; the occurrence table makes grouping idempotent |
> | §10.3 `evidence jsonb (ids only)` on the alert | Evidence ids per occurrence row (`persistence_id`, `anomaly_result_id`, `risk_score_id` FKs + `details` numbers) | One row per piece of evidence, referentially checked |
> | §10.3 risk context: `risk_score_id` only | Also copies `risk_status`, `risk_score`, `risk_level`, `risk_as_of`, `scoring_version`, `config_hash` at creation | Alerts stay interpretable after a config change or history clean-up |
> | §10.3 lifecycle "open → acknowledged → resolved/dismissed" | Also open → resolved/dismissed directly *(owner)*; reopen refused while another alert of the group is open; a repeated change is a no-op | Acknowledging is optional in triage; one open alert per group |
> | §10.3 `audit_logs` actions written by the routes (`logAuditAction`, §17) | Written inside `ueba_alert_transition`, same transaction *(owner)*; the function also refuses non-admin actors | The change and its audit row cannot diverge |
> | §10.3 bridge row "per NEW behavioural alert" (`notificationBridge.js`) | Written inside `ueba_alert_upsert` (same transaction), per new alert **and** per severity rise of an open alert *(owner)* | No duplicate notification on retry; a high → critical rise is not silent |
> | §14 "existing routes are not modified" | `routes/notificationSettings.js` `VALID_ALERT_TYPES` gains `ueba_behavioral_alert` *(owner)* | Otherwise no email/webhook rule could be created for the bridge rows |
> | §10.5 `notificationBridge.js` | Not a separate file (SQL `ueba_alert_notify`) | See above |
> | §10.3 file name | `0053_ueba_behavioural_alerts.sql` (owner brief); SQL identifiers keep the plan's `behavioral` spelling | |

### 10.1 Why not reuse `alerts` / `incidents` directly (verified constraints)

* `incidents.endpoint_id` is NOT NULL; a behavioural alert concerns a person
  across devices. Making it nullable changes an invariant every DLP page and
  report relies on (`reportQueries.js`, `IncidentsPage.jsx`) — rejected.
* `alerts` has no status, no resolution, no dedupe key, and is readable by the
  `read_only` role, whereas every UEBA table is restricted to
  admin/auditor/super_admin (0050). Putting named-user behavioural detail in
  `alerts` would **widen access** to UEBA data.

So: a dedicated **UEBA alert table holds the case**, and the existing `alerts`
table receives a **thin, non-identifying notification row** so the Alert
Center bell, realtime and `notifier.js` (email/webhook/desktop) keep working.
This reuses the notification system instead of duplicating it.

### 10.2 Triggers (all derived from stored rows; deterministic dedupe keys)

| Trigger | Condition | Default severity | Dedupe key |
|---|---|---|---|
| `persistent_anomaly` | episode transitions to PERSISTENT | high | `persistent:<episode id>` — once per episode, ever |
| `extreme_anomaly` | single ANOMALOUS with `absolute_score ≥ extremeFactor × threshold_anomalous` (default 2×) | medium | `extreme:<anomaly_result_id>` |
| `risk_threshold` | user's level enters high or critical | high / critical | `risk:<user>:<level>:<level_since>` — once per entry into the level |
| `risk_escalation` | raised by Phase 4 | per policy | `escalation:<escalation id>` |

While an alert with the same **correlation key** (`<user>:<trigger>[:activity]`)
is open/acknowledged, new evidence **updates** it (`last_seen_at`,
`occurrence_count`, evidence ids) instead of creating a new one.

### 10.3 Storage (migration 0053, proposed)

`public.ueba_behavioral_alerts`: `id uuid PK`, `user_id text`, `trigger_type`,
`severity ('low','medium','high','critical')`, `status ('open','acknowledged',
'resolved','dismissed')`, `title text (≤ 200)`, `summary text (≤ 1000, codes
and counts only)`, `dedupe_key text UNIQUE`, `correlation_key text`,
`evidence jsonb (ids only: anomaly_result_ids, persistence_id, risk_score_id)`,
`persistence_id → ueba_persistent_anomalies SET NULL`, `risk_score_id →
ueba_user_risk_scores SET NULL`, `notification_alert_id → alerts SET NULL`,
`first_seen_at`, `last_seen_at`, `occurrence_count`, `acknowledged_at/by →
profiles`, `resolved_at/by → profiles`, `resolution ('true_positive',
'benign','false_positive')`, `resolution_note (≤ 2000)`, `created_at`,
`updated_at`. Partial UNIQUE `(correlation_key) WHERE status in ('open',
'acknowledged')`. Indexes `(status, severity, last_seen_at desc)`,
`(user_id, created_at desc)`. CHECK status/timestamps consistency (as 0048 does
for episodes). RLS read = UEBA rule; writes service role only.

Same migration: restate `alerts_type_check` and
`notification_rules.alert_type` CHECK adding `'ueba_behavioral_alert'`
(full list restated, drop-then-add pattern of 0019/0043); restate
`audit_logs_action_check` adding `'ueba.alert_acknowledge'`,
`'ueba.alert_resolve'`, `'ueba.alert_dismiss'`, `'ueba.alert_reopen'`.

Bridge row in `alerts`: `type='ueba_behavioral_alert'`, severity map
low→info, medium→warning, high/critical→critical, `message` **without the
user id** (e.g. "UEBA: new high-severity behavioral alert — open the UEBA
console"), `incident_id null`.

### 10.4 Incident integration

Not automatic. An optional, admin-only "Create incident" action is listed as a
**decision for the owner** (§20 R4): it requires adding `'ueba'` to
`incidents_source_check` and choosing an `endpoint_id` (most frequent
`ueba_events.device_id` in the evidence window). Until decided, UEBA alerts
live in the UEBA console and notify through `alerts`.

### 10.5 Code (proposed)

```
lib/ueba/alerts/alertConfig.js     triggers, severities, extremeFactor, env loader
lib/ueba/alerts/alertRules.js      evaluateAlertCandidates(state, transitions, anomalies) — pure
lib/ueba/alerts/alertStore.js      upsertBehavioralAlert (RPC), transition (ack/resolve/dismiss/reopen)
lib/ueba/alerts/notificationBridge.js  one alerts row per NEW behavioural alert
```

---

## 11. Proposed: Behavioral Risk Escalation (Phase 4)

> **Implementation note (Phase 4, 2026-12-07).** §11 below is the original
> proposal, kept unchanged. The implementation differs as listed here; **the
> authoritative description is [`ueba-risk-escalation.md`](ueba-risk-escalation.md).**
> Triggers and every default (`minEscalationLevel` medium, `jumpPoints` 20,
> `jumpDays` 3, `sustainedDays` 3, `cooldownHours` 24) are the plan's. The
> owner decisions taken before coding are marked *(owner)*.
>
> | Proposal (§) | Implemented | Why |
> |---|---|---|
> | §11 input "the `{previous, current}` pair returned by `ueba_risk_store`" | Two **stored** snapshots: `to` (current, or `scoreId` for a back-fill) and its predecessor under the same `config_hash`, which `ueba_escalation_record` derives itself | The pair exists only during the call; a run that stops between storing and escalating would lose the transition. Stored history makes the result independent of when and how often it runs |
> | §11 `level_increase` from a previous level | A first score, or a predecessor with insufficient data, counts as rank 0 *(owner)* | A user first scored at high or critical would otherwise never escalate |
> | §11 `score_jump` "within `jumpDays`" | Against the previous snapshot only, at most `jumpDays` older (inclusive) *(owner)* | Matches the plan's key `jump:<from_as_of>:<to_as_of>`; a slow climb is `level_increase`'s job |
> | §11 `sustained_critical` "≥ `sustainedDays`" | Measured in evidence time (`as_of − level_since`), current snapshot only | A stale (inactive) state never accumulates days |
> | §11 "each escalation (except `de_escalation`) creates/updates a `risk_escalation` alert" | Except also a `level_increase`/`score_jump` that **enters** a level Phase 3's `risk_threshold` already alerts on (≥ `riskMinLevel`): recorded `covered`, linked to that alert, no second notification *(owner)* | One notification per event |
> | §11 severity "high → high, critical → critical" | Severity = `to_level` for every alerting trigger (so medium, and low for a jump that ends low); `sustained_critical` = critical *(owner)* | The plan named only two levels |
> | §11 `cooldownHours` per user per trigger | Measured between snapshots' `as_of` (evidence time); suppresses only the alert; the escalation is recorded `suppressed` *(owner)* | Reruns give the same result; the history stays complete |
> | §11 keys `level:<user>:<to_level>:<level_since>`, `jump:<user>:<from_as_of>:<to_as_of>` | `level:<to_level>:<to snapshot id>`, `jump:<from id>:<to id>`, `deesc:<to_level>:<to id>`; `sustained:<level_since>:<user>` as planned | Snapshot ids are unique per user and per configuration; two configurations scoring the same instant do not collide |
> | §11 table columns | Plus `from/to_status`, `from/to_as_of`, `level_since`, `severity`, `scoring_version`, `config_hash`, `policy_hash`, `policy`, `risk_alert_min_level`, `summary`, `details`, `alert_effect`, `source` | The decision must be interpretable on its own after a policy or configuration change |
> | §11 "append-only" | Enforced: a trigger refuses DELETE and any UPDATE but the same-transaction alert link and FK clearing; a deferred constraint trigger refuses a committed `pending` row | Not a convention only |
> | §13 file `0054_ueba_risk_escalations.sql` | `0054_ueba_risk_escalation.sql` (owner brief) | |
> | §10.2 `risk_escalation` alert trigger | Added by 0054 to both Phase 3 trigger lists (live lists restated + one value) and the activity rule; `ueba_alert_upsert` gains one branch that only accepts an escalation being recorded in the same transaction | No direct way to fabricate an escalation alert |
> | §17 "all state changes go through the server with `logAuditAction`" | Automated escalations are audited by the append-only table itself (`source = 'system'`); operator triage of the resulting alert is audited by `ueba_alert_transition` (Phase 3). No new `audit_logs` action | There is no manual escalation control in this phase |
> | §15 job order | Phase 5 job should run `scoreUser` → `evaluateUserAlerts` → `evaluateUserEscalations` | So a `covered` escalation can link the `risk_threshold` alert |

* Input: the `{previous, current}` pair returned by `ueba_risk_store`.
* Triggers: `level_increase` (to a level ≥ `minEscalationLevel`, default
  medium), `score_jump` (Δ ≥ `jumpPoints`, default 20, within `jumpDays`,
  default 3), `sustained_critical` (critical for ≥ `sustainedDays`, default 3,
  once per critical period). Level **decreases** are recorded as
  `de_escalation` (history only, no alert).
* No repeats: `escalation_key` UNIQUE — `level:<user>:<to_level>:<level_since>`,
  `jump:<user>:<from_as_of>:<to_as_of>`, `sustained:<user>:<level_since>`;
  plus `cooldownHours` (default 24) per user per trigger.
* Each escalation (except `de_escalation`) creates/updates a
  `risk_escalation` behavioural alert; severity from the policy
  (`to_level` high → high, critical → critical).
* Policy: `lib/ueba/escalation/escalationPolicy.js`, env
  `UEBA_RISK_ESCALATION_POLICY` (JSON, validated, throws on invalid) — same
  configuration style as the rest of UEBA. A DB-backed editable policy is
  **not** proposed (no precedent; would need its own audit action and UI).

Storage (migration 0054, proposed) `public.ueba_risk_escalations`: `id`,
`user_id`, `trigger_type ('level_increase','score_jump','sustained_critical',
'de_escalation')`, `from_level`, `to_level`, `from_score`, `to_score`,
`delta`, `from_score_id`/`to_score_id → ueba_user_risk_scores`, `alert_id →
ueba_behavioral_alerts SET NULL`, `escalation_key UNIQUE`, `policy_version`,
`created_at`. Index `(user_id, created_at desc)`, `(created_at desc)`. Append-only.

---

## 12. Proposed: SOC UEBA Dashboard (Phase 6)

`components/ueba/` (all data through the new API, never direct table reads,
so role checks stay in one place):

| View | Content | Data |
|---|---|---|
| `UebaPage.jsx` | sub-navigation (Overview, Users, Alerts, Anomalies, Escalations) + selected-user drawer | — |
| `UebaOverview.jsx` | tiles (users scored, high, critical, open alerts, active persistent episodes), risk-level distribution bar, 30-day trend of high+critical counts | `GET /ueba/risk/overview` |
| `UebaRiskLeaderboard.jsx` | top users by score, level badge, Δ vs 7 d ago, open alerts | `GET /ueba/risk/users` |
| `UebaUserInvestigation.jsx` | score + component breakdown, risk history line, anomalies table, episodes, alerts, escalations, baseline module status | `GET /ueba/users/:userId/summary` + history/anomalies |
| `UebaAnomaliesTable.jsx` | flagged anomalies with filters (level, family, window) | `GET /ueba/anomalies` |
| `UebaAlertsPanel.jsx` | list + detail, acknowledge / resolve / dismiss / reopen (admin+), read-only for auditor | `/ueba/alerts…` |
| `UebaEscalations.jsx` | escalation history | `GET /ueba/escalations` |
| `uebaCharts.jsx` | small inline-SVG charts (distribution bar, line, sparkline) — no new dependency | — |

Charts: inline SVG, following the dataviz rules (one hue per risk level,
colour-blind-safe, values labelled, legend, light/dark). If `origin/dashboard`
merges first, reuse `console/charts.jsx`.

---

## 13. Required database migrations (proposed)

| File | Contents | Depends on |
|---|---|---|
| `0052_ueba_user_risk_scores.sql` | `ueba_user_risk_scores`, `ueba_user_risk_state`, RPC `ueba_risk_store`, RLS/grants | 0047, 0048, 0050 |
| `0053_ueba_behavioral_alerts.sql` | `ueba_behavioral_alerts`, RPCs `ueba_alert_upsert`, `ueba_alert_transition`; restate `alerts_type_check`, `notification_rules` alert_type CHECK, `audit_logs_action_check` | 0013, 0017, 0019, 0046, 0052 |
| `0054_ueba_risk_escalations.sql` | `ueba_risk_escalations`, RPC `ueba_escalation_record` | 0052, 0053 |

Numbering: last on `main` is 0051; **no open branch adds migrations**
(checked `origin/dashboard`, `origin/docs/webcam-contract-bgr24`,
`origin/feature/webcam-capture-engine`,
`origin/feature/yolo-phone-camera-detection`, local
`feature/windows-blackout-overlay`; no uncommitted migration in the working
tree). Gap at 0021 is historical and harmless (runner applies in filename
order). Note: the header comments inside 0047 and 0048 still say "0039" and
"0040" (pre-renumbering) — cosmetic, leave as is.

**Hosted state is not verified in this phase.** Per earlier notes, hosted
Supabase had 0044–0047 objects and **0048–0051 not applied**. 0052+ depend on
0048 and 0050, so hosted must receive 0048–0051 first (Phase 8).

---

## 14. Required API endpoints (proposed; all under `/api`, read = admin/auditor/super_admin, write = admin/super_admin)

> **Implementation note (Phase 5, 2026-12-09).** §14 and §15 below are the
> original proposal, kept unchanged. The implementation differs as listed
> here; **the authoritative description is [`ueba-risk-pipeline.md`](ueba-risk-pipeline.md).**
>
> | Proposal (§) | Implemented | Why |
> |---|---|---|
> | §14 endpoint list | All read routes and the four alert transitions, at the paths listed; `GET /ueba/alerts` also filters by `trigger`, `GET /ueba/escalations` by `trigger`, `GET /ueba/risk/overview` takes `trend_days` | — |
> | §14 optional `POST /ueba/risk/users/:userId/rescore` | **Not implemented** | Auditing it needs a new `audit_logs` action, i.e. restating `audit_logs_action_check` (R3); owner decision. The job and the back-fill re-score |
> | §14 "state transitions, audited" / §17 "`logAuditAction`" | Audited by `ueba_alert_transition` in the same transaction (Phase 3); the route passes the verified caller and does not call `logAuditAction` too | One audit row per change, never two |
> | §14 keyset pagination (leaderboard only named) | Every list: `{ data, limit, next_cursor }`, stable `(time desc, id desc)` / `(score desc, user_id)`, through new read functions in **migration 0055** (jsonb arrays) | PostgREST can neither group (overview) nor express a two-column keyset safely; cursor keeps microseconds |
> | §13 "no further migrations" (0052–0054 only) | **0055** `ueba_risk_pipeline.sql`: progress table (service-only), job and read functions, three indexes; nothing existing changed (tested) | The current schema cannot detect a run interrupted between storing a score and escalating it; see the pipeline doc |
> | §15 job, env, lease | As proposed: `lib/ueba/risk/scheduler.js` `startUebaRiskJob`, `UEBA_RISK_JOB_ENABLED` (false), `UEBA_RISK_INTERVAL_SECONDS` (3600), `UEBA_RISK_USER_BATCH`, lease `ueba_risk_scoring`; other settings mirror the detection job | — |
> | §15 changed-user selection ("since `ueba_user_risk_state.updated_at`") | Per-user evidence watermark in the progress table (anomaly `created_at` / episode `updated_at`, 300 s overlap), plus unfinished snapshots and states under another configuration | `state.updated_at` does not move when evidence is unchanged and does not reveal an interrupted run |
> | §15 "plus users with a non-low level (so decay is applied)" | **No decay pass** | Owner brief for Phase 5: do not invent a decay policy; inactive users keep their last score (Phase 2) |
> | §15 order "`computeUserRisk` → store → alert rules → escalation policy" | `scoreUser` → `evaluateUserAlerts` (current snapshot only) → `evaluateUserEscalations({ scoreId })`, plus a recovery stage first | Phase 4 `covered` link; Phase 3 evaluates only the current state |
> | §15 startup warning when detection or sweeper is off | Both warnings; the sweeper one states that scores are unaffected (Phase 2 note above) | — |
> | §21.10 back-fill command | `scripts/ueba-risk-backfill.js` (`--user`/`--all`, `--from`, `--to`): one instant at a time, oldest first, full pipeline per instant, under the job lease | Chronological escalation history; alerts before escalation |
> | R4 incident bridge | Not implemented | Deferred by the owner |

| Method & path | Purpose | Guard |
|---|---|---|
| `GET /ueba/risk/overview` | counts per level, open alerts by severity, active persistent episodes, trend (≤ 90 d) | read |
| `GET /ueba/risk/users?level=&min_score=&limit=&cursor=` | leaderboard (keyset on score desc, user_id) | read |
| `GET /ueba/risk/users/:userId` | current state + latest components | read |
| `GET /ueba/risk/users/:userId/history?from=&to=` | snapshots | read |
| `GET /ueba/risk/config` | effective scoring config + levels (no secrets) | read |
| `GET /ueba/anomalies?user_id=&level=&family=&from=&to=&limit=&cursor=` | flagged anomaly rows | read |
| `GET /ueba/persistent-anomalies?status=&user_id=` | episodes | read |
| `GET /ueba/alerts?status=&severity=&user_id=&limit=&cursor=` | behavioural alerts | read |
| `GET /ueba/alerts/:id` | alert + evidence | read |
| `POST /ueba/alerts/:id/acknowledge` · `/resolve` · `/dismiss` · `/reopen` | state transitions, audited | write |
| `GET /ueba/escalations?user_id=&from=&to=` | escalation history | read |
| `GET /ueba/users/:userId/summary` | investigation bundle (state, open alerts, episodes, baseline status) | read |
| `POST /ueba/risk/users/:userId/rescore` | admin re-score now (rate-limited, audited) — optional | write |

New routers: `routes/uebaRisk.js`, `routes/uebaAlerts.js` (anomalies,
persistent anomalies and escalations can live in `uebaRisk.js`). Existing
routes are not modified.

---

## 15. Background job integration points

Proposed **separate opt-in job** `lib/ueba/risk/scheduler.js`
`startUebaRiskJob()` — `UEBA_RISK_JOB_ENABLED` (default false),
`UEBA_RISK_INTERVAL_SECONDS` (default 3600), `UEBA_RISK_USER_BATCH`,
lease job name `ueba_risk_scoring` through the existing `detection/lock.js`.

One run: acquire lease → select users whose anomaly rows (`created_at`) or
episodes (`updated_at`) changed since their `ueba_user_risk_state.updated_at`,
plus users with a non-low level (so decay is applied) → for each:
`loadRiskInputs` → `computeUserRisk` → `ueba_risk_store` → alert rules →
escalation policy → release lease. Every write is keyed by a unique
constraint, so a rerun or overlap cannot duplicate anything.

Why not inside `detection/scheduler.js`: that job is verified and has
acceptance tests; adding a stage changes its timing, lease duration and failure
semantics. A separate job leaves it untouched and is independently switchable.
`src/index.js` gets one `startUebaRiskJob(supabase)` call and SIGTERM handling
mirroring the detection job.

Operational dependency: risk is only meaningful when
`UEBA_DETECTION_JOB_ENABLED=true` **and** `UEBA_PERSISTENCE_SWEEPER_ENABLED=true`
(otherwise PERSISTENT episodes never close and inflate scores). The risk job
should log a warning code at start if either is off.

> **Implementation note (Phase 2, 2026-12-06).** The sweeper dependency above
> no longer applies to the score. `ueba_risk_inputs` and the engine stop
> counting an episode once its own window holds no qualifying anomaly
> (`last_detected_at > as_of − window_seconds`), whether or not anything has
> closed it, so an unclosed PERSISTENT episode cannot inflate scores. The
> sweeper still matters for timely RECOVERED/EXPIRED status in the episode
> table. The decay pass in the paragraph before ("users with a non-low level
> (so decay is applied)") is **not** implemented in Phase 2. Until it is,
> an inactive user keeps their last score as current; see "Inactive users"
> in [`ueba-risk-scoring.md`](ueba-risk-scoring.md#limitations).

Recommended (low-risk, separate) hardening: the persistence sweeper has no DB
lease; with two manager instances both sweep. It is idempotent so not a
correctness bug, only wasted work — listed in Phase 8, not required.

---

## 16. Tenant isolation

Verified: **the platform is single-tenant per Supabase project**; no table
has a tenant key. Adding `tenant_id` to UEBA tables alone would be an invented
relationship with nothing to reference, and partial multi-tenancy is worse
than none. Plan:

* Isolation boundary = Supabase project (one organisation) + role-based RLS +
  server `requireRole`, exactly as for every existing table.
* Every new table: RLS enabled, read policy identical to 0050, no
  authenticated write policy, `revoke insert, update, delete, truncate … from
  authenticated`, anon/public revoked, RPCs `service_role` only.
* Every new query is scoped by `user_id` where it concerns one person and is
  bounded (limit + window) where it lists many.
* If true multi-tenancy is a requirement, it is a **platform-wide** change
  (endpoints, incidents, alerts, profiles, all event tables) and must be its
  own project. **Owner decision required** (§20 R2).

## 17. Security considerations

* UEBA subject ids (`DOMAIN\user`) are personal data: never in logs (existing
  "codes and counts only" rule), never in the `alerts` bridge message.
* Reads restricted to admin/auditor/super_admin with MFA for admins
  (`requireRole`). There is **no "analyst" role**; mapping: analyst
  (read-only investigation) = `auditor`, triage (ack/resolve) = `admin`.
* All state changes go through the server with `logAuditAction`.
* Inputs validated (canonical user id, ISO times, limits ≤ 500, window ≤ 90 d,
  enums); typed errors → 400, never a stack trace.
* Resolution notes are free text from operators: length-capped, rendered as
  text (React escapes), never interpreted.
* No new dependencies on server or frontend.
* Score explanations reference anomaly ids and numbers only — no raw event
  content (anomaly rows contain none).

## 18. Testing strategy

* **Pre-req:** fix the acceptance-test time bomb (§2) so the suite is green.
* Pure units: `riskConfig` validation, `computeUserRisk` (each factor in
  isolation, bounds 0..100, monotonicity: adding an anomaly never lowers the
  score; recency decay; family cap; aggregate families excluded from
  diversity; insufficient-data path), alert rules, escalation policy.
* Property tests (pattern of `uebaProperties.test.js`): score ∈ [0,100],
  deterministic for same inputs, permutation-invariant.
* DB tests on PGlite with real migrations: constraints, RPC idempotency,
  advisory-lock serialisation, dedupe keys, RLS (read_only denied, auditor
  allowed, authenticated cannot write/truncate), CHECK restatements keep every
  previous value.
* Route tests (`app.listen(0)` + stubbed auth): 401/403 per role, MFA
  mandate, validation 400s, pagination, audit rows written.
* End-to-end (pattern of `uebaPipelineAcceptance.test.js`): synthetic events →
  sync → baseline → detection → persistence → risk → alert → escalation, with
  injected clock, rerun idempotency and two concurrent job instances.
* Frontend: `oxlint` + `vite build` + manual walkthrough by the owner (no
  frontend test framework exists; adding one is not proposed).
* Synthetic data only; no hosted database in tests.

## 19. Implementation sequence and dependencies

```
Pre-req  fix test time bomb ─┐
Phase 2  0052 + risk engine ─┼─▶ Phase 3  0053 + alerts ─▶ Phase 4  0054 + escalation
                             │                                  │
                             └──────────────▶ Phase 5  job + API + bridge ◀┘
                                                     │
                                                     ▼
                                   Phase 6  dashboard (after R1 decision)
                                                     │
                                   Phase 7  E2E ─▶ Phase 8  hosted rollout
```

Phase 3 needs Phase 2's `risk_score_id` and state transitions; Phase 4 needs
both. Phase 5 can start read-only endpoints (anomalies, episodes) in parallel
with Phase 3. Phase 6 needs Phase 5's API.

## 20. Breaking-change risks and open decisions

| # | Risk / decision | Mitigation |
|---|---|---|
| R1 | `origin/dashboard` (unmerged, 50 frontend files incl. a new shell and charts) will conflict with a UEBA tab added to the current `App.jsx` | **Decide before Phase 6** whether `dashboard` merges first; build UEBA views as self-contained components so only the registration point differs |
| R2 | No tenant model; the brief asks for tenant isolation | Treat as single-tenant (§16) unless the owner requires platform-wide multi-tenancy |
| R3 | Restating `alerts_type_check` / `notification_rules` / `audit_logs_action_check` can drop a value if the list is wrong (0024 exists because this happened before) | Restate from the latest migration of each, test that every previous value still inserts |
| R4 | Incident integration requires `incidents_source_check` change and an endpoint choice | Out of scope until the owner decides; alerts + notification bridge only |
| R5 | Scores depend on two opt-in jobs being enabled | Startup warning; Phase 8 checklist |
| R6 | Default weights are uncalibrated | Store `scoring_version` + `config_hash`; calibrate on synthetic scenarios; tune by env |
| R7 | Hosted DB lacks 0048–0051 (per notes; unverified) | Phase 8 applies 0048–0054 in order after a read-only check of what exists |
| R8 | `customer_profile_access` has no data source | Family simply contributes nothing; UI shows module status `no_source`; no fabricated data |
| R9 | `ueba_anomaly_results.user_id` ≤ 128 vs baseline ≤ 256 | New tables use 128; users with longer ids cannot have anomalies today either |
| R10 | Anomaly rows have no confidence/severity columns | Derived (§9.2), documented; no schema change to 0047 |
| R11 | `alerts` readable by `read_only` | Bridge message carries no identity; UEBA detail only in restricted table |
| R12 | Pre-existing: `notification_rules` never accepted `tamper_attempt` / `uninstall_token_generated` | Noted; 0053 restatement can include them if the owner wants (behaviour change — ask) |
| | *Implementation note (Phase 3):* | 0053 does **not** add them (owner brief: add only this phase's values); tests pin that they are still rejected |

## 21. Answers to the specific gap questions

1. **Customer-profile data source:** none. Ingest contract exists, never called. Needs an upstream producer + `UEBA_PROFILE_HASH_KEY`.
2. **Severity / confidence on anomalies:** not stored as such. Derivable from `anomaly_level`, `absolute_score`/`threshold_anomalous` (severity) and `sample_count`/`method` (confidence).
3. **Stable ids for persistent anomalies:** yes — `ueba_persistent_anomalies.id` (uuid), one open episode per (user, activity), closed rows never rewritten; members link results to exactly one episode.
4. **user_id / tenant_id on anomaly records:** `user_id` yes (text, canonical); `tenant_id` does not exist anywhere.
5. **History for trends:** yes — every observation (incl. NORMAL) is stored once with `occurred_at` and never updated.
6. **Can incidents represent UEBA alerts:** not without schema change (`endpoint_id NOT NULL`, source CHECK) and an access-model change; see §10.1.
7. **Job idempotency / concurrency:** detection job: DB lease + unique keys — yes. Persistence: re-derivation + advisory lock — yes. Sweeper: idempotent but no cross-instance lease.
8. **Reusable chart/table components:** no charts, no shared table on `main`; `StatTile`, `Modal`, `Toggle` only. `origin/dashboard` adds `console/charts.jsx` (unmerged).
9. **Analyst-level permissions:** no analyst role; roles are super_admin/admin/auditor/read_only. Auditor = read analyst, admin = triage.
10. **Reconstructing historical scores:** yes, from immutable anomaly rows and episode timestamps (§9.5); a back-fill command is planned in Phase 5.
