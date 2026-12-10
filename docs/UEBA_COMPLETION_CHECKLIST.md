# UEBA Completion — Implementation Checklist

Design: [`UEBA_COMPLETION_MASTER_PLAN.md`](UEBA_COMPLETION_MASTER_PLAN.md).
Legend: `- [ ]` not started · `- [x]` completed.

## Phase 1: Audit and planning

- [x] Inspect UEBA backend, migrations 0044–0051, alerts/incidents/notifications/audit, auth, jobs, routes
- [x] Inspect frontend (React 19 / Vite 8 / Tailwind 4, tab-based `App.jsx`, no router, no chart library)
- [x] Run UEBA test suite on `main` (714 tests: 713 pass, 1 time-dependent failure)
- [x] Write master plan and this checklist
- [ ] Owner decisions: R1 (dashboard branch order), R2 (tenancy), R4 (incident integration), R12 (notification_rules restatement)

## Phase 2: User Risk Scoring

- [x] Pre-req: fix `uebaPipelineAcceptance.test.js` time bomb (`enableSync()` before `sync()` in the New York DST test); full UEBA suite green (714/714)
- [x] `lib/ueba/risk/riskConfig.js`: defaults, `resolveRiskConfig`, `loadRiskConfigFromEnv` (throws on invalid), `levelFor(score)`, `configHash`
- [x] Validate `UEBA_RISK_LEVELS` (integers, 1 <= medium < high < critical <= 100)
- [x] `lib/ueba/risk/riskScore.js`: pure `computeUserRisk(inputs, config, { now })`
  - [x] severity (level weight × magnitude vs `threshold_anomalous`)
  - [x] confidence from `sample_count`
  - [x] recency decay (half-life)
  - [x] per-family cap; aggregate families (`overall_activity`, `daily_activity`) down-weighted and excluded from diversity
  - [x] persistence component (episodes PERSISTENT at `as_of`, by evidence time)
  - [x] diversity multiplier
  - [x] saturating 0–100 normalisation
  - [x] `insufficient_data` when nothing classifiable in the window (score null, never 0); no record at all for never-observed users
  - [x] explainable `components` (per family, top-10 contributors, persistent episodes, parameters); `config_hash` + `scoring_version` columns
- [x] `lib/ueba/risk/riskInputs.js`: bounded evidence read via `ueba_risk_inputs` (flagged rows in window, episodes persistent at `as_of`, classified count, truncation)
- [x] Migration `0052_ueba_user_risk_scores.sql`: `ueba_user_risk_scores`, `ueba_user_risk_state`, RPCs `ueba_risk_inputs` and `ueba_risk_store` (advisory lock, idempotent by evidence hash, revision on re-derivation, never moves `as_of` back), RLS as 0050, revokes, service_role grants
- [x] `lib/ueba/risk/riskStore.js`: `storeRiskSnapshot`, `getRiskState`, `listRiskHistory`, `listRiskLeaderboard`
- [x] `lib/ueba/risk/index.js` (`scoreUser`) + additive exports in `lib/ueba/index.js`
- [x] Tests: config validation, each factor, bounds, monotonicity, determinism/permutation property tests
- [x] Tests (PGlite): constraints, RPC idempotency, concurrent store, RLS read/deny as a signed-in session, no authenticated write/truncate
- [x] Calibration on synthetic scenarios, defaults recorded in docs (hand-built scenarios; not yet run through `scripts/ueba-eval/`)
- [x] `docs/ueba-risk-scoring.md`
- [x] Pre-commit review corrections:
  - [x] C1: an episode counts only while `last_detected_at > as_of − window_seconds` (its own window), identically in `ueba_risk_inputs` and `acceptEpisode`; tests for an activity no longer observed (with and without the sweeper), the EXPIRED path, and SQL/JS boundary agreement
  - [x] N1: `scoreUser` / `computeUserRisk` resolve the config through `resolveRiskConfig` (partial completed with defaults, invalid throws TypeError)
  - [x] N2: `diversityMinContribution` (default 0.25, `UEBA_RISK_DIVERSITY_MIN_CONTRIBUTION`)
  - [x] Docs: persistence wording (N7), limitations (N4 config switching, N5 inactive users), master plan §9/§15 implementation notes (N9)
  - [x] Test: scored → insufficient_data keeps history
- [ ] Deferred: N3 composite FK `(latest_score_id, user_id)` (database-integrity review), N5 inactive-user decay (Phase 5), N6 episode-query optimisation (when data volume justifies it)
- [x] Owner review of Phase 2 and commit (approved 2026-12-06)

## Phase 3: Behavioral Alerts

- [x] `lib/ueba/alerts/alertConfig.js`: triggers, severity mapping, `extremeFactor`, `riskMinLevel`, env loader (throws on invalid)
- [x] `lib/ueba/alerts/alertRules.js`: pure `evaluateAlertCandidates` for `persistent_anomaly`, `extreme_anomaly`, `risk_threshold` (inputs: Phase 2 state + `ueba_risk_inputs`)
- [x] Deterministic `dedupe_key` per trigger (derived in SQL from stored evidence); grouping by user + trigger + activity while open/acknowledged (columns + partial unique index instead of a text `correlation_key`)
- [x] Migration `0053_ueba_behavioural_alerts.sql`: `ueba_behavioral_alerts`, `ueba_behavioral_alert_occurrences` (one row per dedupe key, ever), RPCs `ueba_alert_upsert`, `ueba_alert_transition`
- [x] Same migration: restate `alerts_type_check` (+`ueba_behavioral_alert`) from the live 0019 list
- [x] Same migration: restate `notification_rules` alert_type CHECK (+`ueba_behavioral_alert`); R12 types NOT added (owner brief: only this phase's values)
- [x] Same migration: restate `audit_logs_action_check` from the live 0046 list (+`ueba.alert_acknowledge|resolve|dismiss|reopen`)
- [x] Status machine: open → acknowledged → resolved/dismissed; open → resolved/dismissed directly (owner decision); reopen (refused while the group is open); DB CHECK on status/timestamps/actors/resolution
- [x] Audit written inside `ueba_alert_transition`, same transaction (owner decision); actor must be admin/super_admin
- [x] `lib/ueba/alerts/alertStore.js` + `evaluateUserAlerts` orchestration (`lib/ueba/alerts/index.js`), additive exports in `lib/ueba/index.js`
- [x] Notification bridge: inside `ueba_alert_upsert` (same transaction, not a separate `notificationBridge.js`); one non-identifying `alerts` row per new alert and per severity rise of an open alert (owner decision); severity map
- [x] `routes/notificationSettings.js`: `ueba_behavioral_alert` added to `VALID_ALERT_TYPES` (owner decision); `NotificationsPage.jsx` picker left to Phase 6
- [x] Tests: config, rules, schema/allowed values/RLS/MFA, end-to-end store (dedupe across reruns, concurrency, grouping, severity rise, transitions + audit), notification-rules route
- [x] `docs/ueba-behavioral-alerts.md`
- [x] Owner review of Phase 3 and commit (approved 2026-12-07, `afbb572`)

## Phase 4: Risk Escalation

- [x] `lib/ueba/escalation/escalationPolicy.js`: §11 defaults, `UEBA_RISK_ESCALATION_POLICY` JSON loader (throws on invalid), policy version + hash
- [x] Pure `evaluateEscalationCandidates({ userId, to, from, state, policy })`: `level_increase`, `score_jump`, `sustained_critical`, `de_escalation` (inputs: two stored snapshots of the same config + the state, not the transient `{previous, current}` pair)
- [x] Cooldown per user per trigger, in evidence time; suppresses only the alert, the escalation is recorded `suppressed` (owner decision)
- [x] Migration `0054_ueba_risk_escalation.sql` (owner brief's file name): `ueba_risk_escalations` (append-only guard, `escalation_key` UNIQUE, no committed `pending`), RPC `ueba_escalation_record` (derives the predecessor, verifies every condition, per-user lock)
- [x] Escalation → `risk_escalation` behavioural alert through `ueba_alert_upsert` (one new branch; Phase 3 trigger lists restated + `risk_escalation`); level entries Phase 3 already alerts on are `covered`, history only (owner decision)
- [x] `lib/ueba/escalation/escalationStore.js` + `evaluateUserEscalations` (`lib/ueba/escalation/index.js`), additive exports in `lib/ueba/index.js`
- [x] Tests: policy, rules (each trigger, boundaries, stale state, simultaneous), schema (allowed values, append-only, RLS/MFA, grants), end to end (no repeat on rerun, concurrency, cooldown, covered, de-escalation recorded without alert, lifecycle + audit, rollback)
- [x] `docs/ueba-risk-escalation.md`
- [x] Owner review of Phase 4 and commit (`8b6abe8`)

## Phase 5: Backend Integration

- [x] `lib/ueba/pipeline/`: `runUserRiskPipeline` (score → alerts → escalation, fixed order, recovery stage, per-user queue), `backfillUserRisk`, progress wrappers
- [x] `lib/ueba/risk/scheduler.js` `startUebaRiskJob`: opt-in env, lease `ueba_risk_scoring`, bounded batches, changed-user selection (watermark + unfinished snapshots + configuration), codes-only logs, graceful stop
- [x] Decay pass: **not implemented** (owner brief: no new decay policy; inactive users keep their last score, tested)
- [x] Startup warning when detection job or persistence sweeper is disabled
- [x] Wire in `src/index.js` (start + SIGTERM/SIGINT stop), existing jobs untouched
- [x] Migration `0055_ueba_risk_pipeline.sql`: progress table (service-only), candidate/mark/users/instants functions, keyset read functions, overview, three indexes; nothing existing changed (tested)
- [x] `routes/uebaRisk.js`: overview, leaderboard, user state, history, config, anomalies, persistent anomalies, escalations, user summary
- [x] `routes/uebaAlerts.js`: list, detail, acknowledge/resolve/dismiss/reopen; audit by `ueba_alert_transition` in the same transaction (not `logAuditAction`, which would log twice)
- [ ] Optional `POST /ueba/risk/users/:userId/rescore` — **deferred**: needs a new `audit_logs` action (restating `audit_logs_action_check`, R3); owner decision
- [x] Register routers in `src/index.js`
- [x] History back-fill command (`scripts/ueba-risk-backfill.js`): one instant at a time, oldest first, full pipeline per instant, under the job lease, idempotent, resumable
- [x] Route tests: 401/403 per role, MFA, validation, keyset pagination, audit rows
- [x] Pipeline, job, schema tests (`uebaRiskPipeline`, `uebaRiskJob`, `uebaPipelineSchema`, `uebaRiskRoutes`)
- [x] `docs/ueba-risk-pipeline.md`; `docs/ueba-integration.md` updated with the new stages and env variables; `.env.example`
- [ ] Owner review of Phase 5 and commit

## Phase 6: SOC Dashboard

- [ ] Resolve R1 (merge order with `origin/dashboard`)
- [ ] `lib/api.js`: UEBA API functions
- [ ] `App.jsx` (or `ConsoleShell` if R1 says so): `UEBA_ROLES` gate + `ueba` tab
- [ ] `components/ueba/UebaPage.jsx` sub-navigation and user drawer
- [ ] `UebaOverview.jsx`: tiles, risk distribution, trend
- [ ] `UebaRiskLeaderboard.jsx`
- [ ] `UebaUserInvestigation.jsx`: score breakdown, history, anomalies, episodes, alerts, escalations, baseline module status (incl. `no_source`)
- [ ] `UebaAnomaliesTable.jsx` with filters
- [ ] `UebaAlertsPanel.jsx` with actions (admin) and read-only mode (auditor)
- [ ] `UebaEscalations.jsx`
- [ ] `uebaCharts.jsx` inline SVG (or reuse `console/charts.jsx`), accessible colours, labels
- [ ] `AlertCenter.jsx`: label for `ueba_behavioral_alert`
- [ ] Empty / loading / error / insufficient-data states
- [ ] `oxlint` clean, `vite build` succeeds

## Phase 7: End-to-End Testing

- [ ] Acceptance test: synthetic events → sync → baseline → detection → persistence → risk → alert → escalation (injected clock)
- [ ] Rerun idempotency across the whole chain
- [ ] Two concurrent risk-job instances: one runs, no duplicates
- [ ] Recovery: episode RECOVERED/EXPIRED lowers score over time; de-escalation recorded
- [ ] Insufficient-data users never appear as low risk
- [ ] RLS matrix for every new table (super_admin, admin, auditor, read_only, anon)
- [ ] Full server suite green (`npm test`)
- [ ] Manual dashboard walkthrough on local Supabase with synthetic data (owner)

## Phase 8: Production Readiness

- [ ] Read-only check of hosted schema: which of 0048–0054 objects exist
- [ ] Apply 0048–0051 to hosted (owner-approved), then 0052–0054
- [ ] Env documented: `UEBA_DETECTION_JOB_ENABLED`, `UEBA_PERSISTENCE_SWEEPER_ENABLED`, `UEBA_RISK_*`, `UEBA_RISK_ESCALATION_POLICY`
- [ ] Notification rule for `ueba_behavioral_alert` configurable in Notifications page
- [ ] Optional: DB lease for the persistence sweeper (multi-instance)
- [ ] Retention policy decision for risk history / alerts (none exists for UEBA tables today)
- [ ] Runbook: tuning weights, interpreting components, false-positive handling
- [ ] README / docs index updated
