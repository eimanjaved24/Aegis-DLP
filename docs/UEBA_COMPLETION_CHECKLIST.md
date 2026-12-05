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

- [ ] Pre-req: fix `uebaPipelineAcceptance.test.js` time bomb (`enableSync()` before `sync()` in the New York DST test); full UEBA suite green
- [ ] `lib/ueba/risk/riskConfig.js`: defaults, `resolveRiskConfig`, `loadRiskConfigFromEnv` (throws on invalid), `levelFor(score)`, `configHash`
- [ ] Validate `UEBA_RISK_LEVELS` (contiguous, 0..100, ascending, four named levels)
- [ ] `lib/ueba/risk/riskScore.js`: pure `computeUserRisk(inputs, config, asOf)`
  - [ ] severity (level weight × magnitude vs `threshold_anomalous`)
  - [ ] confidence from `sample_count`
  - [ ] recency decay (half-life)
  - [ ] per-family cap; aggregate families (`overall_activity`, `daily_activity`) down-weighted and excluded from diversity
  - [ ] persistence component (episodes PERSISTENT at `asOf`)
  - [ ] diversity multiplier
  - [ ] saturating 0–100 normalisation
  - [ ] `insufficient_data` when no ready baseline (score null, never 0)
  - [ ] explainable `components` (per family, top-10 contributors, thresholds, config hash)
- [ ] `lib/ueba/risk/riskInputs.js`: bounded reads of flagged anomalies in window and episodes overlapping window; baseline status
- [ ] Migration `0052_ueba_user_risk_scores.sql`: `ueba_user_risk_scores`, `ueba_user_risk_state`, RPC `ueba_risk_store` (advisory lock, ON CONFLICT DO NOTHING, never moves `as_of` back), RLS as 0050, revokes, service_role grants
- [ ] `lib/ueba/risk/riskStore.js`: `storeRiskSnapshot`, `getRiskState`, `listRiskHistory`, `listRiskLeaderboard`
- [ ] `lib/ueba/risk/index.js` + additive exports in `lib/ueba/index.js`
- [ ] Tests: config validation, each factor, bounds, monotonicity, determinism/permutation property tests
- [ ] Tests (PGlite): constraints, RPC idempotency, concurrent store, RLS read/deny, no authenticated write/truncate
- [ ] Calibration on synthetic scenarios (via `scripts/ueba-eval/`), defaults recorded in docs
- [ ] `docs/ueba-risk-scoring.md`

## Phase 3: Behavioral Alerts

- [ ] `lib/ueba/alerts/alertConfig.js`: triggers, severity mapping, `extremeFactor`, env loader
- [ ] `lib/ueba/alerts/alertRules.js`: pure `evaluateAlertCandidates` for `persistent_anomaly`, `extreme_anomaly`, `risk_threshold`
- [ ] Deterministic `dedupe_key` per trigger; `correlation_key` aggregation while open/acknowledged
- [ ] Migration `0053_ueba_behavioral_alerts.sql`: `ueba_behavioral_alerts`, RPCs `ueba_alert_upsert`, `ueba_alert_transition`
- [ ] Same migration: restate `alerts_type_check` (+`ueba_behavioral_alert`) from 0019's full list
- [ ] Same migration: restate `notification_rules` alert_type CHECK (+`ueba_behavioral_alert`; R12 decision for the two missing older types)
- [ ] Same migration: restate `audit_logs_action_check` from 0046's full list (+`ueba.alert_acknowledge|resolve|dismiss|reopen`)
- [ ] Status machine: open → acknowledged → resolved/dismissed; reopen; timestamps/actors consistent (DB CHECK)
- [ ] `lib/ueba/alerts/alertStore.js`
- [ ] `lib/ueba/alerts/notificationBridge.js`: one `alerts` row per NEW behavioural alert, no user id in message, severity map
- [ ] Tests: rules, dedupe across reruns, aggregation, transitions, CHECK restatements keep every previous value, RLS
- [ ] `docs/ueba-behavioral-alerts.md`

## Phase 4: Risk Escalation

- [ ] `lib/ueba/escalation/escalationPolicy.js`: defaults, `UEBA_RISK_ESCALATION_POLICY` JSON loader (throws on invalid)
- [ ] Pure `evaluateEscalation(previous, current, history, policy)`: `level_increase`, `score_jump`, `sustained_critical`, `de_escalation`
- [ ] Cooldown per user per trigger
- [ ] Migration `0054_ueba_risk_escalations.sql`: `ueba_risk_escalations` (append-only, `escalation_key` UNIQUE), RPC `ueba_escalation_record`
- [ ] Escalation → `risk_escalation` behavioural alert (Phase 3 store)
- [ ] Tests: each trigger, no repeat on rerun, cooldown, de-escalation recorded without alert
- [ ] `docs/ueba-risk-escalation.md`

## Phase 5: Backend Integration

- [ ] `lib/ueba/risk/scheduler.js` `startUebaRiskJob`: opt-in env, lease `ueba_risk_scoring`, bounded batches, changed-user selection, decay pass, codes-only logs, graceful stop
- [ ] Startup warning when detection job or persistence sweeper is disabled
- [ ] Wire in `src/index.js` (start + SIGTERM/SIGINT stop), existing jobs untouched
- [ ] `routes/uebaRisk.js`: overview, leaderboard, user state, history, config, anomalies, persistent anomalies, escalations, user summary
- [ ] `routes/uebaAlerts.js`: list, detail, acknowledge/resolve/dismiss/reopen with `logAuditAction`
- [ ] Optional `POST /ueba/risk/users/:userId/rescore` (admin, rate-limited, audited)
- [ ] Register routers in `src/index.js`
- [ ] History back-fill command (`scripts/ueba-risk-backfill.js`): recompute snapshots for past days, idempotent
- [ ] Route tests: 401/403 per role, MFA, validation, keyset pagination, audit rows
- [ ] `docs/ueba-integration.md` updated with the new stages and env variables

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
