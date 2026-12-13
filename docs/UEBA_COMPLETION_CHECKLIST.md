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

- [x] Resolve R1 (merge order with `origin/dashboard`): dashboard merged as 2b5327b; the UEBA tab lives in `App.jsx` and `ConsoleShell` (OVERVIEW group)
- [x] `lib/api.js`: UEBA API functions
- [x] `App.jsx` (or `ConsoleShell` if R1 says so): `UEBA_ROLES` gate + `ueba` tab
- [x] `components/UebaPage.jsx` sub-navigation and user drawer (one file; sections are inner components)
- [x] Overview: tiles, risk distribution, trend
- [x] Risk leaderboard (level / minimum-score filters, keyset paging)
- [x] User drawer: score breakdown, history, episodes, open alerts, recent escalations, baseline module status, activity timeline (user anomalies via the Anomalies section filter)
- [x] Anomalies table with filters
- [x] Alerts panel with actions (admin / super_admin) and read-only mode (auditor)
- [ ] `UebaEscalations.jsx` (PARTIAL: per-user escalations in the drawer; no cross-user escalation list yet)
- [x] Charts: inline bar charts with `role="img"` labels and per-bar titles (no new chart library)
- [ ] `AlertCenter.jsx`: label for `ueba_behavioral_alert`
- [x] Empty / loading / error (403 shown as a role message) / insufficient-data states
- [x] `oxlint` clean (one pre-existing warning in `useAuth.jsx`), `vite build` succeeds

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

## Sections 15 and 16: User Activity Monitoring and UEBA-Lite completion

Work of 2026-12-12, uncommitted on `main` (not committed, pushed or deployed;
0058 not applied to hosted). Details: [`USER_ACTIVITY_MONITORING.md`](USER_ACTIVITY_MONITORING.md).
Legend: **DONE** implemented and tested with mocks / PGlite · **PARTIAL** · **NOT DONE** ·
**NOT VERIFIED** (no real Windows session test) · **BLOCKED** (needs something outside this repo).

### Section 15: User activity monitoring

| Requirement | Status | Notes |
|---|---|---|
| User login detection | DONE · NOT VERIFIED | SCM `SessionLogon` → `session.logon` (confirmed); session token SID |
| User logout detection | DONE · NOT VERIFIED | SCM `SessionLogoff` → `session.logoff` with `ended_at` and duration (only when the logon was seen) |
| Lock / unlock, RDP disconnect / reconnect | DONE · NOT VERIFIED | Duplicates dropped; a connect right after a logon is not a reconnect |
| Session tracking across agent restarts / reboots | DONE · NOT VERIFIED | Encrypted state file; `session.observed` / `session.end_unobserved` (`agent_restart`, `system_restart`, `session_missing`), never an invented time |
| Failed logon attempts | NOT DONE | Needs Security-log auditing (4625) |
| Idle time tracking | DONE · NOT VERIFIED | `GetLastInputInfo` in the session helper; transitions only; per-session `idle_seconds` |
| Active time / application usage | DONE · NOT VERIFIED | Per app, session and hour; locked / idle / disconnected time excluded; evidence-gap cap |
| USB activity per user | DONE · NOT VERIFIED | Console-session attribution (inferred), `device_activity` in UEBA |
| Browser activity per user | DONE · NOT VERIFIED | Browser process token (`process_token`) for uploads and phishing URLs |
| Privacy (no keystrokes, titles, content, URLs) | DONE | Strict field whitelists agent → manager; executable path opt-in; `excluded_users` |
| Policy and console form | DONE | `monitor_user_activity`, `user_activity_config`, form validated against the manager |
| Retention | DONE | `USER_ACTIVITY_RETENTION_DAYS` (default 90), hourly prune |
| After-hours activity | DONE (existing) | Specialized after-hours baseline; now also fed by session / application events |

### Section 16: UEBA-Lite

| Requirement | Status | Notes |
|---|---|---|
| Baselines from session, device and application activity | DONE | New categories `session_activity`, `device_activity`; `app:<exe>` from `app.usage` |
| Baseline of session duration / active minutes | PARTIAL | Stored per session; engine baselines counts, not sums |
| Customer-profile access baseline | BLOCKED | No source emits customer-profile events (contract exists in `customerProfile.js`) |
| Anomaly persistence in the daily job | DONE | Unset window → 7 days (documented effect); explicit short window still refuses |
| Identity quality (inferred / service accounts) | DONE | `identity_source = inferred` + `identity_inferred`; service SIDs → unresolved |
| SOC dashboard (overview, risk, user detail, anomalies, alerts, timeline) | DONE · PARTIAL | No cross-user escalation list (see Phase 6) |
| RLS / role gating for new data | DONE | admin / auditor / super_admin; `read_only` 403 and no tab |
| Tests | DONE | Agent 1534/1534; manager UEBA + user-activity suites all pass (one acceptance fixture updated to seed every sync source) |
| Real-device validation | PARTIAL · D1 found and **fixed** | 2026-12-13, on the dev workstation using a harness that runs the agent's own classes (installed agent untouched), one read-only probe as SYSTEM, and PGlite. **Found D1:** `WindowsUserSessions.IsLocked` read the wrong WTSINFOEX offset, so active sessions read as locked. Fixed (offset 16 + 3 tests; agent 1537/1537) and re-validated live. **Passed live:** policy gating, existing-session representation, session SID (SYSTEM), idle/active, app time (chrome 365 s / code 29 s), the lock notification and locked-time exclusion, console and browser-process attribution, route → DB → UEBA sync, RLS. **Still NOT TESTED or BLOCKED:** unlock capture, logon/logoff, RDP, missed sessions, hour-boundary split, physical USB, the service/pipe/uploader path. Details: [`USER_ACTIVITY_VALIDATION.md`](USER_ACTIVITY_VALIDATION.md) |
| Hosted migration 0058 | NOT DONE | Owner action |
