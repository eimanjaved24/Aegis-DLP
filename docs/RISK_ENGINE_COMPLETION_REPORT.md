# Unified risk engine: completion report
Branch `feature/ueba-event-risk`. Companion documents: architecture, event risk, composite
user risk, session and device risk, configuration guide, test results, gap analysis.

**Status: partly complete.** The scoring, settings, ranking and escalation layers work and
are tested. It is not a finished system: see "Not done" and "Known limitations".

## 1. Existing functionality reused
The UEBA behaviour score (`riskScore.js`, `riskConfig.js` hashing and levels), UEBA user
identity rules (`normalizeSourceRow`), migrations 0052 to 0058, the console design and
`UebaPage`, the RBAC and MFA middleware (`requireAuth`, `requireRole`), the user session
table from migration 0058, and the Bluetooth module's own `risk_score`. The behaviour score
and its `insufficient_data` status are unchanged and still shown separately.

## 2. What was added
| Area | What exists |
|---|---|
| Event risk (formula v2) | 0 to 100 score with factors, config hash and formula version; stored immutably per event and config; idempotent; missing severity gives `insufficient_data` |
| Sources fed | Bluetooth, print, file, USB, browser upload, PII, clipboard, phishing, screenshot, network, webcam (11 of 13). Application and session activity are not scored (no security signal) |
| Composite user risk (v1) | Behaviour score plus event part, damped; decay, caps, duplicate and activity-group protection; incident input supported but nothing feeds it |
| Device and session risk (v1) | On-request scores from stored event scores; session link needs migration 0065 |
| Settings | Versioned, validated overrides for event, user, device and session; separate thresholds; admin-only writes; history screen |
| SOC view | Highest-risk users, devices and events with source and period filters and change since yesterday |
| Escalation | High and critical users and devices: open once, raise, lower, recover, acknowledge, resolve, 24 hour suppression after a manual resolve, audit events; screen; optional scheduled job |
| Retention | Optional pruning of old event scores (`RISK_SCORE_RETENTION_DAYS`); audit tables are never pruned |
| Central engine | Canonical event adapter and documented contract; no engine exists to connect to |

## 3. Migrations
0062 event scores, 0063 attribution, 0064 settings, 0065 session link, 0066 escalation, 0068
suppression. (The other numbers in between belong to other modules.) Apply in order after 0052 to 0058.
None were applied by me; the team Supabase was changed by hand with the team's agreement,
and it first needed 0052 to 0055 re-applied because it held an older UEBA schema.

## 4. Evidence
| Claim | Evidence |
|---|---|
| Scores, settings, ranking, escalation behave as designed | 1666 server tests pass at the last full run (synthetic data, in-process PostgreSQL with the repository migrations); the frontend builds |
| Database access rules | `uebaRiskAccess.test.js`: read_only sees nothing, auditor reads, no direct writes, escalation functions server-only |
| Route roles and MFA | Settings route tests; the escalation routes reuse the same guard |
| Real agent, real console | File-to-USB events from the installed agent were scored, attributed to the Windows user and shown; a settings change moved a device from medium to high without changing user thresholds; an escalation was opened, acknowledged, resolved, suppressed, reopened at a higher level and recovered |
| No double counting | Unit tests and the synthetic end-to-end scenario (a redelivered event counts once; four activities, none twice) |

A passing unit test is not end-to-end proof, and a score in the console is not proof its
calculation is right. The live checks used file events only.

## 5. Not done
Behaviour score shown beside a composite for a user with a ready baseline (the detection job
failed on connection errors during testing); real USB, print, browser-upload, PII, clipboard,
phishing, screenshot and network events through the live pipeline; incident input; device
criticality and ownership; stored composite, device and session history; a sessions ranking;
notifications for escalations; escalation flapping protection; impact preview in settings;
migration of the old environment-variable thresholds; central engine integration.

## 6. Known limitations
Default weights, thresholds and the rules for the newer sources are uncalibrated proposals.
Composite, device and session scores are calculated on request, not stored. Reads are
bounded (1000 rows per entity, 5000 for rankings) and count only events that can contribute to a score
(25 and above by default), so thousands of informational events do not hide a serious one; a live check
found the earlier version did (device 86 in the ranking, 90 on the device page). Events scored before migrations 0063 and
0065 lack a user or session. Bluetooth risk comes from the agent's score; the server weights
it and does not classify devices. Screenshot and network events are not user-attributed.
The behaviour part and the event part come from overlapping signals, so they are damped, not
separated. Performance has only synthetic measurements (`RISK_ENGINE_PERFORMANCE.md`): no production latency or database growth figures exist.

## 7. Deployment
Apply 0062, 0063, 0064, 0065, 0066, 0068, then deploy the server and frontend. Optional
settings in `server/.env`: `RISK_ESCALATION_JOB_ENABLED`, `RISK_ESCALATION_INTERVAL_SECONDS`,
`RISK_SCORE_RETENTION_DAYS`. Rollback: see `UNIFIED_RISK_ENGINE_ARCHITECTURE.md`; after 0066
and 0068, also drop the two escalation tables and their functions.

## 8. Changed files
Run `git diff --name-only 9c14d8d..HEAD` for the exact list. They are: the six migrations above;
`manager/server/src/lib/ueba/risk/` (eventRisk, eventRiskAdapters, eventRiskStore, compositeRisk,
compositeService, deviceService, sessionService, rankingService, riskSettings, escalationService,
escalationJob, riskRetention, canonicalAdapter); `routes/agents.js` and `routes/uebaRisk.js`;
frontend `UebaPage`, `UebaRiskScores`, `UebaRiskSettings`, `UebaRiskEscalations`, `lib/api.js`;
their tests; and the documents in `docs/`.

## 9. Completion matrix
| Component | Implemented | Tested | Evidence | Remaining work |
|---|---|---|---|---|
| Behaviour score | Existing | Existing tests | Unchanged | Show beside composite live |
| Event risk | Yes, 11 of 13 sources | Unit and database tests | Live: file events only | Calibration; live check of other sources |
| Composite user risk | Yes (calculation, API) | Unit, route, end-to-end (synthetic) | Live: event part only | Incidents, history, behaviour overlap |
| Session risk | Yes (API) | Database test, end-to-end | None live | Link sources without session ids; history |
| Device risk | Yes (API) | Database test, end-to-end | Live | Criticality, ownership, history |
| Bluetooth | Yes, via agent score | Unit | None live | Live events; allowlist cases come from the agent |
| Source weights, thresholds | Yes, versioned | Route and database tests | Live | Impact preview, env migration |
| Escalation | Yes | Database, job, end-to-end | Live | Notifications, flapping, session escalation |
| SOC dashboard | Ranking, settings, escalations | Ranking tests | Live | Sessions ranking, more filters |
| Central engine | Adapter and contract | Unit | None | Real engine |
| Performance | Bounded reads, retention | Synthetic benchmark script | `RISK_ENGINE_PERFORMANCE.md` (synthetic, developer machine) | Measure on the real stack |

## Update, 22 December 2026

- Shown live: behaviour score (78) beside the composite score (79) for one user.
- Added, tested on synthetic data only (1672 server tests pass, console builds): explanation view, event risk details API, score history (migration 0069, not yet applied), session ranking, ranking and escalation filters, scoring counters, remaining settings controls and impact preview. This replaces the items listed above as missing for these.
- Still open: live checks, team review of weights and source rules, related incidents and the central engine adapter, device criticality and ownership, migration of environment thresholds.

## Update, 23 December 2026

Fixed: the create and modify events of one file copy counted as two activities. File event
scores now share a group key per file, device and UTC day. In the live data 4 of 9 files
written to USB had been counted more than once. Scores stored before the fix keep no group
key and age out of the window. A copy that crosses midnight UTC still counts twice.
1676 server tests pass (synthetic data).

Live check of event sources (team Supabase, installed agent; stored scores read on 23 December):

| Source | Live result |
|---|---|
| USB, enforced block | Verified: score 48, severity medium, confirmed |
| USB, failed block | Verified: score 78, severity high, confirmed |
| Print, sensitive block | Verified: score 65. Replaces the "not verified" note of 20 December in the test results |
| Browser upload | Verified: scores 36 and 43. No user attributed |
| Clipboard | Verified: up to 81, with user and Windows session |
| Bluetooth, file, webcam | Scores present |
| PII, phishing, screenshot, network | Not verified: no live scores stored |

Service code behind the new screens, run read-only against the live data (not clicked through
in the browser):

| Function | Result |
|---|---|
| Device and user explanation | Works: score, previous score, factors, weights and history returned |
| Session explanation | Not verified: no scored session exists |
| Ranking filters (source, level, trend, minimum score) | No returned item violated its filter |
| Settings preview | No changes for unchanged settings; thresholds in the wrong order refused |

Now possible: the central event engine is in `main` (migrations 0075 to 0086), including a
device criticality table (`endpoint_asset_context`, no rows yet) and correlated incidents.
Earlier statements here that no engine exists are out of date.

Still open: the four sources above; session explanation; a browser walk-through of the new
screens; device criticality and ownership confidence in device risk; migration of the
environment thresholds; correlated incidents as a risk input; team review of default weights,
source rules and whether escalations include behaviour.

## Second update, 23 December 2026

`main` was merged into this branch. Built and tested on synthetic data only, not yet used
live: device criticality in device risk, ownership confidence, and saved behaviour
thresholds that replace `UEBA_RISK_LEVELS`. See `SESSION_AND_DEVICE_RISK.md` and
`RISK_CONFIGURATION_GUIDE.md`. New migration: 0088 (one more audit action), not applied.
Also fixed: reading the settings screen made the server keep those settings until a restart
or the next save, so a change made by another server process was not picked up.
These three items are no longer open in the list above; the rest of that list is.

## Third update, 23 December 2026
- Three default source weights revised, with reasons (`EVENT_RISK_SCORING.md`). Escalations
  stay without the behaviour score (`COMPOSITE_USER_RISK.md`). Both are open to team review.
- `RISK_LIVE_CHECKS.md` and `scripts/risk-live-check.js` cover the checks for PII, phishing,
  screenshot, network and a scored session (results below).
- Correlated incidents as an input to user and device risk (composite v2, device v3), off by
  default. The central engine owner allowed `incidentInput.js` as the one file that may read the
  central tables, with conditions: importance not counted twice, a reported limit on groups of
  open incidents, one database read, an on/off setting. All are built; the guard test enforces the
  exception. Tested with the central engine's own correlation code on synthetic data. Not verified
  live: the hosted database has no correlation groups. Only the query itself was accepted there.

## Live results, 23 December 2026 (from 15:33 UTC)
Real events from the installed agent on one Windows 11 computer, with synthetic test data.

| Source | Result |
|---|---|
| PII | Verified: 68, high (agent score 95 x 0.8 x 0.9) |
| Screenshot | Verified: 28, medium, for a detected capture; 14, low, for the related signals |
| Session | Verified: one scored session, 31, medium, from 2 activities (5 screenshot scores) |
| Network | Verified: 35, medium (rule score 50 x 0.7), from a lookup of a blocked domain in PowerShell |
| Phishing | Verified on a second try: 34, medium (typosquat rule), with the page kept in front |

Limitation found: `example.com` opened in a browser was not detected. Chrome made most of about
400 browser connections, but Windows recorded only 2 DNS lookups by it. The likely cause is
Chrome's own DNS resolver. Blocked-domain detection should not be relied on for Chrome.

## Print user names, 23 December 2026
The Windows spooler reports a job owner without a domain ("Affaf"), so printing was counted under a
second user. Print events now get the full account name when they arrive, if exactly one known
account of that device matches (`lib/printIdentity.js`); `user_context` keeps the reported name. Jobs
sent from another computer, and jobs from old agents, keep the name as reported. Scores stored
before this change cannot be changed (the table is immutable) and leave the window after 7 days.
