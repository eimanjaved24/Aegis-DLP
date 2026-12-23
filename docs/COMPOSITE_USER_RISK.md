# Composite user risk (formula v1): calculation only
Code: `manager/server/src/lib/ueba/risk/compositeRisk.js`

1. One row per event (latest formula version), one value per activity group.
2. Events inside an incident count only through the incident.
3. Events below 25 are ignored; 7-day window, 3-day half-life.
4. Per source: strongest value, +10% per repeat (max 3).
5. Event part: strongest source + 15% of the others.
6. composite = top + 0.25 x other parts x (1 - top/100).

The behaviour score is shown separately and is not decayed again.
Defaults are uncalibrated.

## Not done
No user attribution on event scores, no database, API or incident input yet.
Overlap between anomalies and their events is damped, not removed.

## API (supersedes "no database, API" above)
`GET /api/ueba/risk/users/:userId/composite` (admin, auditor, super_admin; MFA
rules as other UEBA routes). Calculated on request from the stored behaviour
score and up to 1000 recent event scores. No history, settings or incident input.

## SOC ranking

The user ranking uses the same composite (behaviour + events) as the user lookup. A source filter gives an event-only ranking. Escalations still use event-only scores, pending a team decision.

## Escalations and behaviour
Decision for now: escalations stay event based, without the behaviour score.
Behaviour already has its own escalation (0054); including it here would raise two
escalations for one signal, and automatic enforcement could lock a workstation because of
unusual but permitted behaviour. The team can still change this.
