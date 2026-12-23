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

## Correlated incidents (formula v2)
Code: `incidentInput.js`. Applies to user and device risk, their ranking and escalation. This
replaces "no incident input" above.

- Off by default. Turn on under Risk settings, "Correlated incidents" (`incidents.enabled`);
  use Preview impact first, because it changes live scores and escalations. While it is off no
  central table is read.
- Input: incidents of the central engine (0079, 0080) that are open or under investigation.
  Resolved and dismissed incidents do not count; their events then count one by one.
- Value: severity points x the confidence setting for the correlation strength (strong
  confirmed, moderate high, weak low), and at least the strongest event behind it. Decays
  from the end of the correlated activity, in the same window as events.
- No double counting: events behind an incident, and the rest of the same print job, USB
  connection or file activity, count only through the incident.
- The final score is the higher of the scores with and without incidents, so correlation can
  raise a score but never lower it. With several incidents, the strongest one counts.
- Device importance (1.1/1.2) raises single events, not the incident: the central engine already
  raised the severity of events on important devices.
- One database read. At most 300 groups of open incidents, newest first; when there are more, the
  result says so (`incidents_truncated`), the screens show it and the server logs a warning.
- A user gets an incident only if the engine tied it to them (confirmed or inferred).
- File events have no agent id, so they are matched by device and exact time.
- Session scores and source-filtered rankings do not use incidents. Ordinary incidents, one
  per event, are not an input either: they are the same signal as the event.
- Needs CENTRAL_SYNC, ENRICHMENT, CLASSIFICATION, CORRELATION and INCIDENTS `_ENABLED=true`.
  If the tables do not exist there are no incidents; any other read error is reported.

## Escalations and behaviour
Decision for now: escalations stay event and incident based, without the behaviour score.
Behaviour already has its own escalation (0054); including it here would raise two
escalations for one signal, and automatic enforcement could lock a workstation because of
unusual but permitted behaviour. The team can still change this.
