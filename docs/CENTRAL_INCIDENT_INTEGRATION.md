# Central incident decisions and alert integration (Phase 6)

Code: `manager/server/src/lib/central/incidentDecision.js` (policy, pure) and `canonical_incident_apply` (migration 0080, writes).
Switches: `CENTRAL_INCIDENTS_ENABLED=true` (create and update incidents), `CENTRAL_INCIDENT_ALERTS=true` (also write alerts).
Both default to false. Needs Phase 5 on.

## What already existed (investigated, and left alone)
* Ten per-source triggers (`incidentize_*`) on the source tables create a row in `incidents` and an `incident_created` alert for events that
  need one. **None is changed, replaced or removed.** Their incidents and alerts continue exactly as before.
* `alerts` rows are delivered by `lib/notifier.js`, which subscribes to inserts on `alerts` and sends to the channels mapped to the alert type.
* The Alert Center reads `alerts`; the Incidents page reads `incidents`. Every signed-in role, including read_only, can read both tables.

## What Phase 6 adds
A correlated incident is **one more incident** next to the source incidents, in the same `incidents` table, with `source = 'correlation'`,
`action_taken = 'logged'` (correlation never blocks anything) and no file path or policy. It does not merge with or replace the source incidents.

Which groups become incidents: strength moderate or higher (configurable), rule not switched off. Weak groups stay associations; if one later
becomes moderate, it is picked up then.

**Severity** (explained in `canonical_incident_links.explanation`): the most severe related event (at least low); sensitive-file rules at least
medium; strong correlation one level up; identity is never used; never lowered once raised.

## Once only
* A group belongs to at most one incident. `(group_id, revision)` in `canonical_incident_history` is the idempotency key, so repeating a run,
  a retry or a second manager instance cannot create a second incident or alert. Writes are in one transaction under a lock.
* Groups are decided strongest first. A group that shares an event with a group already in an incident joins that incident, so one scenario
  (USB, sensitive file, copy, upload, network) is one incident holding several groups.
* New evidence on a known group **updates** the incident (summary counts, time) and sends nothing.

## Notifications (only if `CENTRAL_INCIDENT_ALERTS=true`)
An alert is written only when an incident is **created**, **escalated** to a level above anything already notified, or **reopened**, and only at or
above `notifyMinSeverity` (default medium). It uses the existing alert type `incident_created` and severities (info, warning, critical), so
existing notification rules, email and webhook channels and the Alert Center pick it up with no change, and also means a channel subscribed to
`incident_created` will receive these. The text names no person, file, hash or destination, because read_only can read alerts.

## Lifecycle
The application's statuses are kept: open, investigating, resolved, false_positive.

| Assignment state | In this engine |
|---|---|
| Open | `status = open` on creation |
| Updated | history kind `updated` / `attached`; `updated_at` and summary change |
| Escalated | history kind `escalated`; `canonical_incident_links.severity` rises |
| Acknowledged | `investigating`, set by an analyst; left alone |
| Resolved | `resolved`, set by an analyst |
| Reopened | resolved incident plus new evidence: back to `open`, `reopen_count` +1, previous status and note kept in history |
| Dismissed | `false_positive`; evidence is still attached but it is never reopened and never notifies |

## Changes to existing objects
1. `incidents_source_check` also accepts `correlation` (rollback in the migration header).
2. One correction of Phase 5 data: groups of the three count-based rules that were "strong" on user and time alone become "moderate" (rules v2).
   Code now caps them the same way.

## Known gaps
* Fixed in the follow-up to Phase 6: `routes/incidents.js` now accepts `network`, `screenshot` and `correlation` as filter values (it had lacked
  the first two), and `incidentLabels.js` labels `correlation` as "Correlated activity". `incidentSourcesDrift.test.js` fails if the database
  constraint, the route list and the frontend labels ever differ again.
* The correlated incident has no link back to the source incidents of its events. They sit side by side.
* If one group bridges two existing incidents it joins the older; the incidents are not merged.
* Tested with synthetic events and an in-memory database. Delivery through the real notifier and Alert Center has not been run.
