# Cross-source correlation design (Phase 5)

Code: `manager/server/src/lib/central/correlationRules.js` (rules and scoring, pure) and `correlation.js` (runner).
Storage: `canonical_correlation_groups`, `canonical_correlation_evidence`, `canonical_correlation_state` (migration 0078).
Switch: `CENTRAL_CORRELATION_ENABLED=true`. Needs the sync and classification to be on.
Phase 5 creates groups and evidence only. It creates no incident, alert or notification (Phase 6).

## How it runs
1. Find events classified since the last cursor (2-minute overlap; repeating work is harmless).
2. Per device, load that device's classified events around them in one bounded query (at most 5,000 events).
3. Run every enabled rule in memory. Keep only groups containing at least one new event.
4. Store each group: it joins the existing group of the same rule and device that already shares an event, or becomes a new one.

Rules only ever compare events of one device. Same device is never a reason to link: every rule needs a link through a file, process,
destination or user, and a candidate with too little evidence is dropped ("insufficient").

## Rules
| Rule | Needs | Default window |
|---|---|---|
| `sensitive_file_to_usb` | a file event on a USB location whose source path or content hash ties it to a file a scan found sensitive; a USB storage connection shortly before adds points | 10 min (scan up to 24 h before, 5 min after) |
| `sensitive_file_to_browser_upload` | an upload whose path or content hash ties it to a sensitive file seen elsewhere. A rating on the upload alone is one event, so no group | 10 min |
| `browser_upload_network_destination` | network flows to the same destination host as the upload, around it | 10 min |
| `repeated_file_operations` | 5 or more copy/move/rename/delete operations on USB or sensitive paths by one resolved user | 10 min |
| `sensitive_file_after_hours` | sensitive file activity outside configured working hours. **Off until configured** (no time zone is assumed) | 10 min |
| `repeated_violations_cross_module` | 3 or more blocked/alerted/failed-control events from 2 or more modules by one resolved user (5 events per module counted) | 30 min |
| `critical_device_activity` | 2 or more medium-or-higher events from 2 or more modules on a device an administrator marked high or critical | 30 min |

The assignment's rules 1 (sensitive file, then USB copy) and 3 (USB connection, then sensitive transfer) are one rule here: they are the
same transfer seen from two ends, and a USB connection before the copy is scored as evidence instead of becoming a second group.

## Confidence
Points per kind of link (each counts once): same content hash 40; copied from a sensitive path 30; same path 30; same destination host 25;
same process 20 (name only 10); same user 20 if confirmed, 8 if inferred; USB connected before 15; after hours 15; steps close together 10;
three or more sources 10; upload reports itself sensitive 10; device criticality 10; data sent 5. Count-based rules add points for the
number of events and sources.

Strength: 70 and above strong, 45 moderate, 20 weak, below 20 insufficient (not stored).

Caps, so the engine never shows more certainty than the evidence:
* **Strong needs a confirmed identity.** All named users agree and at least one is confirmed by the operating system. File events only
  carry the console user at the time ("attribution, not proof"), so file-only groups stop at moderate.
* **Count-based rules** (repeated file operations, repeated violations, critical device) are capped at moderate: a shared user and time are not a link through a file, process or destination (rules version 2; this fixed a case seen on test data).
* Events naming different users: weak.
* No link through a file, process, destination or user (only time and device): weak.
* Events with no user never get one invented. Unresolved events are never grouped by user.

## Groups
Each group stores: rule and version, device, the anchor event, user and identity status, strength and score, time window, sources,
event total, `status` (open or expired), `revision`, and an `explanation` (summary, identity note, score breakdown with reasons, limits).
Evidence rows store the role, order (`sequence_no`), the link kinds that tied the event in, a note, and `late`.

* **Late events** join the existing group, are flagged `late`, and raise `revision`. Phase 6 uses `revision` to update an incident.
* **Score and strength never go down** when a group is updated. Evidence is only added.
* **Expiry:** a group is `open` until its window plus 1 hour has passed, then `expired`. Expired groups still accept late evidence.
* **Retention:** `canonical_correlation_prune(before)` removes expired groups not updated for at least 7 days. Event pruning
  (`canonical_events_prune`, replaced in 0078) never deletes an event that supports a group.
* **Several groups for one scenario** are expected: the upload event can be in the upload group and the network group. Phase 6 merges
  groups that share events into one incident.

## Configuration
`CENTRAL_CORRELATION_CONFIG` (JSON), for example
`{"sensitive_file_to_usb":{"windowSeconds":900},"critical_device_activity":{"enabled":false},
"sensitive_file_after_hours":{"enabled":true,"afterHours":{"startHour":19,"endHour":7,"utcOffsetMinutes":300}}}`.
Windows 30 s to 7 days; counts 1 to 1,000. Out-of-range values are ignored with a warning.

## Limitations
* File events record writes, not reads, so "access" means "found sensitive, then written to USB".
* Matching needs the fields to exist: USB location on the file event, host names on network flows, hashes on files. Where a source lacks them,
  the rule does nothing.
* Rules compare events of one device. A user moving a file between two devices is not linked.
* A burst of identical alerts (for example repeated connection failures) is counted at most 5 per module.
* A pool is capped at 5,000 events per device and time range; a busier device may miss older evidence.
* Tested with synthetic events. No real USB, browser-upload or Windows data has been run through it.

## Looking at the results
```sql
select rule_id, strength, confidence_score, identity_status, status, revision, window_start, sources
from public.canonical_correlation_groups order by updated_at desc limit 20;

select e.sequence_no, e.role, e.late, c.source_module, c.event_type, c.event_timestamp, e.link_basis
from public.canonical_correlation_evidence e join public.canonical_security_events c using (event_id)
where e.group_id = '<group id>' order by e.sequence_no;
```
