# Central engine and UEBA (Phase 7)

Code: migration `0081_canonical_ueba_context.sql` and `manager/server/src/lib/central/uebaLink.js`.
Switch: `CENTRAL_UEBA_LINK_ENABLED=true`. Needs the UEBA migrations and the UEBA event sync on, and migrations 0075 to 0080.

**The central engine gives UEBA context, and with one optional setting it gives risk: open correlated incidents.**
The behaviour score, its tables and the anomaly code are unchanged and never use central data. The combined user and device
risk (`risk/`) can count open incidents when an administrator turns on `incidents.enabled` in the risk settings. It is off by default.

## Who does what
| | Central engine | UEBA |
|---|---|---|
| Normalized events | canonical events, all 15 sources | its own events, 9 sources |
| Severity of one event | yes (Phase 4) | no |
| Linking events across sources, incidents | yes (Phases 5 and 6) | no |
| Behavioural baselines, deviations | no | yes |
| Persistent anomalies | no | yes |
| Behaviour risk score and level | no | yes |
| Combined user risk | gives open incidents, if turned on | yes |
| Behavioural alerts | no | yes |
| Device criticality | stored and shown (Phase 3); raises event severity | raises single events in device risk, not incidents |
| Device risk | gives open incidents, if turned on | yes |

## Why risk cannot be counted twice
Checked in the code:
* The behaviour score: UEBA scores it from `ueba_anomaly_results` through `ueba_risk_inputs`. It does not read `incidents`, `alerts`, correlation groups
  or canonical events. Correlated incidents therefore cannot reach the behaviour score.
* The combined risk: the events behind an incident, and the rest of the same activity, count only through the incident. The result
  is the higher of the scores with and without incidents, never a sum. Only open and investigating incidents count.
* Device criticality: the central engine already raised the incident severity, so the risk multiplier is not used on the incident.
* UEBA only writes one non-identifying alert row for its own behavioural alerts; the central engine does not read those.

Guards added:
1. **The central engine pushes nothing.** It writes nothing to any `ueba_` table, and `risk_contribution` stays on the central side. The
   incident severity and correlation strength are read by one UEBA file, `risk/incidentInput.js`, only when the setting is on.
2. **One-to-one link.** `canonical_ueba_links` joins a UEBA event and a canonical event built from the same source row, unique on both sides.
   An event can never be attached to two counterparts. The context shows `risk_counted_by = 'ueba'` for linked events.
3. **Tests that fail on coupling:** UEBA code must not mention `canonical_`, except the exact file `risk/incidentInput.js`, which must not
   write and may only be used by `compositeService.js`, `deviceService.js` and `rankingService.js`; central code must not call a `ueba_` table or function; migrations
   0075 to 0081 must not write a `ueba_` table; and every `ueba_` table is byte-identical before and after linking, status and context runs.

## What is provided
* `canonical_ueba_links`: the references between the two systems (readable by admin, auditor and super_admin).
* `canonical_ueba_context(user, from, to, limit)`: for each linked event, the canonical id, category, threat type, severity, policy outcome,
  data sensitivity, identity attribution and confidence (next to UEBA's own `identity_source`), device criticality, correlation groups and
  incident ids, and the user's current UEBA risk level **as UEBA stored it**.
* `canonical_incident_context(incident)`: the device, groups and users of a correlated incident, with each user's UEBA risk level. This is the
  user and device context the SOC view (Phase 8) needs.
* `canonical_ueba_link_status(since)`: per source, linked and unlinked counts, and whether the two normalizations agree on user and time.
  Both normalizers share the same identity code, so mismatches are expected to be 0; anything else is a bug to look at.

Both systems use the same user id format (the Windows account name) and the same source row id, so the match is exact.

## Limits
* UEBA ingests file, print, browser upload, PII, phishing URL, clipboard, screen text, user activity and USB events. Network, Bluetooth,
  screenshot and file classification events have no UEBA counterpart, so they are not linked (the status shows `ueba_ingests = false`).
* The severity of single central events and their identity confidence are shown to people; UEBA does not use them. Using them would be a change to UEBA's risk model and would need
  its own versioned proposal, built on the link table so no event is counted twice.
* Tested with synthetic events and an in-memory database. Not run against a Supabase project.
