# Central engine and UEBA (Phase 7)

Code: migration `0075_canonical_ueba_context.sql` and `manager/server/src/lib/central/uebaLink.js`.
Switch: `CENTRAL_UEBA_LINK_ENABLED=true`. Needs the UEBA migrations and the UEBA event sync on, and migrations 0069 to 0074.

**The central engine gives UEBA context. It gives UEBA no risk.** UEBA's code, tables and scores are unchanged.

## Who does what
| | Central engine | UEBA |
|---|---|---|
| Normalized events | canonical events, all 13 sources | its own events, 9 sources |
| Severity of one event | yes (Phase 4) | no |
| Linking events across sources, incidents | yes (Phases 5 and 6) | no |
| Behavioural baselines, deviations | no | yes |
| Persistent anomalies | no | yes |
| User risk score and level | no | yes |
| Behavioural alerts | no | yes |
| Device criticality | stored and shown (Phase 3) | not used |
| Device risk | not computed | not computed |

## Why risk cannot be counted twice
Checked in the code:
* UEBA scores risk from `ueba_anomaly_results` through `ueba_risk_inputs`. It does not read `incidents`, `alerts`, correlation groups
  or canonical events. Correlated incidents therefore cannot reach any UEBA score.
* UEBA only writes one non-identifying alert row for its own behavioural alerts; the central engine does not read those.

Guards added:
1. **No number crosses.** The central engine writes nothing to any `ueba_` table. `risk_contribution` and severity stay on the central side.
2. **One-to-one link.** `canonical_ueba_links` joins a UEBA event and a canonical event built from the same source row, unique on both sides.
   An event can never be attached to two counterparts. The context shows `risk_counted_by = 'ueba'` for linked events.
3. **Tests that fail on coupling:** UEBA code must not mention `canonical_`; central code must not call a `ueba_` table or function; migrations
   0069 to 0075 must not write a `ueba_` table; and every `ueba_` table is byte-identical before and after linking, status and context runs.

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
* Identity confidence and severity are shown to people; UEBA does not use them. Using them would be a change to UEBA's risk model and would need
  its own versioned proposal, built on the link table so no event is counted twice.
* No device risk exists anywhere; only the administrator-entered criticality is shown.
* Tested with synthetic events and an in-memory database. Not run against a Supabase project.
