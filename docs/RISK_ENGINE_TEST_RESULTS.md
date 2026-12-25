# Risk engine: test results
Run on a developer Windows machine: `npm test` in `manager/server` (1666 tests, 1666 pass, 0 fail; 1635 before the risk work) and `npm run build` in
`manager/frontend` (builds). The server tests run serially.

All data in these tests is synthetic. Database tests run the repository
migrations on an in-process PostgreSQL (PGlite), not on Supabase and not on a
Windows agent.

## Test files added
| File | Covers |
|---|---|
| `uebaEventRisk.test.js` | Severity order, informational cap, weights, sensitivity, confidence, formula version, missing severity, duplicates, invalid config |
| `uebaEventRiskAdapters.test.js` | Severity rules per source, enforced vs failed blocks, stable ids |
| `uebaEventRiskIngest.test.js` | Bluetooth scores stored once, immutability |
| `uebaEventRiskAttribution.test.js` | User id attribution, service accounts and unknown users unattributed |
| `uebaCompositeRisk.test.js` | Behaviour only, combined, insufficient data, duplicates, activity groups, incidents, many low events, decay |
| `uebaCompositeRoute.test.js` | Composite and device API: 401, 403, MFA, 404, 400, stored rows |
| `uebaRiskSettings.test.js` | Validation, versioning, admin-only writes, immutability, per-level thresholds |
| `uebaSessionRisk.test.js` | Session isolation, duplicate scores, unknown user, no evidence |
| `uebaRiskEscalation.test.js` | Open once, no repeat, acknowledge, repeated acknowledge refused, lower, recover, reopen, audit order |
| `uebaBluetoothRisk.test.js` | Allowlisted, blocklisted, weak identity, never user-attributed, missing score, repeated connections |
| `uebaRiskAccess.test.js` | Database access on the four new risk tables: read_only sees nothing, auditor reads, no writes, state functions server-only |
| `uebaRiskRanking.test.js` | Ranking order, filters, formula-version dedupe, option validation; behaviour included in user ranking (behaviour rows stubbed) |

## Live check (manual, not automated)
With the installed Windows agent pointed at a local server and the team Supabase:
file events were ingested, scored 28 (medium), attributed to the Windows user,
and the device and composite user scores (36, medium) appeared in the console.
This used file events only.

## Not tested
Escalation and the new tables have no HTTP-level role test (the admin-only guard is
shared with the settings route, which is tested). MFA on the new routes, tenant
isolation, calculation latency and load, USB,
print and browser-upload ingest against a real agent. Bluetooth tests use
representative agent scores; the server does not classify devices itself.
The behaviour score and composite score have not been shown together for a user
with a ready baseline (detection jobs failed on connection errors).

Live console check (team Supabase, installed agent): ranking, device and user score lookups, and a settings change (device high threshold 50 to 30) moving the device score from medium to high while user thresholds stayed unchanged. Escalation screen: Evaluate now opened a high escalation for the device; acknowledge and manual resolve were recorded in the audit history (18 Dec 2026).

Live escalation check (team Supabase, 19 Dec 2026): a high device escalation was opened, acknowledged and resolved manually; re-evaluating the same level was suppressed; a higher (critical) level reopened; resetting the thresholds recovered it automatically. The scheduled job was not enabled in this check.

## Tests added after the first version (steps 18 to 22)
| File | Covers |
|---|---|
| `uebaRiskEscalationJob.test.js` | Scheduled evaluation is off by default, runs do not overlap, a failing run never throws |
| `uebaRiskEscalation.test.js` (extended) | A manually resolved escalation is not reopened for 24 hours at the same level, and reopens afterwards |
| `uebaRiskRanking.test.js` (extended) | Change since 24 hours ago, and "new" for entities with nothing yesterday |
| `uebaEventRiskAdapters.test.js` (extended) | Rules for PII, clipboard, phishing, screenshot and network; unrecorded network events |
| `uebaCanonicalAdapter.test.js` | Canonical event mapping and rejection of bad input |
| `uebaRiskEndToEnd.test.js` | Synthetic scenario: file to USB, blocked USB, upload and network events; a redelivered event counted once; session and device aggregation; behaviour score kept separate from composite; one escalation without a repeat. Synthetic only, not Windows or Supabase validation. The behaviour score is injected in this test. |

Print (20 Dec 2026, live): blocked print jobs from the development machine (reported by an older agent build on 29 Sep) were stored and scored 40 (medium), as designed for a blocked job without sensitive content. A sensitive-content block could not be reproduced: with the upgraded agent, test jobs on Microsoft Print to PDF were allowed with inspection source_unavailable (the spool file could not be read), and an attempt with the printer paused showed no queued job. A blocked sensitive print (expected score 65) is therefore not verified live. This is a limit of the print module's content inspection, not of the risk engine.
