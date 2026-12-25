# Final project readiness report

2026-12-25

## Verdict

**The modules work together, but the demo is not ready yet.** The consolidated version passed every test that could be run here.
Three things remain: merge it, upgrade the installed agent, and rehearse once on the demo PC.

## Scorecard

| Category | Status | Evidence | Remaining issue |
|---|---|---|---|
| Main branch consolidation | **NOT READY** | Merge rehearsed and tested | Local `main` is 91 commits behind; Linux work is uncommitted |
| Windows agent | READY WITH LIMITATIONS | 1,813 tests; team live tests 11 of 11 | Merged version never run as a service; service here is disabled |
| Linux agent | READY WITH LIMITATIONS | 71 tests and an end-to-end run on Ubuntu | Fewer modules; package must be rebuilt |
| Linux manager | READY WITH LIMITATIONS | Runs on Ubuntu 24.04 with real PostgreSQL | Not run against hosted Supabase |
| Central event engine | READY WITH LIMITATIONS | 16 modules processed, correlated incident created | Off in this PC's `.env` |
| Policy engine | READY | 21 types delivered; versions and rollback | - |
| Enforcement engine | READY WITH LIMITATIONS | Real termination verified, protected target refused | No isolation; remote USB disable untested |
| Incident management | READY WITH LIMITATIONS | Created, investigated, resolved, audited | No assignment; any status change is accepted |
| Alert management | READY WITH LIMITATIONS | Created once, acknowledged separately | Suppression and escalation only for risk alerts |
| Risk engine | READY WITH LIMITATIONS | User and device scores with reasons | Weights not tuned with real data |
| UEBA | READY WITH LIMITATIONS | 9 sources read | Anomalies need 10 days; never shown live |
| Database | READY WITH LIMITATIONS | 90 migrations on PostgreSQL 16 | 0091 not on hosted |
| API | READY | 2,196 server tests; run on real PostgreSQL | - |
| Dashboard | READY | 24 pages, no errors | - |
| Webcam integration | READY WITH LIMITATIONS | Tests; team, one laptop | Angled phones; model licence (AGPL) |
| Installer | READY WITH LIMITATIONS | Used by the team on Windows 11 | Script only, no signed installer |
| Regression tests | READY | `FINAL_REGRESSION_TEST_REPORT.md` | - |
| Demo environment | **NOT READY** | Setup guide and script written | Merge, settings, agent upgrade, rehearsal |
| Security review | READY WITH LIMITATIONS | Below | Rotate the signing key; update packages |

Nothing is BLOCKED by a technical fault.

## Does an event travel the whole way?

Yes. Shown today with the real Linux agent: file saved, PII found and masked, event stored, normalised, classified, incident and alert created, device risk updated, action audited.
In the other direction, a policy change reached the agent, and a command was carried out with a verified result.
For Windows, detection and blocking were shown live by the team on 23 and 24 December, not today.

## Enforcement states

| State | How it appears |
|---|---|
| Requested, accepted, executing | Command status `pending`, `acknowledged` or `accepted`, `executing` |
| Succeeded, and verified or not | Result `succeeded`, with a separate verification value |
| Failed, refused, unsupported | `failed`, `rejected`, `unsupported`, each with a reason code |

An attempted action is never shown as a verified one.

## Security review

| Check | Result |
|---|---|
| Sign-in, roles, second factor | Enforced by the server, not only by the console |
| Row-level security | On for all 83 tables; anonymous access returns nothing |
| Secrets | None in tracked files or in the files to commit; `.env` was never committed |
| Secrets in API answers | Webhook and device secrets are hidden |
| SQL injection, path traversal | Attempts had no effect |
| Audit log | Append-only, with a verified hash chain |
| Forged client address | **Fixed.** Any client could invent its address and avoid the enrolment limit |
| Update signing key | **Open.** It was exposed in earlier work sessions. Replace it, and the public key in `agent/appsettings.json` |
| Vulnerable packages | **Open.** `npm audit` lists known faults in the server and console packages, one of them critical in each. Compatible updates were tested: all 2,196 server tests pass and the console builds. What stays is `exceljs`, through packages it uses to read files (the manager only writes them), and `nodemailer`, which needs a new major version |

## Critical before the demo

1. Merge. Until then the project exists only in two halves, one of them uncommitted on a single PC.
2. Upgrade and start the agent on the demo PC.
3. Switch on the central engine in `.env`.
4. Rehearse and record the screen as a backup.

## Known gaps to state openly

Incident assignment, endpoint isolation and an OCR engine do not exist. Process start and stop events are not collected. Phishing detection finds 63.4% of phishing addresses at its alert threshold, below the 85% target. The URLhaus feed has closed; blocklists rely on the other sources.
