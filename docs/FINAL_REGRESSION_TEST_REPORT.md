# Final regression test report

Run on 2026-12-25 on the consolidated tree: `origin/main` `26dae3f` + the uncommitted work, merged in a scratch clone.
No result is copied from an earlier report. The checked-out folder itself was not tested as a whole, because it lacks 91 commits.

## Automated tests

| Suite | Kind | Command | Result |
|---|---|---|---|
| Manager server | Unit, API and database tests on **PGlite** | `node --test test/<file>`, every file | **2,196 of 2,196**, 146 files, 0 skipped |
| Windows agent | Unit and mock, on Windows 10 | `dotnet test EndpointDlp.Agent.Tests -c Release` | 1,813 of 1,813 |
| Linux agent | Unit and system, on **real Ubuntu 24.04** (WSL2) | `dotnet test agent-linux.Tests` | 71 of 71 |
| Webcam detection, blackout, capture | Unit and mock | `dotnet test` on each project | 84 of 84, 83 of 83, 91 of 91 |
| Webcam tools (Python) | Unit | `python -m pytest tools/webcam-detection/tests` | 36 of 36 |
| Browser extension | Unit | `npm test` in `browser-extension` | 17 of 17 |

- The server suite ran on the exact final tree. The other suites ran just before the last edits, which changed only server files, documents and one Linux build entry. The Linux agent was rebuilt and run again after them.
- The server suite was run a second time with the tested package updates (see the readiness report): again 2,196 of 2,196.
- The server figure includes `allModulesIntegration` (every module through one manager) and `webcamDashboard` (the real console in headless Edge).
- Four webcam blackout tests that cover the real screen pass by doing nothing unless a special setting is on. It was off.

## Builds

| Build | Result |
|---|---|
| Windows agent, Release | Passed |
| Linux agent, `linux-x64` | **Failed after the merge**; passes with the fix, with and without the merge |
| Console, `vite build` | Passed, with lint warnings only |

## Real services

Unmodified manager, PostgreSQL 16.16 and PostgREST 12.2.3 on Ubuntu. Sign-in tokens and the Supabase gateway came from a small stand-in. The scripts were temporary and are not in the repository.

| Check | Kind | Result |
|---|---|---|
| All 90 migrations on an empty database | Real PostgreSQL | Passed |
| End to end with the **real Linux agent**; the Windows endpoint simulated over HTTP | Real agent, manager and database | 33 of 33 |
| Central engine, risk, incidents, access rules, audit | Real manager and database | 29 of 29 |
| All 24 console pages as admin, 13 as read-only | Headless Edge on lab data | No script errors, no failed requests |
| All 8 reports, on screen and as PDF | Real manager and database | Passed |

**What the end-to-end run covered:** no token 401, wrong role or missing second factor 403, enrolment and code reuse, policy delivery, new version, rollback, unsupported policy reported, a file with a made-up card number becoming a masked PII event, an incident and an alert, a process terminated and verified, an unsupported command reported as failed, a protected process refused, and events kept during an outage and delivered once.

One earlier run of the 29 checks failed because the stand-in had stopped. The manager answered 503 instead of letting requests through, which is correct. The checks passed when it was running again.

## Not run today

| Area | Reason | Best evidence |
|---|---|---|
| Installed Windows service from the merged version | Replacing it was not allowed | Team, 24 December, one Windows 11 laptop: 11 of 11 |
| Physical USB, Bluetooth, webcam, printer | Needs hardware and a person | Team, 23 December: USB 5 of 5. Physical printer: never |
| Manager against the hosted database | Its jobs write and delete data | Hosted schema checked, read-only |
| Supabase sign-in and live updates | Needs a hosted session | Team, 24 December |
| Several Windows PCs | One PC available | None |
| Extension end-to-end in a real browser | Needs the desktop | Gmail and uploads, team, 23 December |

## Repeat

```bat
cd manager\server      && npm test
cd manager\frontend    && npm run build
cd browser-extension   && npm test
dotnet test EndpointDlp.Agent.Tests -c Release
```

On this PC, run them one after another; memory is short.
