# Final main merge verification

2026-12-25. Everything described here is local. **Nothing was pushed or deployed.**

## Verdict

The merge is complete, and the merged repository passed all of its tests with no regressions.
**It is not demo-ready yet:** the agent on this PC is stopped and older than the merge, the central engine is off in `.env`, and the demo has not been rehearsed.

## Commits

| Item | Value |
|---|---|
| Local `main` before | `37c5d23df2bf0082d0b7594bc96efbdd452cba53` |
| `origin/main`, before and after | `26dae3fb22e977d169b1e982a078ea7bed45d9e3` |
| New commit | `8a548a8ab0976bffe8e83a933cec75c188f08004` |
| Merge commit, now HEAD | `23f3f257bb57662a714ae94ef65ac85f6af6c56c` |
| Files in the new commit | 91, identical to the authorized list |
| Local `main` against `origin/main`, after the merge | 2 ahead, 0 behind |

## Backup

`C:\Users\malai\Aegis-DLP-backups\pre-merge-20261225`, outside the repository. It holds all Git history, the uncommitted changes, every changed and untracked file, checksums, and the recorded state.
It was restored into an empty folder, and the files and Git status matched exactly. A secret scan found nothing. `.env` files are not in it.

## Conflicts

There were three, as expected. The inputs to each were byte-identical to those tested earlier.

| File | Resolution |
|---|---|
| `.gitignore` | Both additions kept: email DLP sign-in files, and `artifacts/` |
| `agent/PolicyWorker.cs` | The constructor takes both the email DLP state and the platform capabilities |
| `EndpointsTable.jsx` | The team's compact table, with the platform button, and Linux endpoints offered only the commands they support |

The merged code is identical to the tested scratch copy. The only difference is the seven `FINAL_` documents.

## What was verified

| Check | Result |
|---|---|
| Files missing from either side | None |
| Unexpected files | None |
| Migrations | 90 files, all numbers unique, 0091 last |
| 0091 against later team migrations | None of them changes a check that 0091 restates |
| `.kilo/`, `pii_watcher.diff` | Unchanged, not committed |
| Stash and the Kilo worktree | Untouched |
| Secrets in the commit | None found |

## Enrolment limit

The limit is 20 attempts in 10 minutes per address. It was tested over real HTTP from a non-local address, 30 requests each:

| Case | Allowed |
|---|---|
| Old setting, forged header | 30: the flaw was real |
| New default, forged header (4 variants) | 20 |
| Through a proxy on the same machine, one client | 20 |
| Through that proxy, 30 different clients | 30, correctly |
| `TRUST_PROXY=true` | The manager refuses to start |

**Remaining risk:** with a number such as `TRUST_PROXY=1`, forging works again if clients can reach port 4000 directly. Name the proxy's address instead.
The shipped Nginx file overwrites the header, which is correct.

## Tests on the merged repository

Suites ran one after another. Database settings were replaced with dummy values, so no test could reach the hosted project.

| Suite | Reference | Now |
|---|---|---|
| Server | 2,196 | **2,196 of 2,196**, 146 files, 0 skipped |
| Windows agent | 1,813 | **1,813 of 1,813** |
| Linux agent, on Ubuntu 24.04 | 71 | **71 of 71** |
| Webcam (detection, blackout, capture) | 258 | **258 of 258** (84, 83, 91) |
| Webcam Python | 36 | **36 of 36** |
| Browser extension | 17 | **17 of 17** |
| Live checks | 62 | **62 of 62** (33 end to end, 29 engine and security) |
| Console build; Linux agent build | Pass | Pass |
| Console pages | 24 | 24 as admin, 13 as read-only, no errors |

These groups are part of the server suite:

| Group | Tests passed |
|---|---|
| All-module integration | 22 |
| Database, migrations, schema | 117 |
| Policy | 62 |
| Enforcement | 35 |
| Incidents, alerts, triage | 130 |
| Linux endpoints and proxy | 11 |

**Regressions: none.** No test was removed or changed to pass.

**Limits of these tests**

- The live checks used the real manager, PostgreSQL 16 with all 90 migrations, and the real Linux agent. The Windows endpoint and the sign-in service were simulated.
- Not run: the installed Windows service, physical devices, hosted Supabase, `run.bat` from start to finish.
- The four webcam tests that cover the real screen do nothing by default.

## Follow-up commit

The review found three problems outside the 91 authorized files. A separate local commit, which also adds this report, fixes them:

1. **Package security updates.** Only the two lock files change; both came from the tested copies. `npm audit` went from 12 faults to 4 for the server, and from 2 to 0 for the console. The critical ones are gone. What stays needs larger changes: `nodemailer` (a new major version), and `unzipper` and `uuid`, which `exceljs` uses.
2. **README webcam section.** It said log-only and that the fine-tuned model was missing. It now describes both modes and the included model.
3. **Linux scripts.** `install.sh`, `build.sh` and `install-manager.sh` are marked executable in Git.

Tested with the updated packages before committing: server suite **2,196 of 2,196**, the console build, and the enrolment limit test above, with the same results. The agent, webcam and extension suites were not repeated, because none of their code changed.

**Still open:** `docs/WEBCAM_POLICY_GUIDE.md` and `docs/WEBCAM_INTEGRATION_ARCHITECTURE.md` still describe log-only in places, and `docs/WEBCAM_HARDWARE_VALIDATION.md` still says no real camera was used.

The other `FINAL_` documents were written before the merge and still call it pending. This one replaces them on that point.

## Working tree

After the follow-up commit, only `.kilo/` and `pii_watcher.diff` are untracked. Nothing is staged.

## Remaining tasks

1. Decide on pushing `main`. Until then the merged project exists only on this PC.
2. Bring the remaining webcam guides up to date.
3. Turn on the central engine in `manager/server/.env`; see `FINAL_DEMO_SETUP_GUIDE.md`.
4. Upgrade the agent with `agent\install.ps1` as Administrator. The service is stopped and disabled.
5. Apply `0091_linux_endpoints.sql` to hosted Supabase, for the Linux part.
6. Review the exposed update signing key and replace it as a separate, controlled step.
7. Rebuild the Linux package, then rehearse on the demo PC and record the screen.
