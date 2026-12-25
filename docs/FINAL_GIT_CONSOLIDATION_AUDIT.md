# Final Git consolidation audit

Audited 2026-12-25. Nothing was committed, merged, switched, stashed or pushed.

## Verdict

**The final project is not in one place yet.** Neither copy of `main` is complete:

| Copy | Commit | Has | Lacks |
|---|---|---|---|
| Local `main` (checked out) | `37c5d23` (21 Dec) | Everything up to migration 0068 | 91 commits of team work |
| `origin/main` | `26dae3f` (24 Dec) | Central event engine, email DLP, webcam blackout, triage assistant, tamper-proof audit log, migrations 0069-0090 | All Linux work |
| Uncommitted files on this PC | - | Linux agent, Linux manager deployment, platform report, webcam dashboard test, today's fixes | - |

The Linux work exists **only as uncommitted files on this computer**. A disk failure would lose it.

## State

| Item | Finding |
|---|---|
| Current branch | `main`, no commits of its own, 91 behind `origin/main` |
| Live remote | `git ls-remote` agrees with the local copy of `origin/main` |
| Staged | Nothing |
| Stash | 1: `stash@{0}`, only `.claude/settings.local.json`. Not project work; left alone |
| Worktrees | A Kilo worktree at `26dae3f`, clean. Left alone |
| Kept untouched | `.kilo/`, `pii_watcher.diff` |

## Branches

| Branch | In `origin/main`? |
|---|---|
| `dashboard`, `feature/alert-triage-assistant`, `feature/event-processing`, `feature/fyp1-partial-completion`, `feature/risk-correlated-incidents`, `feature/ueba-event-risk`, `feature/yolo-phone-camera-detection` | Yes, fully |
| `docs/webcam-contract-bgr24` | No: one commit (`789c0e4`), one documentation file. Optional |
| Five `archive/*` tags | Old versions of modules that were rewritten later. Not needed |

## What a plain merge would have broken

The merge was rehearsed in a scratch clone. Git reports three conflicts, but there were two further problems it does not report:

| Problem | Reported by Git? | State |
|---|---|---|
| Conflicts in `.gitignore`, `agent/PolicyWorker.cs`, `EndpointsTable.jsx` | Yes | Resolved and tested; copies in `artifacts/consolidation/` (ignored by Git) |
| Two migrations numbered 0069 | **No** | Fixed: the Linux one is now `0091_linux_endpoints.sql` |
| Linux agent no longer compiles, because the shared `PolicyWorker` now needs the email DLP policy type | **No** | Fixed in `EndpointDlp.Agent.Linux.csproj`; builds before and after the merge |

No incoming file would overwrite an untracked or ignored local file.

## The operation that needs authorization

`artifacts/consolidation/files-to-commit.txt` lists every file. It leaves out `.kilo/` and `pii_watcher.diff`.

```bash
git add --pathspec-from-file=artifacts/consolidation/files-to-commit.txt
git commit -m "feat: Linux agent and manager deployment, platform reporting, readiness fixes"
git merge --no-ff origin/main          # stops on the three known conflicts
cp artifacts/consolidation/gitignore.resolved .gitignore
cp artifacts/consolidation/PolicyWorker.cs.resolved agent/PolicyWorker.cs
cp artifacts/consolidation/EndpointsTable.jsx.resolved manager/frontend/src/components/EndpointsTable.jsx
git add .gitignore agent/PolicyWorker.cs manager/frontend/src/components/EndpointsTable.jsx
git commit --no-edit
```

Optional, straight after the merge: the tested security updates. They change only the two lock files.

```bash
cp artifacts/consolidation/security-updates/server/package-lock.json   manager/server/package-lock.json
cp artifacts/consolidation/security-updates/frontend/package-lock.json manager/frontend/package-lock.json
git add manager/server/package-lock.json manager/frontend/package-lock.json
git commit -m "chore: security updates for server and console packages"
```

The merge sequence was run in a scratch clone, and the result is the tree tested in `FINAL_REGRESSION_TEST_REPORT.md`.
If `origin/main` moves first, the resolved copies must be checked again. Pushing is a separate decision.

## Changes made in this phase (uncommitted)

| File | Change |
|---|---|
| `manager/supabase/migrations/0091_linux_endpoints.sql` | Renamed from 0069; references updated in code, tests and documents |
| `agent-linux/EndpointDlp.Agent.Linux.csproj` | Includes the email DLP policy type when present |
| `run.bat` | Reinstalls packages when they are out of date; checks for `AGENT_UPDATE_SIGNING_PRIVATE_KEY` |
| `manager/server/src/index.js`, `src/lib/ip.js`, `.env.example` | `X-Forwarded-For` is believed only from a proxy on the same machine, or one named in `TRUST_PROXY` |
| `manager/server/test/trustProxy.test.js` | New test for the above |
| `docs/LINUX_MANAGER_DEPLOYMENT.md` | Describes the new proxy rule |
| `docs/FINAL_*.md` | These reports |
