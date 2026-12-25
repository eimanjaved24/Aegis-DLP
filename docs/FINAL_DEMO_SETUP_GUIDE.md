# Final demo setup guide

One Windows 11 or 10 PC runs everything. The database is the hosted Supabase project.
**Do the merge in `FINAL_GIT_CONSOLIDATION_AUDIT.md` first.** Without it there is no central engine, email DLP or webcam blackout.

| Part | Where | Port |
|---|---|---|
| Manager API | `manager/server` | 4000 |
| Console | `manager/frontend` | 5173 |
| Database, sign-in, live updates | Hosted Supabase | 443 |
| Agent | Windows service `EndpointDLPAgent` | none (it calls the manager) |

Needs: Node 20 or later, .NET 8 SDK, Chrome or Edge, internet. This PC has them. It also has only 8 GB of memory: close other programs, Docker Desktop included.

## Once, the day before

**1. Settings.** `manager/server/.env` already has the Supabase values and the signing key. Add these lines, because the central engine is off without them:

```
CENTRAL_SYNC_ENABLED=true
CENTRAL_ENRICHMENT_ENABLED=true
CENTRAL_CLASSIFICATION_ENABLED=true
CENTRAL_CORRELATION_ENABLED=true
CENTRAL_INCIDENTS_ENABLED=true
CENTRAL_UEBA_LINK_ENABLED=true
RISK_ESCALATION_JOB_ENABLED=true
CENTRAL_SYNC_BACKFILL_DAYS=1
```

Leave `CENTRAL_INCIDENT_ALERTS` off unless you want a notification for every correlated incident.
These jobs write to the hosted database. Never commit or show `.env`.

**2. Linux migration (only for the Linux part).** In the Supabase SQL editor, run `manager/supabase/migrations/0091_linux_endpoints.sql`.

**3. Start the manager and console.**

```bat
run.bat
```

It checks the settings, installs changed packages, opens two windows and checks `/health`. The first start after the merge takes longer, because new packages are installed.

**4. Upgrade the agent.** On this PC the service is **stopped and disabled**, and its version is older than the merge. In an Administrator PowerShell:

```powershell
cd C:\Users\malai\Downloads\Aegis-DLP\agent
.\install.ps1
```

This keeps the device's identity, sets the service to start automatically and starts it. If scripts are blocked, run `powershell -ExecutionPolicy Bypass -File .\install.ps1`, which applies to that one run.
For a new PC, get a code from **Endpoints > Add computer** and add `-EnrollmentCode "<code>" -ManagerUrl "http://localhost:4000"`.

**5. Browser extension (for Gmail and uploads).** In `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick `browser-extension/src`. The ID must be `bhkdnhmbcfdkgnibeekknmpkfhkdjgbn`.

**6. Rehearse the whole script once.** This merged version has not yet run as an installed Windows service.

## On the day

| # | Do | Expect |
|---|---|---|
| 1 | `run.bat` | `GET /health responded: HTTP 200` |
| 2 | `Get-Service EndpointDLPAgent` | Running |
| 3 | Open http://localhost:5173 and sign in with your second factor | Dashboard |
| 4 | **Endpoints** | This PC is Online within 30 seconds |
| 5 | **Policies** | The demo policies show as in sync within 60 seconds |
| 6 | Create a harmless file in Documents | It appears in **File Activity** within a minute |

## Optional: Linux endpoint

Use an Ubuntu 22.04 or 24.04 machine. `artifacts/linux` was built **before** the merge, so rebuild it there with `agent-linux/packaging/build.sh`, then follow `LINUX_AGENT_INSTALLATION.md`.
The agent requires HTTPS for a manager on another machine; see `LINUX_MANAGER_DEPLOYMENT.md`.

## Shut down

```bat
stop.bat
```

This stops **whatever** is using ports 4000 and 5173. The agent service keeps running and queues events until the manager is back.

## Problems

| Sign | Cause and fix |
|---|---|
| Server window: `Cannot find module` | Packages are old. Close it and run `run.bat` again |
| `AGENT_UPDATE_SIGNING_PRIVATE_KEY must be set` | Add the key to `.env` |
| Console: "session could not be checked" | Supabase cannot be reached. Check the internet; a paused project must be resumed in Supabase |
| Admin pages refused | The account has no second factor. Set it up under **Security** |
| Security Intelligence does not change | The `CENTRAL_` lines are missing, or the manager was not restarted |
| Endpoint stays Offline | Check the service, then `C:\ProgramData\EndpointDLP\logs\agent.log` |
| Port in use | `stop.bat`, then `run.bat` |
| "Agent processes still running" on install | Close Chrome and Edge, then run it again |
