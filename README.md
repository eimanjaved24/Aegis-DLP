# Endpoint DLP -- Milestone 1: Agent Registration

This milestone gets a Windows agent securely registered with a central
Manager and showing up (live) in an admin console. No DLP enforcement
(USB/clipboard/file monitoring, policies, alerts, etc.) is implemented yet.

## Architecture

```
 Agent (C#/.NET Worker Service)
    |  HTTPS, only ever talks to the Express API
    v
 Manager backend (Express)  --service role key-->  Supabase (Postgres)
                                                        ^
                                                        | anon key + RLS (read-only) + Realtime
                                                        |
 Manager frontend (React) ------------------------------
```

- The **agent never holds a Supabase key**. It only knows the Manager's
  base URL and, after registering, its own bearer token.
- The **Express server** holds the Supabase **service role key** (full
  read/write, bypasses Row Level Security) and is the only thing allowed to
  write to the database. Env var only, never sent to a client.
- The **React frontend** holds the Supabase **anon key** and talks to
  Supabase directly for reads, using Row Level Security to restrict it to
  read-only access on one table. It also subscribes to Realtime changes so
  the endpoints table updates live, without polling.

Two tables back this: `endpoints` (hostname, status, last_seen, etc. --
readable by the anon key) and `endpoint_secrets` (just `api_token_hash` --
never exposed to anon/authenticated, only reachable via the service role
key). Splitting them means the dashboard's public read policy can never leak
a token hash.

## 1. Create the Supabase project and run the migration

1. Create a new project at [supabase.com](https://supabase.com).
2. In the Supabase dashboard, open **SQL Editor** and run the contents of
   [`manager/supabase/migrations/0001_init.sql`](manager/supabase/migrations/0001_init.sql).
   (Or, if you use the [Supabase CLI](https://supabase.com/docs/guides/cli):
   `supabase link` then `supabase db push` from `manager/supabase`.)
3. In **Project Settings -> API**, note down:
   - **Project URL**
   - **anon / public key**
   - **service_role key** (click "Reveal") -- keep this one secret.
4. In **Project Settings -> API -> Realtime**, confirm the `endpoints` table
   is enabled for replication (the migration already runs
   `alter publication supabase_realtime add table public.endpoints;`, so
   this should already be on).

## 2. Env vars -- which key goes where

| Key | Where | Exposed to browser? |
|---|---|---|
| `SUPABASE_URL` | `manager/server/.env` | No |
| `SUPABASE_SERVICE_ROLE_KEY` | `manager/server/.env` | **No, never** |
| `VITE_SUPABASE_URL` | `manager/frontend/.env` | Yes (safe -- just a URL) |
| `VITE_SUPABASE_ANON_KEY` | `manager/frontend/.env` | Yes (safe -- RLS restricts it to read-only) |

The agent holds neither key -- only `Agent:ManagerBaseUrl` (see step 4).

## 3. Run the manager locally

### Backend (Express)

```bash
cd manager/server
cp .env.example .env    # fill in SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY
npm install
npm run dev              # or: npm start
```

Runs on `http://localhost:4000` by default (`PORT` in `.env`). Endpoints:

- `POST /api/agents/register` -- agent calls once on first startup.
- `POST /api/agents/heartbeat` -- agent calls every 30s with `Authorization: Bearer <token>`.
- `GET /api/endpoints` -- debug/passthrough list (the frontend normally
  reads Supabase directly instead).
- `GET /health` -- basic liveness check.

A background sweep (every `OFFLINE_SWEEP_INTERVAL_SECONDS`, default 30s)
flips any endpoint with no heartbeat in `HEARTBEAT_TIMEOUT_SECONDS` (default
90s) to `offline`.

### Frontend (React + Vite)

```bash
cd manager/frontend
cp .env.example .env    # fill in VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY
npm install
npm run dev
```

Opens on `http://localhost:5173`. The "Endpoints" page reads `endpoints`
directly from Supabase (anon key) and subscribes to realtime changes, so
new registrations and heartbeats appear live with no polling.

## 4. Install/run the agent

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
on the machine you build on, and the .NET 8 runtime on the machine the
agent runs on (a framework-dependent publish is used below).

### Quick local test (runs as a console app, not a service)

```powershell
cd agent
dotnet run -- --Agent:ManagerBaseUrl=http://localhost:4000
```

`AddWindowsService()` is a no-op when the process isn't actually running
under the Service Control Manager, so this is safe to use for local testing
without installing anything.

### Install as a real Windows Service

From an **elevated** PowerShell prompt:

```powershell
cd agent
.\install.ps1 -ManagerUrl "http://your-manager-host:4000"
```

This publishes the project, copies it to
`%ProgramFiles%\EndpointDLP\Agent`, and creates a Windows Service named
`EndpointDLPAgent` (auto-start, running as LocalSystem) pointed at the
given Manager URL. To remove it:

```powershell
.\uninstall.ps1
```

### How the agent finds the Manager

Precedence (highest wins), all standard .NET configuration providers:

1. Command-line: `--Agent:ManagerBaseUrl=http://host:4000` (what
   `install.ps1` bakes into the service's `binPath`)
2. Environment variable: `Agent__ManagerBaseUrl`
3. `appsettings.json` (`Agent.ManagerBaseUrl`, defaults to
   `http://localhost:4000`)

### What the agent does

1. On first run, checks for `%ProgramData%\EndpointDLP\config.json`. If
   absent, generates a device GUID and calls `POST /api/agents/register`
   with hostname/OS version/agent version/device GUID, then saves the
   returned token + GUID to that file.
2. Every 30s (configurable via `Agent:HeartbeatIntervalSeconds`), calls
   `POST /api/agents/heartbeat` with `Authorization: Bearer <token>`.
3. On a `401` (manager doesn't recognize the token -- e.g. the Supabase
   table was reset), it re-registers using the same device GUID, which
   reissues a fresh token server-side.
4. Network/manager failures retry with exponential backoff (5s up to 5min)
   instead of crashing the service.
5. Logs to `%ProgramData%\EndpointDLP\logs\agent.log` (no rotation yet --
   fine for this milestone, revisit later).

## Repo layout

```
manager/
  supabase/   SQL migrations (endpoints, endpoint_secrets, RLS, realtime)
  server/     Express API layer, holds the Supabase service role key
  frontend/   React + Vite admin console, holds the Supabase anon key
agent/        .NET 8 Worker Service, talks only to the Express API
```

## Out of scope for this milestone

USB control, clipboard/file/print monitoring, policy engine, sensitive data
discovery, incident management, alerts, reports, remote actions,
self-protection/tamper resistance, integrations, and any admin console auth
screen. All come later.
