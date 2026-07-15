
# Endpoint DLP

Started as "Milestone 1: Agent Registration" -- a Windows agent securely
registers with a central Manager and shows up (live) in an admin console.
Since then: endpoint management (add/remove/rename/group/search via
enrollment codes), admin authentication (Supabase Auth, roles, MFA, login
history), and now a **policy pipeline**: admins can define policies in the
console, the agent polls for and locally caches the ones that apply to it,
and the console shows per-endpoint sync status. This is still a pipeline,
not real enforcement -- the one policy type that exists so far
(`block_usb_storage`) makes the agent *log* what it would do, not actually
block a USB device. Real per-channel enforcement (USB, clipboard, printing,
browser upload, etc.), sensitive data discovery, incident management,
alerts, and reports all come in later milestones.

## Architecture

```
 Agent (C#/.NET Worker Service)
    |  HTTPS, only ever talks to the Express API (API token, not Supabase Auth)
    v
 Manager backend (Express)  --service role key-->  Supabase (Postgres + Auth)
    ^                                                   ^
    | Supabase Auth JWT (Bearer)                        | Auth session + RLS (role/MFA-aware) + Realtime
    |                                                    |
 Manager frontend (React) ------------------------------
```

- The **agent never holds a Supabase key**. It only knows the Manager's
  base URL and, after registering, its own bearer token. Agent-facing
  routes (`/api/agents/register`, `/api/agents/heartbeat`) authenticate via
  that token, not Supabase Auth, and are unaffected by anything below.
- The **Express server** holds the Supabase **service role key** (full
  read/write, bypasses Row Level Security) and is the only thing allowed to
  write to the database. It also verifies the admin console's Supabase Auth
  JWTs (delegated to Supabase itself via `supabase.auth.getUser()`, since
  projects can sign tokens with either a legacy HS256 secret or newer
  asymmetric keys and this works for both) and enforces role/MFA checks on
  every admin-facing write route.
- The **React frontend** holds the Supabase **anon key** and talks to
  Supabase directly for reads. Since this milestone, reads require a signed-
  in session -- Row Level Security checks both the caller's role (via a
  `profiles` table) and, for `admin`/`super_admin`, that the session
  actually completed an MFA challenge (`aal2`). It also subscribes to
  Realtime changes so tables update live, without polling.

Key tables: `endpoints`/`endpoint_groups` (readable by any authenticated
role), `endpoint_secrets`/`enrollment_codes` (service-role only, never
exposed to anon/authenticated), `profiles` (app-level role per user, one row
per signup), `login_history` (written by the server only, readable by
`admin`/`auditor`/`super_admin`), `policies`/`policy_acknowledgments`
(readable by any authenticated role; `policies` writes are admin/super_admin
only via Express, `policy_acknowledgments` writes only ever come from the
agent's own token-authenticated ack call).

## 1. Create the Supabase project and run the migrations

1. Create a new project at [supabase.com](https://supabase.com).
2. In the Supabase dashboard, open **SQL Editor** and run each file in
   `manager/supabase/migrations/` **in order** (`0001_init.sql` through
   `0006_policies.sql` as of this milestone -- each one builds on the
   last, so skipping ahead will fail).
   (Or, if you use the [Supabase CLI](https://supabase.com/docs/guides/cli):
   `supabase link` then `supabase db push` from `manager/supabase`.)
3. In **Project Settings -> API**, note down:
   - **Project URL**
   - **anon / public key**
   - **service_role key** (click "Reveal") -- keep this one secret.
   (No JWT secret needed -- the server verifies admin console sessions via
   `supabase.auth.getUser()`, which works regardless of whether the project
   signs tokens with a legacy shared secret or newer asymmetric keys.)
4. In **Project Settings -> API -> Realtime**, confirm the `endpoints`,
   `endpoint_groups`, and `policies` tables are enabled for replication (the
   migrations already run `alter publication supabase_realtime add table
   ...`, so this should already be on).
5. **Enable email/password auth** (not scriptable via SQL migration --
   manual dashboard steps):
   - **Authentication -> Providers -> Email**: confirm it's enabled (on by
     default for new projects).
   - **Authentication -> Providers -> Email -> "Confirm email"**: for a
     small internal admin console, disabling this is simplest (signups are
     usable immediately instead of waiting on a confirmation email). Leave
     it on if you want confirmation enforced.
   - **Authentication -> URL Configuration**: set **Site URL** to your
     frontend's URL (`http://localhost:5173` for local dev). This is where
     password-reset emails link back to.
   - MFA (TOTP) itself needs no dashboard toggle -- it's available by
     default via the `auth.mfa` client APIs the frontend uses.

## 2. Env vars -- which key goes where

| Key | Where | Exposed to browser? |
|---|---|---|
| `SUPABASE_URL` | `manager/server/.env` | No |
| `SUPABASE_SERVICE_ROLE_KEY` | `manager/server/.env` | **No, never** |
| `VITE_SUPABASE_URL` | `manager/frontend/.env` | Yes (safe -- just a URL) |
| `VITE_SUPABASE_ANON_KEY` | `manager/frontend/.env` | Yes (safe -- RLS restricts access by session role/MFA) |
| `VITE_API_URL` | `manager/frontend/.env` | Yes (safe -- just a URL) |

The agent holds neither key -- only `Agent:ManagerBaseUrl` and
`Agent:EnrollmentCode` (see the agent section below).

## 3. Run the manager locally

### Backend (Express)

```bash
cd manager/server
cp .env.example .env    # fill in SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY
npm install
npm run dev              # or: npm start
```

Runs on `http://localhost:4000` by default (`PORT` in `.env`). Endpoints:

- `POST /api/agents/register` -- agent calls once on first startup. **Now
  requires `enrollment_code`** (see "Breaking change" below).
- `POST /api/agents/heartbeat` -- agent calls every 30s with `Authorization: Bearer <token>`.
- `GET /api/agents/policy` -- agent calls on its own poll interval (every
  60s by default) with `Authorization: Bearer <token>`. Returns the
  *resolved* policy set for the calling endpoint: one effective policy per
  `type`, after applying "most specific target wins" (device beats group
  beats all; ties break on most recently updated) -- see "Policies" below.
- `POST /api/agents/policy/ack` -- agent calls after applying a changed
  policy set, with `Authorization: Bearer <token>`. Records
  `policy_acknowledgments` rows the console uses for sync-status. Rejects
  (`409`) any `policy_ids` entry that isn't currently the effective
  (resolution-winning) policy for that endpoint -- acking an overridden
  policy would make sync-status lie about what's actually in effect.
- `GET /api/endpoints` -- debug/passthrough list (the frontend normally
  reads Supabase directly instead).
- `GET /api/endpoints/sync-status` -- per-endpoint overall policy sync
  status (`synced` / `pending` / `never_synced` / `no_policies`), used for
  the Endpoints page's "Policy Sync" column.
- `POST /api/enrollment-codes` -- admin console generates a single-use,
  24h-expiry code (`{ code, expires_at }`) for the "Add computer" flow.
- `PATCH /api/endpoints/:id` -- admin rename (`display_name`) and/or
  regroup (`group_id`).
- `DELETE /api/endpoints/:id` -- admin removes an endpoint; its secret is
  deleted too, so the next heartbeat with the old token gets a 401.
- `POST /api/groups`, `PATCH /api/groups/:id`, `DELETE /api/groups/:id` --
  group CRUD (deleting a group un-groups its endpoints, doesn't delete them).
- `POST /api/auth/login-history` -- frontend calls this right after a
  successful sign-in; records the caller's own login (identity comes from
  their verified JWT, not the request body).
- `GET /api/auth/login-history` -- paginated login history. `admin`,
  `auditor`, `super_admin` only.
- `GET /api/users` -- list all users with their role. `super_admin` only.
- `PATCH /api/users/:id/role` -- change a user's role. `super_admin` only;
  you can't change your own role (avoids a lone super_admin locking
  themselves out).
- `GET /api/policies`, `POST /api/policies`, `PATCH /api/policies/:id`,
  `DELETE /api/policies/:id` -- policy CRUD. Any authenticated role can
  read (the frontend normally reads Supabase directly with realtime
  instead, like endpoints/groups); `admin`/`super_admin` only to write.
- `GET /api/policies/:id/sync-status` -- per-endpoint status for one
  policy's own target set: `synced`, `pending`, `never_synced`, or
  `overridden` (a more specific policy of the same type wins at that
  endpoint, so this one isn't actually in effect there).
- `GET /health` -- basic liveness check.

All routes above except the agent-facing ones and `/health` require
`Authorization: Bearer <supabase-access-token>`, and most also require a
minimum role -- see "Roles and permissions" below. `admin`/`super_admin`
additionally need an MFA-verified session (`aal2`) for **every** request,
not just writes.

### Breaking change: `POST /api/agents/register` requires an enrollment code

Milestone 1 let an agent self-generate a `device_guid` and register itself
unsolicited -- nothing proved it was an authorized device. As of this
milestone, the manager console's **"Add computer"** button must generate a
single-use, time-limited enrollment code first, and `POST /api/agents/register`
rejects any request that's missing `enrollment_code`, or whose code is
invalid, expired, or already used (`401`, with a clear `error` message for
each case). Existing milestone-1 agents predating this change will fail to
(re-)register until reinstalled with a valid code.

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

Opens on `http://localhost:5173`. You'll land on a sign-in/sign-up screen --
see the next section to get your first user.

## 4. Bootstrap the first super_admin, roles, and MFA

Every new signup gets a `profiles` row defaulting to the `read_only` role
(via an `after insert on auth.users` trigger -- see migration
`0005_user_management.sql`). There's no admin-creation endpoint on purpose:
you sign up normally like anyone else, then **promote that one account by
hand**, once, directly in SQL:

```sql
update public.profiles set role = 'super_admin' where email = 'you@example.com';
```

Run that in the Supabase dashboard's **SQL Editor**. After that, use the
console's **Users** page (super_admin only) to promote/demote everyone
else via the role dropdown -- no more manual SQL needed.

### Roles and permissions

| Role | Read endpoints/groups | Write endpoints/groups, generate enrollment codes | View login history | Manage user roles | MFA required |
|---|---|---|---|---|---|
| `read_only` | Yes | No | No | No | No |
| `auditor` | Yes | No | Yes | No | No |
| `admin` | Yes | Yes | Yes | No | **Yes** |
| `super_admin` | Yes | Yes | Yes | Yes | **Yes** |

`admin` and `super_admin` are mandatory-MFA roles: until that account has a
verified TOTP factor, the console shows nothing but a forced "set up MFA"
screen (`MfaSettingsPage` with `mandatory`), and the Express middleware
independently rejects any of their requests unless the session's `aal`
claim is `aal2` (i.e. actually completed a TOTP challenge this session) --
so this isn't just a UI gate, it's enforced at the API and RLS layers too.
`read_only`/`auditor` can optionally enable MFA from the **Security** page,
but it's never required for them.

### MFA (TOTP)

Enrollment: **Security** page -> "Set up MFA" -> scan the QR code with an
authenticator app (Google Authenticator, 1Password, etc.) -> enter the
6-digit code to confirm. From then on, signing in prompts for a code right
after the password step. `read_only`/`auditor` can disable it again from
the same page; `admin`/`super_admin` can't remove their only factor (it's
mandatory for those roles).

## 5. Policies

The **Policies** page (any authenticated role can view it; create/edit/
delete controls are hidden for `auditor`/`read_only`, same gating pattern as
the rest of the console) is where you create a policy:

1. **New policy** -> give it a name, pick a **type** (only `block_usb_storage`
   exists so far -- more types arrive one per future milestone, each adding
   real enforcement for one channel), toggle **Enabled**, and pick a
   **target**:
   - **All endpoints** -- applies everywhere.
   - **Specific endpoint** -- picked from the same endpoint dropdown used
     elsewhere in the console.
   - **Group** -- picked from the same group dropdown.
2. Save. Every endpoint matching that target picks it up on its next policy
   poll (every 60s by default).

### How targeting/precedence works

An endpoint can match more than one policy of the same `type` at once (e.g.
an "All endpoints" `block_usb_storage` policy *and* a group-targeted one for
a group that endpoint belongs to). The manager resolves this server-side,
per type, before the agent ever sees it -- **most specific target wins**:
device-targeted beats group-targeted beats all-targeted; if two policies
tie on specificity (e.g. two "All endpoints" policies of the same type),
the most recently updated one wins. `GET /api/agents/policy` only ever
returns this resolved, de-duplicated set (one policy per type) -- the agent
never has to do its own conflict resolution. This resolution logic lives in
`manager/server/src/lib/policyResolver.js`.

### Sync status

Every resolved policy set has a `resolved_hash` (a hash over the effective
set). When the agent applies a changed set, it acks the policy ids it
applied along with that hash. The console compares the endpoint's most
recent ack hash against the *current* resolved hash for that endpoint to
classify each endpoint as:

- **Synced** -- last ack matches the current resolved policy set.
- **Pending** -- the endpoint has acked before, but something changed since
  (a policy was edited, or a new one now applies) and it hasn't re-synced
  yet.
- **Never synced** -- policies apply to this endpoint but it has never
  acked (agent not yet running/reachable, or still on its first poll
  cycle).
- **No policies** -- nothing currently targets this endpoint. Deliberately
  distinct from the other three: nothing is actually owed, so it's not
  "pending" or "never synced" anything.
- **Overridden** (policy-level sync-status view only) -- this specific
  policy isn't the one in effect at that endpoint because a more specific
  policy of the same type won instead.

See it on the **Endpoints** page's "Policy Sync" column (overall status per
endpoint), or on the **Policies** page's "View sync status" per policy
(per-endpoint breakdown for that policy's own target set, e.g. "3/5
endpoints synced").

### Verifying sync via agent logs

`%ProgramData%\EndpointDLP\logs\agent.log` (or the console window if
running via `dotnet run`) logs every policy change the agent applies,
prefixed `[POLICY]`:

```
[POLICY] block_usb_storage = True -- USB storage would now be blocked.
```

On startup, before its first successful fetch, it logs that it's running
with a safe baseline (no restrictions). If it has a cached policy from a
previous run, it re-logs that cached state immediately on startup too, so
you can confirm what's actually enforced even before the manager is
reachable. If a poll cycle fails (manager unreachable), it logs a warning
naming the `resolved_hash` it's still enforcing from cache -- it never
silently reverts to "no restrictions" just because the manager is down.

## 6. Install/run the agent

Requires the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
on the machine you build on, and the .NET 8 runtime on the machine the
agent runs on (a framework-dependent publish is used below).

### Quick local test (runs as a console app, not a service)

Generate an enrollment code first from the admin console's "Add computer"
button (or `POST /api/enrollment-codes` directly), then:

```powershell
cd agent
dotnet run -- --Agent:ManagerBaseUrl=http://localhost:4000 --Agent:EnrollmentCode=<code>
```

`AddWindowsService()` is a no-op when the process isn't actually running
under the Service Control Manager, so this is safe to use for local testing
without installing anything.

### Install as a real Windows Service

1. In the admin console, open **Endpoints -> Add computer** to generate a
   single-use enrollment code (expires in 24h -- generate it right before
   you install, not in advance).
2. From an **elevated** PowerShell prompt on the target machine:

```powershell
cd agent
.\install.ps1 -EnrollmentCode "<code>" -ManagerUrl "http://your-manager-host:4000"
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
   with hostname/OS version/agent version/device GUID/logged-in user/the
   configured enrollment code, then saves the returned token + GUID to that
   file. Registration fails if the code is missing, invalid, expired, or
   already used -- generate a fresh one and reinstall in that case.
2. Every 30s (configurable via `Agent:HeartbeatIntervalSeconds`), calls
   `POST /api/agents/heartbeat` with `Authorization: Bearer <token>`.
3. On a `401` (manager doesn't recognize the token -- e.g. the Supabase
   table was reset), it re-registers using the same device GUID, which
   reissues a fresh token server-side.
4. Network/manager failures retry with exponential backoff (5s up to 5min)
   instead of crashing the service.
5. Separately, every 60s (configurable via `Agent:PolicyPollIntervalSeconds`
   -- a different loop/interval than heartbeat on purpose, so one never
   delays the other), calls `GET /api/agents/policy` with the same bearer
   token, compares the result against the local cache
   (`%ProgramData%\EndpointDLP\policy.json`), and if it changed: saves the
   new cache, logs what it would now enforce (`[POLICY] ...`), and calls
   `POST /api/agents/policy/ack`. If the manager is unreachable, it keeps
   enforcing (logging) whatever's in the cache -- it does not fail open to
   "no restrictions". Before any policy has ever been fetched, the safe
   baseline is no restrictions. See "Policies" above for the full picture.
6. Logs to `%ProgramData%\EndpointDLP\logs\agent.log` (no rotation yet --
   fine for this milestone, revisit later).

## Repo layout

```
manager/
  supabase/   SQL migrations (endpoints, groups, enrollment codes, auth/roles, policies, realtime)
  server/     Express API layer, holds the Supabase service role key
  frontend/   React + Vite admin console, holds the Supabase anon key
agent/        .NET 8 Worker Service, talks only to the Express API
```

## Out of scope for this milestone

Real enforcement for any channel (USB blocking, clipboard/file/print
monitoring, browser upload detection -- `block_usb_storage` today only logs
what it would do), sensitive data discovery, incident management, alerts,
reports, remote actions, agent auto-update, self-protection/tamper
resistance, and integrations. Also out of scope for the policy pipeline
specifically: any policy `type` beyond `block_usb_storage` (each
enforcement channel adds its own type in its own later milestone). Also
explicitly out of scope for the user-management milestone specifically:
user deletion/deactivation (Supabase Auth user deletion has more edge cases
-- follow-up), SSO/OAuth providers, session timeout policies, and audit
logging beyond login history. All come later.
=======
# Aegis-DLP

**Real-Time Endpoint-Based Data Leakage Prevention for Enterprises**

Final Year Project — BS Cyber Security, National Cyber Security Academy, Air University, Islamabad

---

## Overview

Aegis-DLP is a real-time, endpoint-based Data Leakage Prevention (DLP) system built to detect and stop insider data exfiltration on Windows workstations. It monitors what an employee sees on screen, copies to the clipboard, connects via USB, pairs over Bluetooth, and sends through email, then correlates all of this into a single per-user risk score for the security team.

Traditional tools like firewalls, email filters, and network intrusion detection systems only see data as it crosses the network. They cannot see what an employee is viewing on screen, what has been copied to the clipboard, or what device was just plugged in. Aegis-DLP closes that visibility gap directly at the endpoint, where the leak actually happens.

The system targets ecommerce organizations, where customer and payment data protection is critical.

### Expected Outcomes

| Metric | Target |
|---|---|
| Detected data exfiltration attempts blocked | ≥ 90% |
| USB mass-storage file transfer block rate | 100% |
| PII detection precision / recall | ≥ 90% / ≥ 85% |
| Phishing detection precision / recall | ≥ 88% / ≥ 85% |
| System-wide false positive rate | < 5% |
| Audit log event capture rate | 100% (< 1% event loss) |

---

## Key Features

Aegis-DLP is built around **eight core detection modules**, a **SOC dashboard with audit log**, and **two analyst-facing add-ons**.

### Core Modules

1. **Endpoint Agent** — A lightweight Python background service on each Windows workstation. Captures screenshots, clipboard events, and USB device metadata, then encrypts and transmits everything to the backend. All heavy processing happens server-side to keep the agent's footprint minimal and tamper-resistant.

2. **OCR and Screen Intelligence Engine** — Extracts on-screen text with Tesseract OCR and classifies it for PII (card numbers, national IDs, IBANs, emails, phone numbers) and phishing pages using a trained classifier.

3. **Camera Lens Detection and Screen Blackout** — Uses OpenCV and YOLOv8-nano on the workstation webcam feed to detect a phone or camera lens pointed at the screen and instantly blanks the display to stop physical photo exfiltration.

4. **USB Charge-Only Enforcement** — Blocks mass-storage class (0x08) USB devices at the driver level using WinUSB null-driver binding, while still allowing charging current through.

5. **Bluetooth Device Classification Engine** — Inspects every paired device's Class of Device and service profile, permitting only HID and audio devices while flagging and blocking spoofed devices.

6. **Email DLP Module** — Intercepts outbound Gmail and Outlook traffic and scans subject, body, and attachments for PII and order data before it leaves the organization.

7. **UEBA-lite Behavioral Engine** — Builds a rolling per-user behavioral baseline (clipboard frequency, after-hours activity, session duration) and flags statistically anomalous deviations.

8. **Event Processing and Risk Scoring Engine** — Aggregates signals from every module into one composite 0–100 risk score, triggering tiered alerts and automated enforcement at configurable thresholds.

### Presentation Layer

- **SOC Dashboard and Audit Log** — A real-time React dashboard showing per-user risk scores, active alerts, and a tamper-resistant PostgreSQL audit trail aligned with GDPR Article 88 and PCI-DSS Section 12.10.

### Add-Ons

- **Explainability UI** — Surfaces the full reasoning chain behind every alert: contributing signals, weights, user context from AD/LDAP, and the evidence that triggered the score.
- **Alert Triage Assistant** — A chat interface embedded in the SOC dashboard that lets analysts ask natural-language questions and get answers grounded directly in the PostgreSQL audit log.

---

## Tech Stack

**Languages**
- Python 3.11 — Endpoint Agent, OCR pipeline, ML classifiers, UEBA engine, risk scoring, FastAPI backend
- C — low-level WinUSB null-driver binding, interfaced via ctypes
- JavaScript (React.js 18) — SOC dashboard frontend
- SQL — PostgreSQL queries for audit log, baselines, and alert history

**Frameworks & Libraries**
- FastAPI — backend event ingestion and dashboard API
- React.js 18 — SOC dashboard SPA
- Tesseract OCR 5.x — on-screen text extraction
- scikit-learn — PII, phishing, and Bluetooth-spoofing classifiers
- OpenCV + YOLOv8-nano (Ultralytics) — camera lens detection
- WinUSB / libusb — USB driver-level enforcement
- Windows Bluetooth API — device inspection and unpairing
- Gmail API / Microsoft Graph API — outbound email interception
- WebSocket (via FastAPI) — real-time dashboard push
- Rust (optional) — high-throughput API gateway for high-volume deployments
- Apache Kafka (optional) — scalable event ingestion backbone
- AD/LDAP — user role and context enrichment

**Database**
- PostgreSQL 15 — tamper-resistant audit log, UEBA baselines, alert records, device allow-lists (chosen for ACID compliance, row-level security, and JSONB support)

**Datasets**
- PhishTank — phishing URL/page classifier training and evaluation
- CERT Insider Threat Dataset v6.2 — UEBA-lite behavioral validation
- UNSW-NB15 — Bluetooth/network anomaly detection
- Custom regex rule sets — Luhn-validated card numbers, IBANs, national IDs, phone numbers, emails

**Development & Testing**
- GitHub — version control, mandatory PR review before merging to `main`
- Visual Studio Code
- VMware Workstation 17 (Windows 10/11 VMs for safe Endpoint Agent and driver testing)
- Pytest — minimum 70% code coverage target

---

## Project Structure

```
Aegis-DLP/
├── endpoint-agent/        # Windows agent: screen, clipboard, USB, Bluetooth capture
├── backend/                # FastAPI server: ingestion, risk scoring, enforcement dispatch
├── ml-models/               # OCR pipeline, PII/phishing/BT classifiers, UEBA engine
├── dashboard/               # React SOC dashboard frontend
├── database/                # PostgreSQL schema, migrations
├── docs/                    # Project documentation, diagrams, reports
└── tests/                   # Pytest unit and integration tests
```

*(Adjust this tree to match your actual repo layout once the codebase is structured.)*

---

## Getting Started

### Prerequisites

- Windows 10/11 (for Endpoint Agent testing — VMware recommended)
- Python 3.11+
- Node.js 18+ and npm
- PostgreSQL 15
- Tesseract OCR 5.x

### Setup

```bash
# Clone the repository
git clone https://github.com/<your-org>/Aegis-DLP.git
cd Aegis-DLP

# Backend
cd backend
python -m venv venv
venv\Scripts\activate        # Windows
pip install -r requirements.txt
uvicorn main:app --reload

# Dashboard
cd ../dashboard
npm install
npm start

# Endpoint Agent (run on a Windows test VM)
cd ../endpoint-agent
pip install -r requirements.txt
python agent.py
```

*(Update commands once actual entry points and folder names are finalized.)*

---

## Team

| Name | Role |
|---|---|
| Malaika Arif 
| Affaf Ahmad 
| Eiman Javed 

**Supervisor:** Mr. Syed Muhammad Sajjad
**Co-Supervisor:** Ms. Hina Batool

Department of Cyber Security, National Cyber Security Academy, Air University, Islamabad

---

## License

*(Add a license — e.g. MIT, Apache 2.0 — once decided, or mark as private/academic use only.)*
5a0708674ad5e381d3c794cb93fba2d15a1d8ad7
