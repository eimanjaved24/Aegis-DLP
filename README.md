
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

## 1. Create the Supabase project and run the migrations

1. Create a new project at [supabase.com](https://supabase.com).
2. In the Supabase dashboard, open **SQL Editor** and run each file in
   `manager/supabase/migrations/` **in order** (`0001_init.sql` through
   `0004_enrollment_and_groups.sql` as of this milestone -- each one builds
   on the last, so skipping ahead will fail).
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

- `POST /api/agents/register` -- agent calls once on first startup. **Now
  requires `enrollment_code`** (see "Breaking change" below).
- `POST /api/agents/heartbeat` -- agent calls every 30s with `Authorization: Bearer <token>`.
- `GET /api/endpoints` -- debug/passthrough list (the frontend normally
  reads Supabase directly instead).
- `POST /api/enrollment-codes` -- admin console generates a single-use,
  24h-expiry code (`{ code, expires_at }`) for the "Add computer" flow.
- `PATCH /api/endpoints/:id` -- admin rename (`display_name`) and/or
  regroup (`group_id`).
- `DELETE /api/endpoints/:id` -- admin removes an endpoint; its secret is
  deleted too, so the next heartbeat with the old token gets a 401.
- `POST /api/groups`, `PATCH /api/groups/:id`, `DELETE /api/groups/:id` --
  group CRUD (deleting a group un-groups its endpoints, doesn't delete them).
- `GET /health` -- basic liveness check.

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

Opens on `http://localhost:5173`. The "Endpoints" page reads `endpoints`
directly from Supabase (anon key) and subscribes to realtime changes, so
new registrations and heartbeats appear live with no polling.

## 4. Install/run the agent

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
