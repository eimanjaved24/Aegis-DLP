# Static Verification Report — Printing Control (`block_printing`)

Scope: Dev Order Item 7, `feature/printing-control` branch. Covers the
migration, `IPrintEnforcer`/`WindowsPrintEnforcer`, manager backend/
frontend policy support, and print event logging/ingestion.

This report exists because the initial authoring pass on this milestone's
Win32 interop code was done without access to a Windows SDK, Visual
Studio, or a Windows machine — the P/Invoke signatures were written from
documented Win32 API shapes, not verified against headers. **Everything in
this report has since been superseded by real build-and-run testing on
Windows** (see "What changed between authoring and verification" below),
but the report is kept in this form deliberately: it records what was
originally assumed vs. confirmed, and every bug that assumption-based
authoring actually produced, as a record of what this kind of unverified
interop work costs in practice.

## Summary

| Area | Status |
|---|---|
| Migration (`0012_print_events.sql`, policy type migration) | ✅ Applied and confirmed against a live Supabase project |
| `IPrintEnforcer` interface | ✅ Compiles; shape confirmed consistent with `IUsbEnforcer`/`IFileCopyEnforcer` |
| `WindowsPrintEnforcer` — printer enumeration | ✅ Confirmed working on real Windows (4 printers enumerated and attached) |
| `WindowsPrintEnforcer` — job detection | ✅ Confirmed working (notification fired, job read correctly) |
| `WindowsPrintEnforcer` — job blocking (pause/delete) | ✅ Confirmed working after fixing a real struct-layout bug (see below) |
| `WindowsPrintEnforcer` — document/user name accuracy | ✅ Confirmed working after fixing a real P/Invoke charset bug (see below) |
| `WindowsPrintEnforcer` — new-printer discovery while blocking | ⚠️ Implemented, **not live-tested** (see "Not verified" below) |
| Manager backend (`VALID_TYPES`, validation) | ✅ Confirmed via live policy creation through the console |
| `policyResolver.js` | ✅ Confirmed unchanged/compatible by full read-through; no type-specific logic found |
| React console form | ✅ Confirmed via live policy creation through the console |
| Print event queue + flush | ✅ Confirmed working — row observed in `print_events` table |
| Print event manager ingestion route | ✅ Confirmed working (200 response, row inserted) |

## What was confirmed by live build-and-run testing (Windows VM)

All of the following were exercised on an actual Windows 10 VM, with the
agent built via `dotnet build` and run via `dotnet run` (elevated), against
a live manager instance:

- `EnumPrinters` correctly enumerates installed printers (4 found: OneNote
  for Windows 10, Microsoft XPS Document Writer, Microsoft Print to PDF,
  Fax).
- `OpenPrinter` + `FindFirstPrinterChangeNotification` correctly attach a
  change-notification handle to each enumerated printer, with zero attach
  failures across all 4.
- Sending a real print job (Notepad → Print → Microsoft Print to PDF, and
  separately → Microsoft XPS Document Writer) correctly triggers the
  notification wait to return.
- `EnumJobs` correctly reads the pending job's `JobId`.
- `SetJob(..., JOB_CONTROL_PAUSE)` and `SetJob(..., JOB_CONTROL_DELETE)`,
  called with the *printer's* handle, correctly pause and delete the job —
  confirmed both by the log line reporting `pause=True, delete=True` and
  by the target PDF file being empty/not fully written where the block
  succeeded.
- `document_name`/`user_name` are read correctly and display as accurate,
  readable text (`'Untitled - Notepad'`, `'windows 10 machine'`) after the
  charset fix described below.
- The full policy pipeline works end-to-end: creating a `block_printing`
  policy in the console → agent's `GET /api/agents/policy` picks it up →
  `PolicyWorker` calls `IPrintEnforcer.Block()` → watcher attaches to all
  printers → job detected and blocked → event queued → flushed to
  `POST /api/agents/print-events` → row visible in `print_events` via a
  direct SQL query.
- Startup reconciliation was exercised implicitly across multiple
  `dotnet run` restarts during testing; the cached policy was correctly
  re-applied each time without a live poll being required first.
- Migration `0012_print_events.sql` was run against a live Supabase
  project via the SQL Editor and confirmed via
  `select column_name from information_schema.columns where table_name = 'print_events'`.
- A `block_printing` policy was created through the live console UI (not
  just a raw API call), confirming the React form, Express validation, and
  Postgres constraint all agree on the new type.

## Bugs the unverified-authoring approach actually produced, and why each mattered

These are documented because they demonstrate concretely why "unverified
against a live SDK" is a real caveat and not a formality:

1. **`JOB_INFO_2.hPrinter` — fabricated field.** The original struct
   included an `hPrinter` field that does not exist in the real Win32
   `JOB_INFO_2`. This silently misaligned every field declared after it in
   the struct (in practice, only `PagesPrinted` was affected position-wise,
   but conceptually this was the more serious of the two struct bugs) and
   caused `SetJob` to be called with a garbage handle, which is the root
   cause of the first round of `pause=False, delete=False` failures.
   **Fixed** by removing the field entirely and passing the real printer
   handle (obtained from `OpenPrinter`, held in `TrackedPrinter`) into
   `SetJob` explicitly.

2. **`JOB_INFO_2.Submitted` — wrong type (`FILETIME` instead of
   `SYSTEMTIME`).** The real field is a `SYSTEMTIME` (8 `WORD`s, 16 bytes),
   not a `FILETIME` (2 `DWORD`s, 8 bytes). This did not turn out to be the
   cause of the string corruption observed during testing (that had a
   different root cause — see #3), but it was a genuine latent bug, fixed
   regardless.

3. **`EnumJobs`/`SetJob` — missing explicit `CharSet.Unicode`, silently
   resolved to the ANSI (`...A`) entry point.** This was the actual root
   cause of `document_name`/`user_name` reading as corrupted/garbled text.
   `winspool.drv` exports both `EnumJobsA`/`EnumJobsW` and `SetJobA`/
   `SetJobW`; a `DllImport` declaration with no `CharSet` specified
   defaults to ANSI in .NET, so these calls were silently resolving to the
   `A` variants — writing single-byte ANSI text into a buffer the struct's
   fields were declared to read as double-byte Unicode (`LPWStr`). The
   symptom (CJK-range garbage with a readable tail) is the textbook
   signature of this exact mismatch. **Fixed** by adding
   `CharSet = CharSet.Unicode` explicitly to both `DllImport` declarations,
   matching what `OpenPrinter`/`EnumPrinters` already had.

4. **`FindFirstPrinterChangeNotification` — typo in the `DllImport`
   declaration** (`FindFirsstPrinterChangeNotification`, extra `s`),
   introduced during an unrelated edit and caught immediately by the
   compiler (`CS0103`). Not a Win32-knowledge gap — a plain transcription
   error, included here only because it did briefly block a build during
   this milestone.

None of these four were caught by `dotnet build` succeeding, except #4 —
the interop-level bugs (#1–#3) all compiled cleanly and only surfaced at
runtime, which is precisely the risk this report exists to flag for any
future P/Invoke work in this codebase: **a clean build is not evidence
that hand-written interop signatures are correct.**

## Not verified — explicitly

- **New-printer discovery while `block_printing` is active** (the
  30-second rescan behavior). The rescan logic runs on the same timer as
  event-flushing, and event-flushing was confirmed working, which
  indirectly confirms the timer itself fires — but installing an
  additional printer mid-block and confirming it gets picked up within one
  rescan interval was not explicitly exercised during this testing pass.
  Recommend including this as an explicit step before merge (already
  present as step 9 in the README's manual test checklist).
- **`TotalPages` / page-count accuracy.** All test jobs logged
  `pages=unknown`, meaning `JOB_INFO_2.TotalPages` was `0` for every job
  sent during testing (Notepad print jobs, which is plausible — page count
  isn't always known by the spooler for text-only jobs at the point of
  detection). Whether `TotalPages` populates correctly for jobs from
  applications that do report it upfront (e.g. Word, a PDF viewer) was not
  tested.

- **Behavior against a real (non-virtual) physical printer.** All testing
  used two virtual printers (Microsoft Print to PDF, Microsoft XPS
  Document Writer). Whether the pause/delete race window behaves
  differently — likely *more* forgiving, since physical printers generally
  take longer to actually consume a spooled job than a virtual
  file-writing driver — was not tested. The README's stated limitation
  (a very fast/small job may complete before the agent reacts) should if
  anything be treated as a conservative worst-case based on the fastest
  printer type available for testing, not an exact prediction for every
  printer type.
- **Behavior with zero printers installed**, or a printer that becomes
  unavailable/is deleted mid-block (beyond the generic `RescanPrinters`
  detach-on-disappearance logic, which was written but not explicitly
  exercised by physically removing a printer during a test run).
- **Concurrent print jobs** — whether `EnumJobs`/`SetJob` behave correctly
  when multiple jobs are queued on the same printer simultaneously (all
  test runs sent one job at a time).
- **Behavior under restricted (non-Administrator) service accounts.**
  Testing ran the agent from an elevated console session for convenience;
  the production path is a LocalSystem Windows Service, which has
  different-but-broadly-equivalent privileges. This wasn't tested via an
  actual installed Windows Service (`install.ps1`), only via `dotnet run`.
- **Struct field accuracy for `PRINTER_INFO_2` fields beyond
  `pPrinterName`.** Only `pPrinterName` was ever read/used by this code;
  `pServerName`, `pShareName`, `pPortName`, `pDriverName`, `pComment`,
  `pLocation`, `pSepFile`, `pPrintProcessor`, `pDatatype`, `pParameters`,
  and the numeric fields (`Attributes`, `Priority`, `DefaultPriority`,
  `StartTime`, `UntilTime`, `Status`, `cJobs`, `AveragePPM`) are declared
  correctly per documented Win32 shape but their actual runtime values
  were never inspected — an offset error confined to fields after
  `pPrinterName` (which is early in the struct) would not necessarily have
  been caught by this round of testing. Given `JOB_INFO_2` had two real
  bugs despite being authored with equal care, this struct should not be
  assumed bug-free simply because `pPrinterName` reads correctly.

## Recommendation before merge

Given the bug density actually found in one round of interop code (2 real
struct/marshaling bugs plus 1 charset bug, all invisible to the compiler),
recommend at minimum completing the "Not verified" items above — especially
new-printer discovery and a test against at least one non-virtual/physical
printer if one is available — before treating this milestone as fully
closed, even though the core detect-and-block path is now solidly
confirmed.
---

# Static Verification Report — Incident Management & Alert Center

Scope: `feature/incident-management` branch. Covers migration
`0013_incidents_and_alerts.sql` (incidents + alerts tables, RLS, realtime,
conversion triggers, backfill), the incidents/alerts Express routes, the
auto-alert wiring (offline sweeper, policy routes), and the React console
(Incidents page, Alert Center bell, updated Dashboard).

Unlike the printing-control milestone, this milestone contains **no Win32
interop** — it is Postgres SQL, Express, and React. The verification
caveats are therefore different: there is no SDK/struct-layout risk, but
the migration **has not been applied to a live Supabase project** (no
credentials in this environment), so the SQL is verified by careful
read-through only.

## Summary

| Area | Status |
|---|---|
| Migration `0013` — incidents table, indexes, RLS | ✅ Written, **not applied to a live project** (see "Not verified") |
| Migration `0013` — alerts table, indexes, RLS, realtime publication | ✅ Written, **not applied** |
| Migration `0013` — conversion triggers + summary builders | ✅ Written, **not applied** |
| Migration `0013` — dedupe-safe backfill | ✅ Written, **not applied** |
| `GET /api/incidents` (admin+, filters, pagination) | ✅ `node --check` clean; pattern-identical to the proven `GET /api/file-events` |
| `PATCH /api/incidents/:id` (status/resolution, resolved_by stamping) | ✅ `node --check` clean |
| `GET /api/alerts` (read_only+) | ✅ `node --check` clean |
| `POST /api/alerts/:id/ack` (admin+) | ✅ `node --check` clean |
| Offline sweeper `agent_offline` alerts | ✅ `node --check` clean; logic reviewed |
| Policy create/change `policy_changed` alerts | ✅ `node --check` clean; wired into POST/PATCH handlers |
| Server test suite | ✅ `npm test` — 17/17 pass (policyResolver tests unchanged) |
| Frontend build | ✅ `vite build` succeeds (88 modules) |
| Frontend lint | ✅ `oxlint` — 0 errors, 1 pre-existing warning in `useAuth.jsx` (not from this milestone) |
| Dashboard real counts + Recent alerts panel | ✅ Built; verified by read-through of the Supabase count queries |
| Incidents page + triage modal | ✅ Built; verified by read-through |
| Alert Center bell/dropdown + realtime | ✅ Built; verified by read-through |

## What was actually run

- `npm test` in `manager/server` — 17 tests, all pass.
- `npm run build` in `manager/frontend` — Vite production build succeeds.
- `npm run lint` in `manager/frontend` — 0 errors (1 warning, pre-existing
  in `src/hooks/useAuth.jsx`).
- `node --check` on every new/edited server file — all parse clean.

## Not verified — explicitly

- **The migration has not been run against a live Supabase project.** No
  `SUPABASE_URL`/service-role credentials are available in this
  environment. Everything in `0013_incidents_and_alerts.sql` was verified
  by careful read-through against the conventions of migrations 0001–0012,
  but the following are the specific things that can only be confirmed by
  applying it (recommended steps before merge):
  - The AFTER INSERT triggers fire correctly and the `security definer`
    functions can insert into `incidents`/`alerts` without RLS interference.
  - `alter publication supabase_realtime add table public.alerts;` succeeds
    (this fails loudly if the table is somehow already in the publication —
    expected, matches migration 0006's unguarded usage).
  - The `resolver:profiles(email)` PostgREST embed in `GET /api/incidents`
    resolves correctly (it relies on the `incidents.resolved_by` FK being
    the only relationship to `profiles`).
  - The backfill dedupe key `(endpoint_id, source, created_at)` behaves as
    designed on real data (it should — `created_at` carries microsecond
    precision from the agent's `occurred_at`).
- **End-to-end with a real agent.** No agent/manager/Supabase run was
  possible here; the incident pipeline from a live `print_events`/`
  browser_upload_events` insert through trigger -> incident + alert ->
  realtime push -> Alert Center badge was not exercised live.
- **Realtime behavior in the browser.** The `useAlerts` subscription was
  not tested against a real Realtime/websocket endpoint.
- **The acknowledge flow for admin+ sessions.** Verified by code
  read-through only (route requires `requireRole(['admin','super_admin'])`
  and the UI hides the button for other roles).

## Known, deliberate behaviors (not bugs)

- `incidents.policy_id` is always null in v1 — the agent's event rows don't
  carry which policy was effective at the moment of the violation (see
  migration notes / README section 9).
- USB/file_copy/clipboard `source` values produce no incidents in v1 —
  those channels have no violation-event stream in this branch (see the
  migration's design notes). The Dashboard's "Blocked USB attempts" and
  "Blocked file copies" tiles stay "Not yet available" by explicit
  decision.
- `browser_upload` incidents use `action_taken = 'logged'` and the alert
  severity `info` — heuristic detection is deliberately not escalated
  beyond "worth a closer look".

## Live end-to-end verification (2026-08-13): offline-sweeper alert + conversion triggers

Ran against the live dev/staging Supabase project
(`yptzearppfwxrbjkbkgd.supabase.co`) with the manager server (incident
build) listening on port 4000. `alerts`/`incidents` already existed with
column sets matching migration 0013 exactly (confirmed via the
service-role OpenAPI schema).

### Offline-sweeper alert — confirmed to fire for real

1. Registered a fresh test agent (`sweeper-test-host`, endpoint
   `91e66d62-…`) via `POST /api/agents/register` with a service-role-seeded
   enrollment code, then heartbeated it (`last_seen_at 11:52:57Z`, status
   `online`). Baseline: zero rows in `alerts`.
2. Stopped heartbeating. The endpoint stayed `online` until `last_seen_at`
   crossed the 90s timeout, then flipped `online -> offline` on the first
   sweep tick after the cutoff (observed at 11:54:36Z local).
3. The requested query returned a fresh row at that flip:
   `select * from alerts where type = 'agent_offline' order by created_at desc limit 1;`
   → id `f8d1b5f1-0598-44b4-9767-e201c3b25c51`, type `agent_offline`,
   severity `warning`, message `Endpoint "sweeper-test-host" went offline
   (no heartbeat for 90s).`, created_at `2026-08-13T11:54:45Z` (the DB's
   own clock), `acknowledged_at` null. So the alert row is created by the
   sweeper at the moment it flips the endpoint — not merely a status-column
   change.
4. Re-checked after two more sweep cycles (~70s): still exactly one
   `agent_offline` alert — the sweeper's `status = 'online'` filter prevents
   re-alerting while the endpoint stays offline.

### Bonus: conversion triggers verified live

Pre-existing `LIVE-TEST` events on endpoint `MALAIKA` had already exercised
the trigger path end-to-end:

- print `blocked` → incident (printing / `blocked`) + `incident_created` alert ✓
- print `attempted` → incident (printing / `blocked`, "may have printed"
  summary) + alert ✓
- browser upload `medium` → incident (browser_upload / `logged`) + alert ✓
- browser upload `low` → **no** incident ✓ (below the v1 qualifying threshold;
  the guard in the trigger works)

### Findings / caveats

- **RLS deviation (needs a look before production):** the anon (publishable)
  key can SELECT `alerts`, `incidents`, `endpoints`, and `policies` (HTTP
  200) even though migration 0005/0013 define authenticated-only read
  policies (their policies can't pass for anon — `current_user_role()` is
  null for an anon session), so anon read access must come from extra
  policies/grants outside the migrations. Anon INSERT is correctly denied
  (42501), so the write model is intact, and the frontend always reads via
  authenticated JWTs, so the app path is unaffected — but the read model is
  more permissive than the migrations specify. Closing it means dropping
  the anon read policies (or revoking the grants).
- Triggers, functions, and qualifying criteria behave as designed (verified
  live above); the OpenAPI schema matches migration 0013's column sets
  exactly.
- Test artifacts left in the dev project for inspection: endpoint
  `sweeper-test-host`, its `agent_offline` alert, and the consumed
  enrollment code `SWEEPER-TEST-001`.
