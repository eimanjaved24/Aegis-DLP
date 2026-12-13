# User Activity Monitoring + UEBA: real-Windows validation

Companion to [`USER_ACTIVITY_MONITORING.md`](USER_ACTIVITY_MONITORING.md) (Sections 15 and 16).
Statuses: **PASS** (tested on real Windows) · **FAIL** · **NOT TESTED** · **AUTOMATED ONLY**
(only mocked / PGlite tests passed) · **BLOCKED** (missing hardware or infrastructure).

## Current result (2026-12-13, second pass: on the development workstation)

The installed agent was **not** changed: no stop, restart, reinstall or config change.
It is an older build without user-activity code (1.0.0+e23983e, 2026-10-14).

Instead, a separate test harness ran the **agent's own, unmodified classes** in an ordinary
user process (`devuser`, not elevated) against live Windows 10 Pro 19045:
- `WindowsUserSessions`, `ConsoleAttribution`, `ProcessAttributor`;
- `UserActivityHelperSensors`, `UserActivityMonitor`;
- the DPAPI `UserActivityEventQueue`, `PhishingUrlEventQueue`.

Its files were written only to the session scratch folder. Its output was then fed to the
**real manager route** and the **real UEBA sync** on a disposable PGlite database with every
migration applied, 0058 included. No hosted Supabase, Docker or network.

How the harness differs from the real service (so none of this is an agent-service PASS):
- **Session changes:** taken from `WTSRegisterSessionNotification` in the user session,
  not from the SCM `SERVICE_CONTROL_SESSIONCHANGE` callback.
- **Helper:** the helper's sensors run in-process; samples are not sent over the named pipe.
- **Identity:** the harness runs as the user, so its events have `session_query` identities
  with no SID. The SID path (`WTSQueryUserToken`, needs SeTcbPrivilege) was exercised once
  by running the read-only `probe` as **SYSTEM**. That used a temporary scheduled task
  (`AegisUaHarnessProbe`) created after UAC approval and deleted immediately; the task's
  absence was verified.
- **Database:** PGlite is the PostgreSQL engine compiled to WebAssembly, with Supabase auth
  stubbed. It is not hosted Supabase or a full PostgreSQL server.

Legend for "Layer":
- **OS:** genuine live Windows behaviour.
- **API:** a real Windows API through agent code, in the harness.
- **AGENT:** the installed agent service. This layer is never used below.
- **DB:** the real manager route and SQL on PGlite.
- **MOCK:** automated tests only.

| # | Test | Status | Layer | Admin? | Evidence |
|---|---|---|---|---|---|
| 1 | Policy gating | **PASS (harness)**; service install NOT TESTED | API | no; also as SYSTEM | Real policy JSON gives the expected snapshot for all 6 cases (none / other type / disabled → off; enabled → helper on; idle and apps off → no helper; out-of-range values clamped to 60 and 300). Live run, 45 s with no policy: 0 events. Policy on: events start. Policy off: the monitor logs "session tracking stopped and its local state removed", and 0 events in the next 45 s. The state file was removed. |
| 2 | Logon / logoff | **BLOCKED** | — | — | Needs a second account or signing out of the primary session. Not attempted. |
| 3 | Lock / unlock / disconnect / reconnect | Lock **PASS (harness, D1 fixed)** · unlock NOT CAPTURED · disconnect/reconnect **BLOCKED** | OS + API + DB | no | You pressed Win+L at 17:22:28Z and the real WTS lock notification produced `session.lock` (confirmed). `user_sessions` shows `state = locked`, `lock_count = 1`. The session was still locked when the 8-minute window closed, so no unlock event was recorded. RDP needs a second machine or account. |
| 4 | Existing sessions | **PASS (harness, D1 fixed)** for the observed-session representation; missed sessions **BLOCKED** | OS + API + DB | SYSTEM (session SID) | Found D1 (now fixed). See below. Missed sessions while the agent was down (agent_restart / system_restart) need a service restart or a reboot. |
| 5 | Active / idle | **PASS (harness)**: verified with the D1 correction | OS + API + DB | no | See below. The lock run with the fixed code also showed that a locked session's idle samples produce no idle event. |
| 6 | Foreground app and time totals | **PASS (harness, D1 fixed)** for foreground identification, totals and locked-time exclusion · hour-boundary split NOT TESTED | OS + API + DB | no | Fixed code, no workaround: chrome.exe 299 s of a 300 s span; chrome.exe 365 s, then code.exe 29 s ending **exactly at the lock** (17:22:28.875Z). While locked the helper reported `lockapp.exe` and the monitor credited nothing. Publisher was filled in, `executable_path` was null, no titles. In UEBA these became `application_usage`, `app:chrome.exe` / `app:code.exe`. No run crossed an hour boundary (the 45-minute run was stopped for low memory). |
| 7 | USB attribution | Attribution decision on the live session list: **PASS (D1 fixed)**, including the SID as SYSTEM · physical plug/unplug **BLOCKED** | API | SYSTEM probe | Fixed code: `console_session`, `DEVPC\devuser`, session 1, with SID `S-1-5-21-…-1001` when run as SYSTEM. No USB storage is connected. Plugging one in here would go through the *installed* older agent's USB policies (see the safety note). |
| 8 | Browser / phishing attribution | Process-owner attribution in the real `PhishingUrlEventQueue`: **PASS (harness)**, as the user and as SYSTEM · real browser upload/phishing flow **NOT TESTED** | OS + API | SYSTEM probe | See below. As SYSTEM, the tokens of SYSTEM processes are readable and are rejected as service accounts (`unresolved`). |
| 9 | Ingestion → DB → UEBA → dashboard | Route, DB, trigger, UEBA sync and RLS on harness events: **PASS (PGlite)** · agent uploader **NOT TESTED** · dashboard **NOT TESTED** (needs Supabase Auth and a running manager) | DB | no | See below. |

### Defect D1: the lock state is read from the wrong offset (real Windows only)

`agent/Services/WindowsUserSessions.cs` `IsLocked` reads `WTSINFOEX` SessionFlags at byte
offset 12. On this Windows 10 x64 machine, the raw buffer for the active, unlocked console
session (session 1) is:

```
@0=1 (Level) @4=0 (padding) @8=1 (SessionId) @12=0 (SessionState = WTSActive) @16=1 (SessionFlags = UNLOCK) @20="Console" (WinStationName)
```

The level-1 union is 8-byte aligned because it holds `LARGE_INTEGER` times, so SessionFlags
is at **16**. Offset 12 is `SessionState`, which is 0 for every active session. Two
independent checks agree the session was unlocked: no `LogonUI.exe` was running, and the
input desktop was `Default`.

**Effects seen on live Windows:**
- every active session is reported `Locked = true`, and a disconnected one as `null`;
- `UserSessionTracker` starts every already-open session in state `locked`, so the monitor
  discards all helper samples ("locked");
- in run 1 (4 minutes, policy on, 5 real samples), there were **no idle/active events and
  no app usage**;
- `ConsoleAttribution.Decide` returns `console_locked` for the unlocked console, so USB
  devices would never get a user.

It fails safe: nothing is ever given to the wrong user. Sessions whose logon the agent sees
(`session.logon`) start as `active`, so the defect mainly hits sessions already open when the
policy or agent starts, and USB attribution. It was missed because every unit test mocks
`IWindowsUserSessions`.

**Fix (applied 2026-12-13 with the owner's approval; uncommitted):**
1. Read SessionFlags at offset 16, with a minimum size of 20 bytes, and keep the `Level == 1`
   check. Better still, declare `WTSINFOEX_LEVEL1_W` as a struct and use `Marshal.OffsetOf`.
2. Move the parsing into a pure function and unit-test it with the byte layout recorded above.
3. Re-run this harness's `probe` and `run` against the fixed build.

**Verified after the fix:**
- `ParseLockFlag` reads offset 16 (`SessionFlagsOffset`), with 3 new tests built from the
  recorded buffer: UserActivity tests 29/29, full agent suite **1537/1537**.
- On live Windows, with no harness workaround, the session reports `Locked = false` as the
  user and as SYSTEM, and the console decision is `console_session`.
- The monitor emitted `app.usage`, and the real lock notification paused it at the lock.

### Detailed evidence

**T4: existing session (real WTS).**
- `Enumerate()` returned session 1: `DEVPC\devuser`, `local`, `console`,
  `session_query`, no SID, `Connected = true`.
- Boot time 2026-12-12T08:56:20Z; active console session 1.
- On policy start the monitor emitted `session.observed` with:
  - `source = wts_reconcile`, `confidence = inferred`;
  - **`started_at = null`** (no invented logon time).
- The DB row has `start_confidence = inferred` and `duration_seconds = null`.
- After the policy was switched off and on again, the earlier row was closed as
  `ended_unobserved / superseded` with **no end time**.
- Note: an `activity.idle` event is dated at the last input, which can be before monitoring
  started. In run 2 the first idle event was dated 16:18:06 and observation began at
  16:24:02, so `user_sessions.first_seen_at` became 16:18:06. That is factual (the user
  really was idle from then) but earlier than observation began. Minor; documented only.

**T5: idle / active (run 2, D1 corrected in the harness only, idle threshold 60 s, sample 5 s, 31 minutes, real use).**

| Event | occurred_at | Check |
|---|---|---|
| activity.idle | 16:18:06 | sample at 16:24:02 reported idle about 357 s; dated at the last input |
| activity.active | 16:38:44 | `idle_seconds = 1238` = 16:38:44 − 16:18:06 |
| activity.idle | 16:41:04 | sample 16:42:05 `IdleSeconds = 61` → 16:41:04 |
| activity.active | 16:42:35 | `idle_seconds = 91` = 16:42:35 − 16:41:04 |
| activity.idle | 16:43:06 | sample 16:44:10 `IdleSeconds = 64` |
| activity.active | 16:46:25 | `idle_seconds = 199` |

The `user_sessions` total was `idle_seconds = 1528` (1238 + 91 + 199).

**T7: console attribution on the live session list.**
- As written: `console_locked`, no user (wrong, D1).
- With the harness correction: `console_session`, `DEVPC\devuser`, session 1.
- Remote sessions: none exist here, so the remote-user rule was not exercised live.

**T8: real `PhishingUrlEventQueue` with the real `ProcessAttributor`.**

| Process | Policy on | Policy off |
|---|---|---|
| chrome.exe (pid 1316) | `process_token`, `DEVPC\devuser`, session 1 | no attribution fields |
| msedge.exe (pid 1388) | `process_token`, `DEVPC\devuser`, session 1 | no attribution fields |
| SYSTEM process (spoolsv) given as the browser PID | `unresolved` | no attribution fields |
| exited PID | `unresolved` | no attribution fields |
| any of the above, with the user in `excluded_users` | `unresolved` | — |

- Event content was synthetic (host `example.test`, no URL).
- Unelevated, SYSTEM processes are unresolved because access is denied. Under LocalSystem
  the token would read `NT AUTHORITY\SYSTEM`, which the service-account rule rejects. That
  path was not exercised.
- No browser upload, extension or phishing page was used.

**T9: real route and DB (PGlite, migrations up to 0058).**
- **Migration:** all 57 files applied. The 0058 objects exist:
  - 6 indexes on `user_activity_events` and 4 on `user_sessions`;
  - 41 and 26 constraints;
  - the `user_activity_events_session` trigger;
  - one SELECT policy per table for admin/auditor/super_admin.
- **Upload:** `POST /api/agents/user-activity-events` with the 8 harness events returned
  200, `inserted: 8`. Re-posting left 8 rows (deduplicated by event_id).
- **UEBA sync:** `syncAll` read 2 and inserted 2 (`session.observed` → `session_activity`,
  `user_id = devpc\devuser`, `identity_source = event`). Idle/active stayed out of
  `ueba_events` by design. A second sync read 0, and `ueba_events` has 2 total, 2 distinct.
- **RLS (signed-in role, `auth.uid()` and `auth.jwt()` stubbed):**

| Role (assurance level) | Can read user_activity_events / user_sessions / ueba_events |
|---|---|
| super_admin / admin (aal2) | yes: 8 / 2 / 2 |
| super_admin / admin (aal1) | no: 0 / 0 / 0 (MFA required, by design) |
| auditor | yes: 8 / 2 / 2 |
| read_only | no: 0 / 0 / 0 |

  DELETE on the two new tables was "permission denied" for every role. Pre-existing
  `ueba_events` (0044) grants DELETE but has no delete policy, so 0 rows are affected. Not
  part of this module.
- **Not exercised:** the agent's uploader (HTTP to a manager), the hosted Supabase REST
  layer, the frontend.

### Privacy and security (Phase 4)

| Check | Result |
|---|---|
| No keystrokes, pointer data, titles or content | **PASS (harness)**. Real samples carry only `Idle`, `IdleSeconds`, `ForegroundProcessId` and `ForegroundProcess` (an exe name). Real events carry only the fixed field set; `executable_path` is null by default; there are no titles. The encrypted queue file has no plaintext event type or user name. The "typed word" check was not done: it would need input on your desktop. |
| Locked / disconnected time excluded from app time | Locked: **PASS (harness, D1 fixed)**. code.exe usage ended exactly at the real lock, and `lockapp.exe` samples during the lock were not credited. Disconnected: NOT TESTED (no RDP). |
| SYSTEM / service accounts excluded | **PASS (harness)**, both unelevated and **as SYSTEM**, where SYSTEM tokens are readable: SYSTEM processes, the installed agent's process and PIDs 0 and 4 → unresolved. Session enumeration skips session 0. |
| USB not given to remote users | **NOT TESTED** live (no remote session); automated tests only |
| Ambiguous browser owner stays unresolved | **PASS (harness)** |
| read_only blocked | **PASS (PGlite RLS)**. The API 403 and hidden tab are covered by automated tests only. |
| Policy off means no collection | **PASS (harness)**: 0 events before the policy and after disabling it; state file removed; process attribution off |

### Performance (harness process, this machine, i5-7200U 2C/4T, 7.9 GB)

| Measure | Value |
|---|---|
| CPU (average, whole machine) | 0.04–0.19 % over 4–31 minutes (5 s sampling) |
| Working set / private memory | 44–54 MB / 12–17 MB, flat |
| Queue growth | about 1.1 KB per encrypted event; 7 events in 31 minutes of mostly idle use |
| DB growth | 8 events and 2 session rows for both runs |
| Upload interval | not measured (the uploader was not run) |
| Installed old agent | 50 MB working set. Its CPU cannot be read unelevated. Its `network-events-queue.jsonl` is 33 MB because nothing listens on `localhost:4000` (outside this module). |
| Free RAM | 0.35–2.2 GB during the tests. The host stopped the 45-minute run under memory pressure; it was not restarted. |

### Safety notes

- **USB on this machine:** a drive would be handled by the installed older agent and its
  cached policies, which may include `block_file_copy` (deletes matching files on the
  drive). Use only a blank drive, and only with the owner's approval.
- **A second service instance is not safe:** by default it uses the same
  `%ProgramData%\EndpointDLP` queues, state and logs as the installed service, so the two
  would collide. Helper pipe names are generated per launch and would not.


## First pass: why no VM test was possible

The primary workstation (`DEVPC`, Windows 10 Pro 19045) was inspected read-only:

| Finding | Consequence |
|---|---|
| A working `EndpointDLPAgent` service is installed (LocalSystem, older build from `C:\Program Files\EndpointDLP\Agent`, manager `http://localhost:4000`) | Testing needs this build replaced and restarted, which would change the installed agent on the main machine. Not allowed under the brief. |
| One interactive user (`devuser`, console session 1); the Claude shell is not elevated | Logoff, fast user switching, RDP and a second account would all disrupt the primary desktop. |
| 1.1 GB of 7.9 GB RAM free; firmware reports virtualization **off**; no Hyper-V; Docker daemon not running | A local Supabase (Docker) plus a Windows VM will not fit as things stand. |
| VMware Workstation is installed, but the only VM is `Debian 12.x 64-bit` | There is no Windows guest to test on. |
| Hosted Supabase is the only database with UEBA data | Off limits: no hosted access. |

## Environment to prepare (owner)

1. **Test machine.** A Windows 10/11 VM (VMware Workstation, already installed; enable VT-x/AMD-V
   in firmware first) or a spare PC. It needs at least 4 GB RAM for the guest; the host needs
   that much free. Take a snapshot named `clean` before installing anything.
2. **Accounts on it:** `uatest1` (local administrator, used to install) and `uatest2` (standard
   user). Turn on Remote Desktop for both. A second machine, or the host, is the RDP client.
3. **Test database** (never hosted): run `supabase start` (Docker) on the host or a separate
   box, then apply every migration in `manager/supabase/migrations` in order, up to and including
   `0058_user_activity_monitoring.sql`. Create test console users with roles `admin`,
   `auditor` and `read_only`. Use only test data.
4. **Test manager:** `manager/server` with `.env` pointing at the test database. Settings:
   - `UEBA_SYNC_ENABLED=true`, `UEBA_BASELINE_REFRESH_ENABLED=true`, `UEBA_DETECTION_JOB_ENABLED=true`, `UEBA_RISK_JOB_ENABLED=true`;
   - `USER_ACTIVITY_RETENTION_DAYS=90`.

   Serve `manager/frontend` against it. If the VM talks to it over plain HTTP that isn't
   localhost, install with `-AllowInsecureHttp` (lab only).
5. **Agent on the VM:** copy the working tree (with the uncommitted changes), install the
   .NET 8 SDK, then, in an elevated PowerShell:
   `.\agent\install.ps1 -EnrollmentCode <code from the test console> -ManagerUrl http://<test-manager>:4000`.
   Confirm the service runs as LocalSystem:
   `Get-CimInstance Win32_Service -Filter "Name='EndpointDLPAgent'" | Select StartName,State`.
6. **Hardware:** a spare USB flash drive with no real data on it.
7. **Browser:** Edge/Chrome with the Aegis browser extension from this repo, and a policy for
   `monitor_browser_uploads` and the phishing-URL check, as in the browser-upload doc. Use
   a test file containing synthetic data only.

**Evidence to keep for every test:**
- the agent log (`C:\ProgramData\EndpointDLP\logs\agent.log`), lines from the test window;
- the SQL output below;
- a console screenshot.

Copy the result template for each test.

```
Setup:            Action:            Expected:            Actual:
Agent log lines:  DB evidence:       Attribution: confirmed / inferred / unresolved
Result: PASS / FAIL / NOT TESTED     Limitations:
```

## The nine tests

Mapping to the plan in `USER_ACTIVITY_MONITORING.md` §Verification status:
- tests 1–3 = plan steps 1–2;
- test 4 = steps 5–6;
- test 5 = step 3;
- test 6 = step 4;
- test 7 = step 7;
- test 8 = step 8;
- test 9 = step 9 plus the UEBA checks.

Shared SQL (test DB; `:ep` = the VM's `endpoints.id`):

```sql
select event_type, occurred_at, windows_session_id, user_name, user_resolution, session_kind,
       source, confidence, started_at, ended_at, duration_seconds, idle_seconds, end_reason,
       process_name, foreground_seconds, activations
from user_activity_events where endpoint_id = :ep order by occurred_at desc limit 50;

select windows_session_id, user_name, session_kind, started_at, start_confidence, ended_at,
       end_status, end_reason, state, lock_count, unlock_count, disconnect_count,
       reconnect_count, idle_seconds, app_foreground_seconds, duration_seconds
from user_sessions where endpoint_id = :ep order by first_seen_at desc;
```

### 1. Installation and policy gating
- **Action:** install the agent with **no** `monitor_user_activity` policy and wait 5 minutes. Then create the policy (defaults), wait 2 minutes, disable it, wait 2 minutes, and enable it again.
- **Expected:**
  - before the policy exists, there are no `user_activity_events` rows and the log has no user-activity lines;
  - once enabled, the log records the snapshot, `session.observed` rows appear for the open sessions (`source = wts_reconcile`, `started_at` null), and a helper starts in the session;
  - while disabled, no new rows appear;
  - on re-enable, sessions are observed again and the old rows close as `superseded`, with no end time.

### 2. Logon and logoff
- **Action:** log on as `uatest2` from the sign-in screen, wait 2 minutes, then sign out.
- **Expected:**
  - `session.logon` with `source = scm`, `confirmed`, `user_resolution = session_token`, the user SID, and `session_kind = console`;
  - `session.logoff` with `ended_at`, `end_reason = logoff`, and `duration_seconds` ≈ 120;
  - the `user_sessions` row ends with `end_status = ended`.

### 3. Lock, unlock, disconnect, reconnect
- **Actions:**
  - Win+L then unlock, twice;
  - RDP in as `uatest2`, close the RDP window (disconnect), then reconnect;
  - fast user switching between `uatest1` and `uatest2`.
- **Expected:**
  - one event per transition and no duplicates;
  - `lock_count` = `unlock_count` = 2;
  - the RDP session has `session_kind = remote`;
  - `session.reconnect` only after a disconnect, never right after a logon.

### 4. Existing and missed sessions
- **Actions:**
  - (a) With `uatest1` logged on, stop the agent (`agent\tools\Restart-Agent.ps1` or an authorized stop), sign `uatest1` out, then start the agent.
  - (b) With a user logged on, reboot.
  - (c) Sleep the VM and resume it.
- **Expected:**
  - (a) `session.end_unobserved` with `end_reason = agent_restart` and **`ended_at` null**;
  - (b) `system_restart`, also with no end time;
  - (c) no false end, and no application time credited while asleep (helper evidence gap ≤ ~2 min);
  - any session open after the restart appears as `session.observed`.

### 5. Active / idle
- **Action:** set `idle_threshold_seconds = 60`. Leave the session untouched for 3 minutes, then move the mouse.
- **Expected:**
  - `activity.idle` dated at the last input (≈ threshold before it was reported);
  - `activity.active` with `idle_seconds` ≈ the untouched time;
  - the idle span is not counted in `app.usage`;
  - neither event reaches `ueba_events`.

### 6. Foreground application time
- **Action:** from about :50 past an hour, use Notepad for 5 minutes, then a browser for 5 minutes, so the use crosses the hour boundary. Lock for 2 minutes, then idle past the threshold.
- **Expected:**
  - `app.usage` rows per (session, application, hour), split at the hour;
  - `foreground_seconds` within one sample interval of a stopwatch;
  - locked and idle time are excluded;
  - `process_name` is lower-case;
  - `executable_path` is null (default);
  - no window titles anywhere.

### 7. USB attribution
- **Action:** plug the spare drive in and remove it four times:
  - (a) at the unlocked console;
  - (b) while the console is locked;
  - (c) from an RDP-only session, with no one at the console;
  - (d) with the console user in `excluded_users`.
- **Expected** in `usb_device_events.user_attribution`:
  - (a) `console_session` with the user, and in UEBA `identity_source = inferred` plus the quality flag `identity_inferred`;
  - (b) `console_locked`, no user;
  - (c) `no_console_user`: **never** the RDP user;
  - (d) `unavailable`.

### 8. Browser attribution
- **Action:** as `uatest2`, upload the synthetic test file on a test site and open a known-phishing test URL. Repeat as `uatest1` in a second session at the same time.
- **Expected:**
  - each event has `user_attribution = process_token` and that session's user;
  - an event whose process owner cannot be read stays `unresolved`;
  - an event is never given to the most recently active user.

### 9. Upload, ingestion, UEBA, dashboard
- **Action:** run the UEBA sync (scheduler), then open the UEBA tab as `admin`, as `auditor` and as `read_only`.
- **Expected:**
  - the agent log shows uploads every ~30 s in batches of ≤ 200, and the queue file shrinks;
  - `ueba_events` has rows from source `user_activity_events` (logon/unlock/reconnect → `authentication_activity`; logoff/lock/disconnect/observed → `session_activity`; `app.usage` → `application_usage`) and from `usb_device_events` (`device_activity`);
  - re-running the sync adds no duplicates (`source_event_id` unique);
  - the timeline badges match: confirmed for SCM/helper, inferred for observed sessions and USB, device-level for events with no user;
  - `read_only` has no tab and `GET /api/ueba/sessions` returns 403.

```sql
select source, activity_category, identity_source, count(*), count(distinct source_event_id)
from ueba_events where device_id = :ep group by 1,2,3;
```

## Security and privacy checks (Phase 4)

| Check | How |
|---|---|
| No keystrokes, pointer data, titles or content | `select distinct jsonb_object_keys(to_jsonb(e)) from user_activity_events e;` gives only the 0058 columns. Search the queue file (decrypt as SYSTEM) and `agent.log` for a test word typed during test 6: it must not be there. |
| Locked / disconnected time excluded | Test 6 lock span vs `foreground_seconds`; test 3 RDP disconnect span |
| Service accounts excluded | No `user_activity_events` row with S-1-5-18/19/20, `DWM-*` or `UMFD-*`; `ueba_events.user_id` never those |
| USB never given to remote users | Test 7 (c) |
| Ambiguous browser owner stays unresolved | Test 8 |
| `read_only` blocked | Test 9; also `select` on `user_activity_events` with a read_only JWT returns 0 rows (RLS) |
| Policy off means nothing collected | Test 1 disabled window; helper not started (no `user_activity` messages in the log) |

## UEBA validation (Phase 5)

Session, USB and application events reaching UEBA, no duplicate counting, and correct
timeline labels are all covered by test 9.

A real baseline needs the minimum days of history set in `ueba-baselines.md`. **Do not
backfill fake history to claim a baseline test.** If baseline, anomaly or alert behaviour
must be shown sooner, use a separate, clearly named synthetic database (for example
`ueba_synthetic_<date>`) with fixtures labelled synthetic, and record the result as
"synthetic", not PASS. To check that existing risk and anomaly behaviour still works,
run the UEBA job on the test DB before and after enabling the policy and compare
`ueba_user_risk_scores` per user.

## Performance (Phase 6)

Measure on the test machine, 30 minutes with the policy on vs. 30 minutes with it off:

```powershell
$p = Get-Process -Id (Get-CimInstance Win32_Service -Filter "Name='EndpointDLPAgent'").ProcessId
1..60 | % { $s = $p.TotalProcessorTime; Start-Sleep 30; $p.Refresh()
  "{0:o},{1:N2},{2:N0}" -f (Get-Date), (($p.TotalProcessorTime-$s).TotalSeconds/30/[Environment]::ProcessorCount*100), ($p.WorkingSet64/1MB) }
Get-Process EndpointDlp.Agent* | Select Name, Id, SessionId, CPU, WS   # helper processes too
(Get-Item C:\ProgramData\EndpointDLP\user-activity-events-queue.jsonl).Length
```

```sql
select date_trunc('hour', received_at), event_type, count(*) from user_activity_events
where endpoint_id = :ep group by 1,2 order by 1;
```

Record:
- agent and helper CPU % and working set, with the policy on and off;
- the largest queue file size, and how fast it drains when the manager is stopped for 10 minutes and then restarted;
- the upload interval seen;
- rows per hour per endpoint.

Expected volume: a few session rows a day, plus about one `app.usage` row per application
per hour, plus idle transitions.

## Defects found

| Id | Severity | Status | Summary |
|---|---|---|---|
| D1 | High (functional; fails safe for privacy) | **Fixed in the working tree (uncommitted), re-validated live** | `IsLocked` read WTSINFOEX SessionFlags at offset 12 instead of 16, so every active session read as locked. Fix: `ParseLockFlag` at offset 16, plus 3 unit tests. |
| D2 | Low (test gap) | **Fixed** | Unit tests now pin the real WTSINFOEX layout recorded on this machine. |
| N1 | Note | Documented only | `user_sessions.first_seen_at` can be the last-input time of an idle event dated before monitoring began (T4 note). |
| N2 | Note | Harness only | The harness labels session changes `source = scm`, as the agent does, although in the harness they came from `WTSRegisterSessionNotification`. |

## Readiness (2026-12-13)

| Area | Status |
|---|---|
| Automated implementation | Complete: agent **1537/1537**, manager suites pass |
| Real Windows API validation | **Largely done on this machine:** session enumeration and lock flag (D1 fixed), session SID as SYSTEM, idle time, foreground process and publisher, app-time totals, the lock notification and locked-time exclusion, process-token attribution as the user and as SYSTEM, the DPAPI queue. **Not done:** unlock capture, logon/logoff, RDP, the hour-boundary split, physical USB. |
| Real agent-service integration | **Not done.** The installed agent is an older build and was not replaced. The SCM callback, the named-pipe helper and the uploader are untested. |
| Database integration | Route, trigger, UEBA sync (including `application_usage` and `session_activity`) and RLS on PGlite with 0058: **pass**. Real PostgreSQL / Supabase: not done. |
| Local commit | Reasonable now: D1 is fixed and the remaining gaps are documented |
| Controlled deployment | **Not ready**: the service-level tests (logon/logoff, RDP, missed sessions, physical USB, uploader to a manager) need a test machine; 0058 is not on hosted |
