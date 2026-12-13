# User Activity Monitoring (Section 15) and its UEBA integration (Section 16)

Policy type `monitor_user_activity` (migration `0058_user_activity_monitoring.sql`).
Status of every requirement: [`UEBA_COMPLETION_CHECKLIST.md`](UEBA_COMPLETION_CHECKLIST.md#sections-15-and-16-user-activity-monitoring-and-ueba-lite-completion).

## What is collected

| Data | Source on the endpoint | Confidence |
|---|---|---|
| Logon, logoff, lock, unlock, disconnect, reconnect | Service Control Manager session notifications (`SERVICE_CONTROL_SESSIONCHANGE`) to the agent service | confirmed |
| Session already open when tracking started | WTS session list (`WTSEnumerateSessions`) | inferred (`session.observed`; start time unknown) |
| Session that ended without a logoff report | WTS session list + persisted agent state + boot time | inferred (`session.end_unobserved`; **no end time**) |
| Idle / active transitions | Per-session helper: `GetLastInputInfo` (time of last input only) | confirmed |
| Foreground application time | Per-session helper: foreground window's process id; name/publisher resolved by the service | confirmed |
| USB device user | Active, **unlocked, console** session's user when the device connected/was removed | inferred |
| Browser upload / phishing-URL user | Account of the browser **process token** | confirmed (`process_token`) or `unresolved` |

The user of a session comes from the session's own token (`WTSQueryUserToken` → SID,
`user_resolution = session_token`), else from `WTSQuerySessionInformation`
(`session_query`, name only). System, LOCAL/NETWORK SERVICE, DWM-n and UMFD-n
accounts are never treated as people.

**Never collected:** keystrokes, typed text, pointer positions, window titles,
screenshots, clipboard or document contents, URLs or query strings, passwords or
other secrets. Executable paths only when `record_executable_path` is on (off by
default: a path can contain a user name). The manager refuses unknown event fields.

**Never guessed:** an event is not assigned to "the last active user". A session
start is only a time when the logon was seen; a session end only when Windows reported
the logoff. Otherwise the field is null and the UI says "unknown".

## Configuration (`user_activity_config`, all optional)

| Key | Default | Range |
|---|---|---|
| `track_sessions` | true | |
| `track_idle` | true | |
| `track_applications` | true | |
| `record_executable_path` | false | |
| `record_publisher` | true | |
| `idle_threshold_seconds` | 300 | 60–7200 |
| `sample_interval_seconds` | 15 | 5–300 |
| `excluded_users` | [] | ≤ 100 `DOMAIN\user` names; nothing is recorded for them (USB/browser attribution becomes `unavailable`/`unresolved`) |

Idle/application sensing runs in the existing per-session helper process. With
`track_idle` and `track_applications` both off, this policy never starts a helper.

Manager environment (`manager/server/.env.example`):

- `USER_ACTIVITY_RETENTION_DAYS` (default 90, 7–3650) and
  `USER_ACTIVITY_PRUNE_INTERVAL_SECONDS` (default 3600): hourly prune of
  `user_activity_events` and `user_sessions`.
- `UEBA_PERSISTENCE_WINDOW_SECONDS`: when **unset**, the daily detection job now uses
  604800 (7 days) and logs a note (before, it refused to start with the 86400 library
  default, so daily persistence never ran). **Effect:** an activity type becomes a
  persistent anomaly after 3 anomalous days within 7, and such an episode counts toward
  the risk score for 7 days. An explicitly configured window that is too short still
  makes the job refuse to start. No other threshold changed.

## Data flow

```
SCM / WTS / helper ──► agent UserActivityMonitor ──► encrypted queue (user-activity-events-queue.jsonl, ≤ 20 000)
   ──► POST /api/agents/user-activity-events ──► user_activity_events ──trigger──► user_sessions
   ──► ueba_source_batch / sync ──► ueba_events ──► baselines, daily observation, anomalies, risk, alerts
```

- `app.usage` is one event per (session, application, clock hour): foreground seconds
  and activations. Time is counted only while the session is unlocked, connected and not
  idle, and at most ~2 minutes past the helper's last report (a sleeping or hung helper
  never becomes usage).
- `activity.idle` / `activity.active` stay in `user_activity_events` / `user_sessions`
  (`idle_seconds`) and are **not** sent to `ueba_events` (they would inflate counts).
- UEBA categories: logon/unlock/reconnect → `authentication_activity`;
  logoff/lock/disconnect/observed/unobserved end → `session_activity`;
  `app.usage` → `application_usage` (`app:<exe>` baselines);
  USB connect/remove → `device_activity` (`identity_source = inferred`,
  quality flag `identity_inferred`). Browser and phishing events carry a user only
  for `process_token`.
- A refused event (HTTP 400) is isolated by re-sending the batch one event at a time;
  only the invalid one is dropped, and it is logged.

## Access

- `user_activity_events`, `user_sessions`, `ueba_events` and every UEBA API: admin,
  auditor, super_admin (RLS + `requireRole`); `read_only` gets 403 and does not see the
  UEBA tab. Alert actions: admin and super_admin.
- `GET /api/ueba/sessions` (from/to ≤ 90 days, `user_id`, `device_id`, `limit` ≤ 200,
  keyset `cursor`).
- The attribution columns added to `usb_device_events`, `browser_upload_events` and
  `phishing_url_events` follow those tables' existing read rule (any signed-in role),
  as `file_events.user_name` and `clipboard_events.user_name` already do.

## Deployment order

1. Apply `0058_user_activity_monitoring.sql` (owner, hosted Supabase; **not done**).
2. Deploy the manager.
3. Deploy agents.
4. Create a `monitor_user_activity` policy (nothing is collected before that).

Older agents never call the new endpoint and send no attribution fields. New agents
send attribution fields and user-activity events only while a `monitor_user_activity`
policy is in effect, and that policy type cannot be created before 0058 (the
`policies.type` check constraint), so new agents are safe against an older manager
until step 4.

After step 2 the sync creates state for the two new sources with `enabled_at` = the
deploy time; days more than 30 days before that are reported as `before_sync_coverage`
if re-scored. Enabling the policy raises `overall_activity` counts (new categories);
aggregate families are already down-weighted in the risk score, but baselines will
take their normal warm-up to absorb the new volume.

## Known limitations

- **Defect D1 (found and fixed 2026-12-13, uncommitted):** the session lock flag was read
  from the wrong `WTSINFOEX` offset (12 instead of 16), so active sessions read as locked.
  It is now parsed by `WindowsUserSessions.ParseLockFlag`, with unit tests pinned to the real
  layout, and re-validated on live Windows. See
  [`USER_ACTIVITY_VALIDATION.md`](USER_ACTIVITY_VALIDATION.md#defect-d1-the-lock-state-is-read-from-the-wrong-offset-real-windows-only).

- **Failed logons: not collected** (needs Security-log auditing of event 4625).
- **Customer-profile baseline: blocked.** No source produces customer-profile access
  events; `customerProfile.js` defines the contract and ingest.
- Session duration and active/idle minutes are stored per session but are **not**
  baselined: the UEBA engine baselines counts, not sums.
- USB attribution is an inference (who was at the unlocked console), not proof of who
  plugged the device in. Remote (RDP) users are never attributed USB devices.
- Application time depends on the per-session helper running in that session. Elevated
  or secure-desktop windows (UAC prompts) may not be visible to it.
- If the policy is switched off and on again, open sessions are re-observed with new
  keys; the previous rows are closed as `superseded` without an end time.

## Verification status

Automated (mocks / PGlite only):

- Agent: `EndpointDlp.Agent.Tests/UserActivityTests.cs` (26 tests) plus the full agent
  suite (1534/1534).
- Manager: `userActivitySchema`, `userActivityUeba`, `userSessionsRoute`, `uebaView`
  and every UEBA suite (all pass).

**Not verified on a real Windows session.** No real logon, logoff, lock, RDP
disconnect, sleep/resume, idle detection, foreground tracking or USB plug was exercised;
every Windows source is mocked in the tests. Still required on a test machine (not the
primary workstation):

1. Install the agent with a `monitor_user_activity` policy; log on, lock, unlock, log off.
2. RDP in, disconnect, reconnect; fast user switching with two accounts.
3. Leave the session idle past the threshold; resume.
4. Use two applications for a few minutes each across an hour boundary; check `app.usage`.
5. Sleep/resume and a reboot with a user logged on (expect `end_unobserved`, `system_restart`).
6. Stop the agent service while logged on, log off, start it (expect `agent_restart`).
7. Plug and remove a USB drive while unlocked, while locked, and from an RDP session.
8. Upload a file in a browser and open a test phishing URL; check the user attribution.
9. Confirm the UEBA tab is hidden and the API returns 403 for a `read_only` user.

Detailed procedures, evidence queries and the results table:
[`USER_ACTIVITY_VALIDATION.md`](USER_ACTIVITY_VALIDATION.md) (as of 2026-12-13: partial
harness + PGlite validation on the dev workstation; defect D1 open).
