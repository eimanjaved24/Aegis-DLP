# Verification Report -- Round 2: Remote Administration Actions + Agent Health Monitoring

**Branch:** `feature/remote-actions`
**Migration:** `manager/supabase/migrations/0015_agent_health_and_commands.sql`
**Scope:** endpoint_health table + heartbeat health reporting, remote_commands table + admin-issued single-endpoint remote actions, agent-side command execution, and console frontend (action menu, confirmations, live status/health display).

This report distinguishes what was verified via code/log inspection from what was verified live, end-to-end, on a running system -- per the same "don't overclaim" discipline the rest of this project's documentation follows (see the root README's "Verifying it's working" sections).

---

## 1. Migration

**Status: Applied and confirmed.**

`0015_agent_health_and_commands.sql` run against the Supabase project. Both tables (`endpoint_health`, `remote_commands`) confirmed present with RLS enabled, read policies matching the existing `session_meets_role_requirements()` pattern used elsewhere in this schema, and both added to `supabase_realtime` publication. Confirmed via the console successfully reading/subscribing to both tables with no RLS or "table not found" errors.

## 2. Backend routes

**Status: Confirmed working.**

Verified via live server logs during testing (not just code review):

| Route | Verified |
|---|---|
| `GET /api/agents/commands` | Agent-facing poll, confirmed returning pending commands (`200`, e.g. `GET /api/agents/commands 200 ... - 15`/`285` across multiple test runs) |
| `POST /api/agents/commands/:id/ack` | Confirmed both `acknowledged` and `completed`/`failed` transitions written (`200` responses, distinct body sizes per status) |
| `POST /api/endpoints/:id/commands` | Confirmed creating a `pending` row (`201`) for every command type tested below |
| `POST /api/agents/heartbeat` | Confirmed carrying and persisting `cpu_usage_percent`/`ram_usage_percent`/`disk_usage_percent`/`uptime_seconds` into `endpoint_health` (visible live in the Health column) |

No route-level errors observed across the full testing pass.

## 3. Agent: command execution mechanism

**Status: Mechanism proven end-to-end; all 7 command types exercised live.**

The poll -> ack(acknowledged) -> execute -> ack(completed/failed) round-trip was confirmed working for every command type via live agent logs and manager server logs together (not agent logs alone), on a real VM.

### Per-command results

| Command | Result | Notes |
|---|---|---|
| `force_scan` | ✅ Completed | Placeholder as designed -- agent logs and reports success with no actual scan performed, exactly per spec. |
| `collect_logs` | ✅ Completed | Zipped a real log file (16,357 bytes, 1,427 lines in initial test run); result string reported an accurate summary, not a fake success. |
| `lock_workstation` | ✅ Completed | Endpoint screen locked, prompting sign-in, confirmed visually on the VM console. |
| `refresh_policy` | ✅ Completed | Forced policy fetch/apply/ack path exercised successfully. |
| `restart_endpoint` | ✅ Completed | VM genuinely rebooted; confirmation modal fired before the request was sent; endpoint returned `Online` after reboot. |
| `shutdown_endpoint` | ✅ Completed | VM genuinely shut down; confirmation modal fired before the request was sent; endpoint correctly showed `Offline` afterward. |
| `restart_agent` | ⚠️ Reports "completed" but does not reliably work -- see **Known Issue #1** below. | |

## 4. Frontend: action buttons, confirmations, status display

**Status: Confirmed working end-to-end live**, with one client-side reliability issue found and diagnosed during testing (see Known Issue #2).

What was built and verified:
- **Action menu** (Actions ▾ dropdown per endpoint row) -- all 7 command types present, wired to `issueCommand()`.
- **Confirmations** -- `restart_endpoint` and `shutdown_endpoint` require an explicit native confirm dialog (matching the existing pattern used elsewhere in `EndpointsTable.jsx` for endpoint removal) before the request fires. Confirmed both modals actually blocked/allowed the request as expected during live testing.
- **Live status display** ("Last Command" column) -- backed by a new `useRemoteCommands` realtime hook. Confirmed showing accurate `pending -> acknowledged -> completed`/`failed` transitions with a human-readable result on hover, matching what the backend logs independently confirmed.
- **Live health display** ("Health" column) -- backed by a new `useEndpointHealth` realtime hook. Confirmed showing live CPU/RAM/disk percentages populating from real heartbeat data within one heartbeat interval, with uptime and last-updated time on hover.

## Known Issues

### Issue #1 -- `restart_agent` reports "completed" without the service reliably coming back (real bug, not fixed in this branch)

**Severity: Functional bug in one command type. Does not affect the other 6 command types or the mechanism itself.**

`ExecuteRestartAgent()` (agent-side) stops and restarts its own Windows Service (`EndpointDLPAgent`) from within its own process:

```csharp
_ = Task.Run(() => {
    Thread.Sleep(2000);
    sc.Stop();
    sc.WaitForStatus(ServiceControllerStatus.Stopped, ...);
    sc.Start();
});
return (true, "Service restart initiated.");
```

**Reproduced live on the VM:**
1. First attempt: agent was not installed as a Windows Service at all (running as a plain copied process) -- correctly reported `failed` with an accurate diagnostic message (`Service EndpointDLPAgent was not found on the computer`). This confirms the failure-reporting path is honest and correct.
2. After properly installing the agent as a real Windows Service (`sc.exe create` against a real published `.exe`, confirmed `Get-Service` showed `Running`), `restart_agent` was fired again. Result: manager UI showed `Restart Agent (completed)`, but `Get-Service EndpointDLPAgent` showed `Stopped` and `Get-Process` found no running process. Verified across five separate checks -- consistently `Stopped`, never recovered on its own.
3. Applied Windows Service recovery configuration to rule out an SCM-config-only fix:
   ```
   sc.exe failure EndpointDLPAgent reset= 86400 actions= restart/5000
   sc.exe failureflag EndpointDLPAgent 1
   ```
   Re-tested after each change. Service remained `Stopped` after `restart_agent` regardless.

**Root cause:** the service stopping itself tears down the very process hosting the `Task.Run` responsible for calling `sc.Start()` afterward -- that call likely never executes. This is not something SCM failure-recovery can fix, because a clean/intentional `Stop()` does not trigger Windows' crash-recovery path the way an actual unexpected crash would (confirmed even with `failureflag 1`, which is specifically meant to broaden recovery to non-crash stops).

**Additionally:** the `"completed"` ack is sent unconditionally, immediately, without waiting to see if the background restart even succeeds -- this itself is inconsistent with the "never optimistically report success" discipline documented and followed by every other command/enforcement channel in this codebase.

**Recommended fix (not implemented in this branch):** have the agent launch a detached helper process (e.g. `cmd.exe /c timeout 3 && sc start EndpointDLPAgent`, with no parent-child lifetime tie) before stopping itself, so the restart survives the original process's death. Needs its own implementation and test pass.

**Operational workaround until fixed:** after issuing `restart_agent`, manually verify via `Get-Service EndpointDLPAgent` rather than trusting the console status; if `Stopped`, run `sc.exe start EndpointDLPAgent` manually.

### Issue #2 -- Frontend realtime status can freeze on a backgrounded browser tab (client-side, cosmetic, backend unaffected)

**Severity: UI staleness only. No data loss or backend impact.**

During VM testing, the "Last Command" column stopped updating live partway through the session despite the backend correctly writing every status transition (confirmed via server logs showing successful `201`/`200` responses for every command issued during the affected window). A hard refresh (`Ctrl+Shift+R`) immediately showed the correct, up-to-date data, confirming the underlying data was never wrong -- only the live subscription in the browser tab was.

**Root cause (diagnosed, not yet fixed):** the browser tab was left in the background for an extended period during VM testing (confirmed via a browser console message: `WebSocket connection ... failed: Page entered Back-Forward Cache`), which is consistent with the Supabase Realtime WebSocket connection dropping without reconnecting -- `useRemoteCommands` (and likely `useEndpointHealth`/`useEndpoints` by the same pattern) has no reconnect-on-tab-focus handling.

**Recommended fix (not implemented in this branch):** add a `visibilitychange` listener to re-fetch (`loadInitial()`) when the tab becomes visible again, as a safety net against a silently dead socket, e.g.:
```javascript
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible') loadInitial();
});
```

### Issue #3 -- Unrelated pre-existing bug found incidentally: `file_events` schema cache error (not part of this milestone's scope)

**Severity: Affects file-activity-monitoring (a different, already-shipped milestone), not remote-actions.**

Observed continuously in server logs throughout VM testing:
```
[file-events] batch insert failed: Could not find the table 'public.file_events' in the schema cache
POST /api/agents/file-events 500 ...
```
The agent correctly retries and buffers locally (272 events held throughout the session, consistent with the documented offline-safe queue behavior), so no data was lost -- but the flush never succeeds. Likely a PostgREST schema cache that hasn't been reloaded since a migration/schema change (fix: `NOTIFY pgrst, 'reload schema';` or a Supabase instance restart), not a code defect in this branch. Flagged here because it was observed during this testing pass; recommend whoever owns file-activity-monitoring investigate separately.

## Summary

| Deliverable | Status |
|---|---|
| 1. Migration | ✅ Applied and confirmed |
| 2. Backend routes | ✅ Confirmed working |
| 3. Agent: command execution | ✅ 7/7 command types tested live; 6/7 fully correct, 1 (`restart_agent`) has a documented bug |
| 4. Frontend: action buttons + confirmations + status | ✅ Confirmed working end-to-end live; 1 client-side reliability issue documented |
| 5. README | ✅ Updated with full "Remote administration actions and agent health monitoring" section, including the `restart_agent` limitation |
| 6. This verification report | ✅ |

**Overall assessment:** the remote-actions mechanism (poll -> ack -> execute -> ack) is solid and proven across all 7 command types on a real VM, not just in isolated unit-level testing. Two real issues were found during testing rather than assumed away: one functional bug in `restart_agent`'s self-restart logic, and one cosmetic frontend realtime-reconnection gap. Both are documented above with root cause and a proposed fix, consistent with this project's existing practice of documenting known limitations rather than overclaiming coverage (see, e.g., the root README's treatment of `block_file_copy`, `block_printing`, and browser upload detection).