# Process Enforcement

`agent/Services/Enforcement/ProcessEnforcementService.cs` — terminate one
process identified by PID **and** identity.

## Target

`ProcessTarget(pid, ExecutablePath, StartTime?)`. A full executable path is
required (`ambiguous_target` otherwise); the start time is optional and, when
given, must match within ±1 s.

## Protection (`rejected`)

| Code | Rule |
|---|---|
| `protected_system_process` | PID 0 or 4 |
| `protected_agent_process` | the agent's own process or anything in the agent directory |
| `protected_critical_process` | `IsProcessCritical` |
| `protected_service_process` | runs in session 0 (services) |
| `protected_location` | image under the Windows directory or Windows Defender directories |

## Procedure

1. `OpenProcess(QUERY_LIMITED_INFORMATION | TERMINATE | SYNCHRONIZE)`:
   errors → `process_not_found`, `protected_by_windows`, `access_denied`,
   `open_failed`.
2. Read identity **from the same handle** (`QueryFullProcessImageName`,
   `GetProcessTimes`). A mismatch → `identity_mismatch`. Because the handle
   pins the process object, a PID reused after the check cannot be hit.
3. Already exited → `already_exited` (no action).
4. Dry run stops here.
5. `TerminateProcess`, then wait up to 5 s on the handle: `terminated`
   (verified) or `terminate_unconfirmed`.

## Tests

Real API, harmless target: `PING.EXE` is copied into a temp directory as
`aegis-test-target.exe`, started, and terminated. The real System32 binary is
only checked against the protected-location rule — never killed. Tests cover
identity mismatch, wrong start time, exited process, protected PIDs and the
agent's own process.
