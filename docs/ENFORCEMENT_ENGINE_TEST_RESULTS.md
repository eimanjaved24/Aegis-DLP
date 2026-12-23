# Enforcement Engine — Test Results (2026-12-15)

All runs on the development workstation, serially. **No test ran the
installed agent service, showed UI, isolated the machine, changed firewall
rules, quarantined a real user file or killed a real system / agent process.**

## Totals

| Suite | Command | Result |
|---|---|---|
| Agent (xUnit, full) | `dotnet test EndpointDlp.Agent.Tests` | **1636 / 1636 passed** (1556 before this work + 80 new) |
| Manager (node:test, full, PGlite) | `node --test --test-concurrency=1 "test/**/*.test.js"` | **1673 / 1673 passed** (incl. 20 new) |
| Console | `oxlint` on changed files; `vite build` | 0 lint findings; build succeeds |

## New tests by kind

| Area | Tests | Kind |
|---|---|---|
| Engine validation, idempotency, timeout, exceptions, normalisation, sinks, module outcomes | `EnforcementEngineTests` | Unit, fakes |
| Device / print adapters (confirmed vs unconfirmed, already-printed job = partial) | in `EnforcementEngineTests` | Unit, fakes |
| User notifications (session targeting, locked, none, dedupe, rate limit, no reply, failure ≠ shown, protocol) | `UserNotificationServiceTests` | Unit, fake presenter — **no real dialog** |
| File quarantine (quarantine/restore, no overwrite, locked, access denied, invalid / traversal / ADS / UNC, protected locations, junction, dry run, recovery, ACL) | `FileQuarantineTests` | **Real Windows APIs** on temp files |
| Process termination (identity, PID reuse, start time, exited, agent / Windows / system PIDs protected, dry run) | `ProcessEnforcementTests` | **Real Windows APIs**; target is a temp copy of PING.EXE |
| Remote commands (shared HMAC vector, lifecycle acks, tampering, wrong token, endpoint mismatch, expiry, replay across restart, adapter failure, unsupported, ambiguous kill, Bluetooth refused, enable only if remote-disabled, legacy JSON) | `RemoteEnforcementTests` | Unit with a fake HTTP manager |
| Browser upload outcome mapping | `ModuleReportedEnforcementTests` | Unit |
| Existing USB / Bluetooth / Print / PolicyEvaluation after migration | 179 existing | Unchanged — all pass |
| Manager: shared HMAC vector, validation, 0061 immutability / lifecycle / history / grants, full API flow (roles, MFA, confirmation, lifecycle, idempotency, expiry, cancel, ingest, console reads, legacy agents) | `enforcementEngine.test.js` (20) | PGlite (real PostgreSQL SQL and triggers) + real Express routes |

## Mocked vs real

- **Real Windows API**: quarantine and process termination unit tests.
- **Mocked**: notifications (presenter), device nodes (`IUsbDeviceSource`),
  manager HTTP in agent tests, Supabase (PGlite stand-in) in manager tests.
- **Not run**: the agent service end to end, DI graph at runtime (the agent
  must not be started on this machine), real dialogs, real USB / Bluetooth
  hardware, hosted Supabase.

## Failures during development (fixed)

- `ResultListSink` name clash with an existing test helper.
- UNC path code is `path_not_local` (test expectation corrected).
- Deny-Delete ACE ineffective against FILE_DELETE_CHILD → deny ReadData.
- FileStream over the raw handle closed it before delete-on-close →
  `RandomAccess.Read`.
- `Enforcement` property shadowed the namespace → renamed `EnforcementEngine`.
- DI cycle engine → notifications → supervisor → screenshot → engine →
  lazy supervisor lookup.
- 0061 initially left REFERENCES / TRIGGER granted to `authenticated` →
  revoke all, grant SELECT.
- A run without the test glob picked up `scripts/test-round3.js` (a manual
  script needing a live admin JWT); the project glob excludes it.
