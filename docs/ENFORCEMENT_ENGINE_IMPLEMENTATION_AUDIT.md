# Enforcement Engine — Implementation Audit

Status as of 2026-12-15, before and after the Central Enforcement Engine work
(Section 20). The audit was done first; working mechanisms were wrapped, not
rebuilt.

Legend — **Centralized**: the action now runs through (or is recorded by) the
agent's `EnforcementEngine`. **Real Windows tested**: exercised against real
Windows APIs on a real machine (not mocked). "Unit (real API)" means an
automated test that calls the real Windows API on harmless temp objects.

## Capability audit

| Capability | Existing implementation (before) | Centralized? | Real Windows tested? | Missing work |
|---|---|---|---|---|
| Block (USB device) | `UsbDeviceMonitor.Enforce` → SetupAPI disable via `IUsbDeviceSource`, read-back status | Yes — `DeviceNodeAdapter("usb-device-node")` | Earlier module tests only; per-device disable not live-verified (needs elevated agent + spare drive) | Live verification |
| Block (USB storage, legacy) | `PolicyWorker` `block_usb_storage` → `WindowsUsbStorageEnforcer` (driver-wide `USBSTOR` start type) | **No** | Earlier rounds | Wrap as an adapter (driver-wide target type); left as-is to avoid touching a working preventive path |
| Block (Bluetooth) | `BluetoothDeviceMonitor.Enforce` → remove pairing / disable node, post-pairing only | Yes — `bluetooth-device-node`, `bluetooth-pairing` adapters | No (test plan in `BLUETOOTH_REAL_DEVICE_TEST_PLAN.md`) | Pre-pairing prevention is impossible from user-mode; documented |
| Block (print) | `PrintJobProcessor.Enforce` (pause, inspect, delete job) | Yes — `PrintJobAdapter`; the outcome maps to verified / unverified / partial / failed | Spool inspection not live-verified | Live verification |
| Block (browser upload) | Browser extension withholds the upload; agent tracker records outcome | Recorded — `RecordModuleOutcome` (origin `module_reported`) | Edge/Chromium e2e 21/21 earlier; dialog path unverified | Execution stays in the extension (by design) |
| Block (clipboard paste) | Session helper intercepts paste; `ClipboardScanHandler` | Recorded (module_reported): `paste_suppressed` (unverified), `paste_not_intercepted` (failed) | Earlier unit tests only | — |
| Block (screenshot) | Helper suppresses PrintScreen / clears clipboard image | Recorded (module_reported) | Live VM tests pending | — |
| Block (file copy, legacy) | `PolicyWorker` `block_file_copy` → reactive delete after copy (not prevention) | **No** | Earlier rounds | It is reactive deletion, not blocking; quarantine is the honest replacement. Not migrated |
| Allow | Implicit (no action) | Yes — `AllowAdapter` records `allowed`, attempted = false | n/a | — |
| Warn user | Only the browser extension warned the user | Yes — `UserNotificationService` + adapter (helper-rendered dialog) | Unit only; real dialog not shown on this machine (no disruptive UI tests) | Live session test |
| Notify user | None | Yes (same service), remote `notify_user` | Unit only | Live session test |
| Quarantine file | **None** | Yes — `FileQuarantineService` + adapter, remote `quarantine_file` / `restore_quarantined_file` | Unit (real API) on temp files: handle-based copy, delete-on-close, ACL, reparse refusal | Live end-to-end via the agent service |
| Kill process | **None** | Yes — `ProcessEnforcementService` + adapter, remote `kill_process` | Unit (real API): terminates a copied `PING.EXE` in temp; identity mismatch / protection checks | Live end-to-end via the agent service |
| Disable device | USB + Bluetooth, separate code paths | Yes — shared `DeviceNodeAdapter`; remote `disable_device` (USB only) | See USB / Bluetooth rows | Remote Bluetooth control intentionally not offered |
| Remote command | `restart_agent`, `refresh_policy`, `collect_logs`, `force_scan`, … (admin tasks) | Enforcement commands go through the engine; admin commands unchanged | Mocked HTTP manager + PGlite | Live end-to-end |
| Command queue | `remote_commands` + agent poll | Extended (expiry, integrity, idempotency, lifecycle guard) | PGlite | Apply 0061 on hosted |
| Command acknowledgement | `pending → acknowledged → completed/failed`, any jump allowed | Guarded lifecycle (trigger) + structured result | PGlite | — |
| Result logging | Per-module tables only (`usb_device_events.enforcement_status`, print outcome, …) | `enforcement_results` (immutable) + agent queue/uploader | PGlite | Apply 0061 on hosted |
| Endpoint isolation | **None** | **Not implemented** — design only (`ENDPOINT_ISOLATION_DESIGN.md`) | — | Safe test environment required |

### Findings during the audit

1. Remote command creation was not audited anywhere. Now every creation and
   status change is written to `remote_command_events` by a trigger.
2. The ack route accepted any status jump (e.g. `completed → pending`). Now a
   database trigger enforces the lifecycle.
3. `collect_logs` reports success but uploads nothing (pre-existing; not
   changed, listed in the checklist).
4. Network monitoring and PII discovery are monitoring-only: they have no
   enforcement actions to migrate.
5. The webcam privacy enforcement (`WebcamPrivacy/`) is a separate solution
   not hosted by the agent service; not migrated.

## Module migration matrix

| Module | Actions | Path after migration | Result origin | Behaviour change |
|---|---|---|---|---|
| USB devices | disable_device / enable_device (restore) | `UsbDeviceMonitor` → engine → `DeviceNodeAdapter` | local_policy / agent_lifecycle | None (179/179 module tests unchanged) |
| USB storage (legacy driver-wide) | block | `PolicyWorker` direct | — | Not migrated |
| Bluetooth | remove_pairing, disable_device, enable_device | `BluetoothDeviceMonitor` → engine | local_policy / agent_lifecycle | None |
| Print | block (delete job) | `PrintJobProcessor.EnforceThroughEngine` → `PrintJobAdapter` | local_policy | If the adapter returns no print result, the job is released and Failed is reported (never a silent block) |
| Browser upload | block, warn_user | extension executes; tracker records | module_reported | None |
| Clipboard | block (paste) | helper executes; handler records | module_reported | None |
| Screenshot | block (shortcut, clipboard image) | helper executes; service records | module_reported | None |
| File monitoring | block_file_copy (reactive) | `PolicyWorker` direct | — | Not migrated (see finding) |
| PII discovery | none (monitoring) | — | — | Remote `quarantine_file` is the enforcement for discovered files |
| Network | none (monitoring) | — | — | Isolation not implemented |
| Remote commands (enforcement) | quarantine, restore, kill, disable/enable USB, notify | `RemoteCommandWorker` → verify → engine | remote_command | New |
