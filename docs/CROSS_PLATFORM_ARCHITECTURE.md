# Cross-platform architecture

One manager, one database and one console serve Windows and Linux endpoints. There is one agent API and one
event contract.

```
 Windows agent (agent/)            Linux agent (agent-linux/)
   Windows adapters                  Platform/: inotify, /proc, sysfs, BlueZ, logind, AES-GCM
            \                         /
             shared source: agent/Services, Models, Security, Worker, PolicyWorker
                          |
                 HTTPS  /api/agents/*
                          |
              manager (Node.js, Windows or Linux)  --  PostgreSQL / Supabase  --  console
```

## Agent

`agent-linux/EndpointDlp.Agent.Linux.csproj` (net8.0, linux-x64) compiles the shared files from `agent/` by link,
leaves out the ones that drive the Windows desktop, and defines `AEGIS_LINUX`. The Windows project does not
refer to it and builds as before.

| Interface | Windows | Linux |
|---|---|---|
| `IFileActivityPlatform` (new, optional) | not registered: built-in `FileSystemWatcher` code | `LinuxFileActivityPlatform`, `InotifyWatcher` |
| `INetworkConnectionSource` | IP Helper | `LinuxConnectionTable` |
| `INetworkEtwSource` | ETW | `UnsupportedNetworkEventSource` |
| `IProcessInfoResolver` | Win32 | `LinuxProcessInfoResolver` |
| `IUsbDeviceSource` | Configuration Manager | `LinuxUsbDeviceSource` |
| `IBluetoothDeviceSource` | device tree + API | `BlueZDeviceSource` |
| `IWindowsUserSessions` | WTS | `LinuxUserSessions` (logind) |
| `IEncryptionService` | DPAPI | `LinuxAesGcmEncryptionService` |
| `IEndpointPlatform` (new) | `WindowsEndpointPlatform` | `LinuxPlatform` |
| `IPolicyCapabilities` (new, optional) | not registered | `LinuxPlatform` |

Changes in shared files are optional parameters that default to the previous behaviour, `#if` guards around
Windows-only types, and `OperatingSystem.IsWindows()` around the tamper restart.

USB devices are described to the shared classifier in the id format it already reads
(`USB\VID_0781&PID_5581\serial`), so rules and serial hashes match the same stick on both platforms.
Linux users are named `HOST\user`, like Windows local accounts: `alice` on two machines is two people.

## What an endpoint reports

Register and heartbeat carry these optional fields. Older Windows agents send none and keep working.

| Field | Example |
|---|---|
| `platform` | `windows`, `linux` |
| `os_name`, `os_version` | `Ubuntu 22.04.5 LTS` |
| `architecture` | `x64` |
| `kernel_version` | `6.8.0-45-generic` |
| `capabilities` | `{"usb": {"monitoring": "supported", "enforcement": "not_configured", "detail": "..."}}` |

Capability values: `supported`, `partial`, `unsupported`, `not_configured`, `error`. The manager drops invalid
entries; the console draws only `supported` in green.

## Policies a platform cannot carry out

The policy engine, ids, versions, hashes and precedence are the same. Before applying a set, the Linux agent
removes the enabled policies it cannot carry out, logs each one, and sends them in the acknowledgement:

```json
{"policy_ids": ["..."], "resolved_hash": "...", "unsupported_policies": [{"policy_id": "...", "type": "monitor_clipboard", "reason": "..."}]}
```

They are never acknowledged as applied. The policy page shows *Unsupported on this platform* for that endpoint,
the endpoint list shows *Partly unsupported*, and the endpoint's details list each policy with its reason.

## Database (migration 0091)

Additive: six nullable columns on `endpoints` with one check and one index, and three existing checks that also
accept `linux_sysfs`, `bluez_dbus`, `logind` and `logind_reconcile`. RLS, roles and MFA rules are untouched.
Without 0091 the manager still accepts registrations and heartbeats and skips the platform details, but it
cannot store Linux USB, Bluetooth and session events. **It has not been applied to the hosted database.**
