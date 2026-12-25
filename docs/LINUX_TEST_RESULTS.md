# Linux test results

Run on 2026-12-22/23 on top of commit `37c5d23` with uncommitted changes.

**Where:** Ubuntu 22.04.5 (systemd 249) in a throwaway WSL2 distribution, x86_64, kernel 6.18 (Microsoft build); and
Ubuntu 24.04 (systemd 255) as a booted systemd container on the same kernel. No bare-metal Linux machine, no desktop
session, no Bluetooth adapter, no camera and no physical USB device was used. The database was PostgreSQL 17 with
PostgREST and a stand-in for Supabase sign-in, not hosted Supabase.

## Automated

| Suite | Where | Result |
|---|---|---|
| Linux agent (`agent-linux.Tests`) | Ubuntu 22.04 | 71 of 71 |
| Windows agent (`EndpointDlp.Agent.Tests`) | Windows 10 | 1,706 of 1,706 |
| Manager, all tests | Ubuntu 22.04, Node 24 | 1,765 of 1,766 |
| of which new: `linuxEndpoints.test.js` | Ubuntu and Windows | 9 of 9 |
| Console production build | Windows | passed |

The failing manager test is `enforcementEngine.test.js`, "result ingest". It uses a fixed date that left the summary's
time window on 2026-12-22, and is not related to Linux. It was left as it is.

## Agent, live

| Check | Result |
|---|---|
| Install, register, heartbeat; start after reboot (24.04 container) | Passed |
| Runs as `aegis-dlp`; other users cannot read the key or data | Passed |
| `install.sh` refuses plain HTTP; enrollment code erased after use | Passed |
| File create, modify, rename, delete by two SSH users, attributed per user | Passed |
| PII in a file: finding, incident, alert, masked value only | Passed |
| Logon and logoff over SSH | Passed |
| Network connection with process and user | Passed |
| USB connect and remove, **emulated stick** (USB/IP `vhci_hcd`) | Passed |
| USB block by policy: one block, stays blocked over an agent restart, released with the policy | Passed |
| USB disable and enable by command | Passed |
| `kill_process`: a user's process ends; an nginx process is refused | Passed |
| `force_scan`, `refresh_policy` | Passed |
| `lock_workstation`, `shutdown_endpoint` | Answered as not supported |
| Phishing e-mail file: detection, upload, incident | Passed |
| Manager unreachable: events queued encrypted, delivered afterwards | Passed |
| Agent killed with SIGKILL: restarted by systemd | Passed |
| Key rotation; upgrade keeps identity; remove; purge leaves nothing | Passed |
| Memory | about 87 MB resident |

## Defects found by live testing and fixed

- **USB blocking switched a device off and on repeatedly.** sysfs states a wrong size for `descriptors`, so reading it
  failed and a blocked stick lost its class. Unit tests with ordinary files did not show it.
- **E-mail phishing could not work on Linux.** The analyser had no threat feeds and crashed, and nothing uploaded detections.
  `LinuxPhishingWorker` now does both, with a test over the whole path.
- The e-mail folder did not exist until a policy was switched on.

## Manager on Ubuntu 22.04

Installed with `install-manager.sh`, running as `aegis-manager` under systemd behind Nginx with TLS; `/health`, restart
and all migrations including 0091 (PostgreSQL 17; 0033 needs version 15 or newer) passed. Supabase Realtime was not
part of the stand-in, so live alert pushes were not checked on Linux.

## Not tested

- Physical USB devices, automatic mounting, USB hubs with several devices
- Bluetooth with a real adapter: only recorded BlueZ answers
- Desktop sessions (GNOME, KDE, Wayland, X11), lock and unlock, several graphical seats
- Real `cifs` or `nfs` shares
- A physical machine, Ubuntu's own kernels, Secure Boot, ARM64, other distributions
- The manager on Ubuntu 24.04, and against hosted Supabase
- Long runs and many thousands of folders

## Known issue on both platforms

The URLhaus list the agents download without a key (`urlhaus.abuse.ch/downloads/text_online/`) now answers *410 Gone*.
PhishTank still loads (40,248 URLs). Another list can be set with `Agent:PhishingBlocklistFeedUrl`.
