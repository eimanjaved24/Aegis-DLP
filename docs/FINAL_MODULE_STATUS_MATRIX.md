# Final module status matrix

Status of the **consolidated tree** (`origin/main` `26dae3f` + the uncommitted work here), 2026-12-25.
Files marked † arrive with the merge and are not in the local checkout yet.

**Evidence**

| Code | Meaning |
|---|---|
| LAB | Run today: unmodified manager, PostgreSQL 16, PostgREST, and the **real Linux agent** |
| SIM | Run today: event in the agent's format sent to the same manager over HTTP. Detection itself was **not** exercised |
| WIN | Live on Windows 11 by the team, 23-24 December (`LIVE_TEST_RESULTS.md`†, `performance/`†). Not repeated today |
| PC | Live on this Windows 10 PC, 19-20 December, with an older build |
| UNIT | Automated tests only |

Every event module also has a server route, a table, a page and an automated test. Agent paths are under `agent/Services/`, server paths under `manager/server/src/`.

## Endpoint monitoring

| # | Module | Status | Agent | Table / page | Policy | Evidence | Limits |
|---|---|---|---|---|---|---|---|
| 1 | File activity | COMPLETE | `FileActivityWatcher` | `file_events` / File Activity | always on; `block_file_copy` | LAB, WIN | Copy blocking deletes after the copy |
| 2 | Applications, processes | PARTIAL | `UserActivityMonitor`, `ProcessEnforcementService` | `user_activity_events` | `monitor_user_activity` | PC, LAB (terminate) | Foreground use and termination only. **No process start/stop events reach the manager** |
| 3 | USB | COMPLETE | `UsbDeviceMonitor` | `usb_device_events` / USB Devices | `monitor_`/`block_usb_devices`, `block_usb_storage` | WIN: 5 of 5 blocked; SIM | A drive may mount briefly |
| 4 | Bluetooth | PARTIAL | `BluetoothDeviceMonitor` | `bluetooth_device_events` / Bluetooth Devices | `monitor_`/`block_bluetooth_devices` | PC (discovery), SIM | Acts after pairing; some phones keep a second pairing |
| 5 | Network | PARTIAL | `NetworkMonitor` | `network_events` / Network Monitoring | `monitor_network` | PC, LAB | Detects only. Analytics need 10 days of history |
| 6 | Browser uploads | COMPLETE | `BrowserUploadDetector`, `browser-extension/` | `browser_upload_events` / Browser Activity | `monitor_browser_uploads` | WIN: 3 of 3 blocked, 1 of 3 false alert | Chrome and Edge with the extension |
| 7 | Clipboard | COMPLETE | `ClipboardGuard` | `clipboard_events` / Incidents | `monitor_clipboard`, `block_sensitive_clipboard` | WIN: 10 of 10 blocked | Keyboard paste only |
| 8 | Print | COMPLETE | `PrintJobProcessor` | `print_events` / Print Activity | `monitor_printing`, `block_sensitive_printing` | WIN: 9 of 10 blocked | Tested with a PDF printer, not a physical one |
| 9 | Screenshots | PARTIAL | `ScreenshotDetection` | `screenshot_events` / Screenshot Activity | `monitor_`/`block_screenshots` | PC (clipboard image), SIM | Cannot stop every tool; application detection failed on this PC |
| 10 | Webcam | COMPLETE | `Webcam/` | `webcam_events` / Webcam Security | `monitor_webcam` (log or blackout) | WIN (one laptop), SIM | Angled phones not retested; AGPL model licence open |
| 11 | PII discovery | COMPLETE | `PiiDiscoveryDetector` | `pii_scan_events` / File Activity, Incidents | `pii_discovery` | LAB, WIN: 92.2% precision, 99.1% recall on synthetic data | National IDs: 78.5% precision |
| 12 | Phishing URLs | COMPLETE | `PhishingUrlDetector` | `phishing_url_events` / Browser Activity, Incidents | `detect_phishing_url` | WIN, PC | **Finds 63.4% at the alert threshold** (target 85%); URLhaus list is gone |
| 13 | Phishing email | PARTIAL | `EmailPhishingWorker` | `phishing_url_events` / Incidents | `detect_phishing_url` | SIM; live on Linux 23 Dec | Reads `.eml` files from a folder, not a mailbox |
| 14 | Screen text (OCR) | PARTIAL, **not usable** | `ScreenTextExtraction` | `screen_text_events` / Incidents | `detect_screen_text` | SIM | **No OCR engine is included**, so nothing is read |
| 15 | User activity | COMPLETE | `UserActivityMonitor` | `user_activity_events` / UEBA | `monitor_user_activity` | PC, SIM | - |
| 16 | Session tracking | COMPLETE | `WindowsUserSessions` | `user_sessions` / UEBA | `monitor_user_activity` | PC, SIM | - |
| + | Outbound email DLP† | COMPLETE | `EmailDlp/` | `email_dlp_events` / Email DLP | `email_dlp` | WIN: Gmail 2 of 2, folder 10 of 10 | No Outlook; attachments not scanned |

## Security intelligence

| # | Module | Status | Where | Evidence | Limits |
|---|---|---|---|---|---|
| 17 | Central event engine† | COMPLETE | `lib/central/` | LAB: 15 source tables, 16 modules, 0 rejected | Off until its settings are on |
| 18 | Normalization† | COMPLETE | `central/normalizers.js` | LAB | - |
| 19 | Deduplication | COMPLETE | unique keys + `canonical_ingest_batch` | LAB: re-sent events stored once | - |
| 20 | Correlation† | COMPLETE | `central/correlation.js` | LAB: 1 rule; WIN: 2 rules | The other rules: UNIT. One device at a time |
| 21 | Classification, severity† | COMPLETE | `central/classification.js` | LAB: every event rated | - |
| 22 | Unified risk scoring | COMPLETE | `lib/ueba/risk/` | LAB | Weights are chosen, not tuned |
| 23 | Event risk | COMPLETE | `eventRisk.js` | LAB | Screen text and user activity not scored |
| 24 | User risk | COMPLETE | `compositeRisk.js` | LAB: score 79 with explanation; unknown user = "insufficient data", not 0 | Uploads, screenshots and network count for the device only |
| 25 | Device risk | COMPLETE | `deviceService.js` | LAB | - |
| 26 | Session risk | PARTIAL | migration 0065 | UNIT | Ignores lock, idle and after-hours |
| 27 | UEBA | PARTIAL | `lib/ueba/` | LAB: 9 sources read, no errors | Email DLP, webcam, Bluetooth, network and screenshots are not among its sources |
| 28 | Anomaly detection | NOT VERIFIED | `lib/ueba/detection/` | UNIT | Needs at least 10 observed days; never shown on real behaviour |
| 29 | Escalation | COMPLETE | `escalationService.js` | LAB: opened by the scheduled job | Automatic lock at risk 90 never triggered live; off |

## Policy and response

| # | Module | Status | Where | Evidence | Limits |
|---|---|---|---|---|---|
| 30 | Policy engine | COMPLETE | `routes/policies.js` | LAB: all 21 types created and delivered | - |
| 31 | Version history | COMPLETE | `policy_versions` | LAB | - |
| 32 | Rollback | COMPLETE | `/policies/:id/rollback` | LAB: made version 3, agent re-synced | - |
| 33 | Evaluation | COMPLETE | `agent/Services/Policy/` | LAB, WIN | Screenshots, browser and clipboard evaluate in their own module |
| 34 | Synchronization | COMPLETE | `PolicyWorker` | LAB: about 5 s at the lab's polling rate | Default polling is 60 s |
| 35 | Enforcement engine | COMPLETE | `agent/Services/Enforcement/` | LAB, WIN | - |
| 36 | Result logging | COMPLETE | `enforcement_results` | LAB: attempted, verified and refused kept apart | - |
| 37 | Quarantine and restore | COMPLETE | `FileQuarantineService` | WIN | Windows only |
| 38 | Terminate process | COMPLETE | `ProcessEnforcementService` | LAB, WIN | Off by default on Linux |
| 39 | Device restriction | PARTIAL | USB and Bluetooth monitors | WIN (USB policy) | Remote disable command not tested on Windows |
| 40 | User notification | COMPLETE | `UserNotificationService` | WIN | Windows only |
| 41 | Endpoint isolation | UNSUPPORTED | `ENDPOINT_ISOLATION_DESIGN.md` | - | Design only |

## Incidents and alerts

| # | Module | Status | Evidence | Limits |
|---|---|---|---|---|
| 42 | Incident creation | COMPLETE | LAB, WIN | - |
| 43 | Incident lifecycle | PARTIAL | LAB | Status values are checked, **transitions are not**: resolved to open is accepted. All changes are audited |
| 44 | Incident assignment | UNSUPPORTED | - | **Not implemented**: no field, route or control |
| 45 | Incident timeline | PARTIAL | LAB | Correlated incidents only |
| 46 | Evidence | PARTIAL | LAB: values masked | References and hashes; no attachments |
| 47 | Alert creation | COMPLETE | LAB | - |
| 48 | Alert lifecycle | PARTIAL | LAB | Ordinary alerts: acknowledge only. Behavioural alerts have more states |
| 49 | Alert deduplication | COMPLETE | LAB | - |
| 50 | Alert suppression | PARTIAL | UNIT | Risk escalations and behavioural alerts only |
| 51 | Alert escalation | PARTIAL | UNIT | Same |
| 52 | Incident-alert link | COMPLETE | LAB: resolving an incident leaves its alert alone | - |

## Platform

| # | Module | Status | Evidence | Limits |
|---|---|---|---|---|
| 53 | Windows agent | COMPLETE | WIN; 1,813 tests today | Merged build not yet run as a service |
| 54 | Linux agent | PARTIAL | LAB; 71 of 71 on Linux | Next table |
| 55 | Linux manager | COMPLETE | LAB on Ubuntu 24.04; systemd and Nginx on 22.04, 23 Dec | Not run against hosted Supabase |
| 56 | Windows and Linux together | COMPLETE | LAB (Windows side simulated) | - |
| 57 | Manager API | COMPLETE | LAB; 2,196 server tests | - |
| 58 | Database | COMPLETE | LAB: 90 migrations on PostgreSQL 16 | 0091 not on hosted |
| 59 | Authentication, RBAC | COMPLETE | LAB, with row-level security on | Supabase sign-in itself was replaced by a stand-in |
| 60 | MFA restriction | COMPLETE | LAB: admin without MFA refused | - |
| 61 | Dashboard | COMPLETE | LAB: 24 pages opened, no errors | Webcam, email DLP, UEBA and Enforcement have no own menu icon |
| 62 | Endpoint inventory | COMPLETE | LAB | - |
| 63 | Audit log | COMPLETE | LAB: chain verified, edits rejected | - |
| 64 | Installation, packaging | PARTIAL | WIN, Linux 23 Dec | PowerShell script; no signed MSI or EXE. Rebuild the Linux package after the merge |

## Linux agent

| Module | On Linux |
|---|---|
| File activity, PII discovery | Works |
| Network, sessions, process termination | Partly: polling, no DNS; no idle time; termination must be switched on |
| USB, Bluetooth | Works with an emulated USB stick and recorded Bluetooth data; no physical device tested |
| Phishing | Email files only |
| Browser uploads, clipboard, print, screenshots, webcam, email DLP, quarantine, notifications | Not supported. The agent reports this and the console shows "Unsupported" |
