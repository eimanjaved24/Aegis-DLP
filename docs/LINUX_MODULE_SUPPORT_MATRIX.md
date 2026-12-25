# Linux module support

Ubuntu 22.04 / 24.04, x86_64, agent 1.0.0. The console shows the same per endpoint (Endpoints > platform).

| Module | Monitoring | Enforcement | Works | Does not |
|---|---|---|---|---|
| File activity | Supported | Unsupported | Create, modify, rename, move, delete, folders; SHA-256 and real file type; user per home folder; several users and SSH | Who changed a file in a shared folder; changes made remotely on a network share |
| PII discovery | Supported | Unsupported | All shared detectors; txt, csv, docx, xlsx, pdf; on change and on demand | Blocking |
| Processes | Partial, off by default | Partial, off by default | Owner on network events; local start/exit log; ending one user process on command | Events in the console; processes shorter than the interval |
| USB | Supported | Partial, off by default | Connect, remove, class, vendor, serial hash; block and release by class or device | Blocking before the device is seen |
| Bluetooth | Partial | Unsupported | Paired devices from BlueZ | **Not tested with a real adapter** |
| Network | Partial | Unsupported | TCP and UDP connections with process and user; IP rules | DNS queries, domains, byte counts, connections shorter than the poll |
| User activity | Partial | Unsupported | Logon and logoff, local and SSH, confirmed by logind | Idle time, application use. Lock and unlock depend on the desktop and were not tested on one |
| Phishing | Partial | Unsupported | E-mail files in the drop folder | Browser addresses |
| Browser upload, clipboard, print, screenshot, webcam | Unsupported | Unsupported | | Everything |

## Policies

| Applied on Linux | Reported as unsupported |
|---|---|
| `pii_discovery`, `monitor_usb_devices`, `monitor_bluetooth_devices`, `monitor_network`, `monitor_user_activity`, `detect_phishing_url` (e-mail part), `block_usb_devices` when enabled locally | `block_usb_storage`, `block_file_copy`, `block_bluetooth_devices`, `monitor_clipboard`, `block_sensitive_clipboard`, `detect_screen_text`, `monitor_printing`, `block_printing`, `block_sensitive_printing`, `monitor_screenshots`, `block_screenshots`, `monitor_browser_uploads`, `monitor_webcam` |

A policy that mixes both kinds of setting is applied for the part that works. `monitor_user_activity`, for example, records
sessions but no idle time.

## Commands

`refresh_policy`, `force_scan`, and when enabled locally `kill_process`, `disable_device`, `enable_device`. All others are
answered *failed*, with the reason; the console does not offer them for Linux endpoints.
