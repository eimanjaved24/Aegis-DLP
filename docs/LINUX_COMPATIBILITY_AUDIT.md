# Linux compatibility audit

What tied each module to Windows when the Linux work started, and what was done about it.
Status words: **Supported** and **Partial** mean the code exists *and* ran on a real Ubuntu
kernel (see [LINUX_TEST_RESULTS.md](LINUX_TEST_RESULTS.md)). **Unsupported** means there is no Linux code.

| Module | Windows support | Linux support | Required work |
|---|---|---|---|
| File activity | `FileSystemWatcher`, registry folders, drive polling | Supported | Done: inotify, logind users, XDG folders, mounts |
| Process | WMI start trace (screenshot tools only), foreground app | Partial | `/proc` attribution on network events and an optional local log. No process event type exists in the manager for either platform |
| USB | Configuration Manager device tree | Supported (monitoring); blocking partial and off by default | Done: sysfs and kernel uevents. To do: physical devices |
| Bluetooth | Device tree and Bluetooth API | Partial | BlueZ reading is written, tested only with recorded answers. To do: a real adapter; remediation |
| Network | IP Helper tables, ETW, DNS events, byte counters | Partial | Done: `/proc/net` polling with process and user. To do: DNS, byte counts, short connections |
| PII | Shared detectors, PdfPig, OOXML | Supported | None: the same code runs |
| Browser upload | UI Automation, extension with a named-pipe broker | Unsupported | A native messaging host for Linux browsers |
| Clipboard | Win32 clipboard in a session helper | Unsupported | A per-session helper; Wayland does not let a background program read the clipboard |
| Print | Print spooler API | Unsupported | A CUPS backend or filter |
| Screenshot | Keyboard hook, clipboard, WMI | Unsupported | No common interface across X11 and Wayland desktops |
| Webcam | ONNX model, DirectShow capture, session helper | Unsupported | See below |
| Phishing | Address bar through UI Automation; e-mail drop folder | Partial | E-mail files only |
| User activity | Service Control Manager, WTS, session helper | Partial | Done: logind logon, logoff, lock. To do: idle time and application use |
| UEBA | Server side | Supported | None: Linux events use the same tables |
| Risk scoring | Server side | Supported | None |
| Policy engine | Shared C# and server | Supported | Done: capability filter, unsupported policies reported |
| Enforcement | Device node, process, quarantine, spooler, toast | Partial, off by default | USB authorization and single-process termination |

## Findings that shaped the work

- The agent project targets `net8.0-windows` with WPF, WMI and ETW. Most of its logic already sits
  behind interfaces, so a second project compiles the same files with Linux adapters.
- `ApplyEffectivePolicies` rejects the whole policy set if one enforcer fails. Unsupported policies
  therefore have to be taken out *before* it runs, and be reported.
- `Worker.StopAsync` ends the Windows service with a failure code on purpose, so that Windows restarts it
  after an unauthorized stop. On Linux a stop is an ordinary root operation and is clean.
- DPAPI was the default in most stores. On Linux every store gets the AES-GCM service explicitly.
- Validators and database checks accepted only Windows source names (`scm`, `windows_device_record`,
  `bluetooth_api`). Migration 0091 adds Linux ones, so an event says where it really came from.
- The manager is portable Node.js. Two things matter on Linux: `AGENT_UPDATE_SIGNING_PRIVATE_KEY` is
  required at start-up, and it listened on every interface (now `HOST` can restrict that).

## Webcam on Linux

Not implemented. The detector is ONNX, for which Linux runtimes exist, so the model itself is not the
obstacle. Capture would need V4L2, a decision about which session's user is in front of the camera, and a
real camera: none was available. The Windows module is unchanged: log-only, metadata only, blackout off.
A `monitor_webcam` policy is reported as unsupported by a Linux endpoint.
