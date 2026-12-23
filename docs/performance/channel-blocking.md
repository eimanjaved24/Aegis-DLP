# Channel blocking and false positives (proposal section 6.3, targets 1, 2 and 5)

Targets:

1. Block at least 90% of detected exfiltration attempts.
2. Block 100% of USB mass-storage connections.
5. False positives below 5% of the alerts generated.

Tools: `tools/performance/Invoke-ChannelBlockingTest.ps1` makes the attempts,
and `tools/performance/count-channel-blocking.js` scores them against the
incidents the manager holds.

## Method

Each channel gets numbered attempts: half carry sensitive data and half are
harmless office text. The sensitive values are Luhn-valid card numbers,
mod-97-valid IBANs and CNICs. The script records when each attempt starts
and ends.

Every incident trigger stamps the incident with the agent's own event time.
An incident is therefore assigned to the attempt whose time window holds it:
from one second before the attempt starts until the next one starts.
Pickup-folder email is matched exactly instead, by message hash.

- A sensitive attempt counts as **blocked** when its window holds a
  "blocked" incident from its own channel. For pickup email, the message
  must be quarantined.
- Every incident on a **harmless** attempt is a **false positive**.
- Incidents from modules not under test (webcam, Bluetooth, ...) are listed
  in the output, but not scored.

| Channel | How the attempt is made | Policy (enabled on the endpoint) |
|---|---|---|
| email | `.eml` dropped into the agent's email-outbox folder, to an untrusted domain | `email_dlp`, action quarantine |
| clipboard | text put on the clipboard, then Ctrl+V into a small window | `block_sensitive_clipboard`, defaults |
| print | text printed to a temporary "Aegis 6.3 PDF" printer that writes to a file (removed afterwards) | `block_sensitive_printing`, defaults |
| browser | guided: you upload the prepared `.csv`/`.txt` files in Chrome, for example as a Gmail attachment | `monitor_browser_uploads`, action Block, enforcement browser extension |
| gmail | guided: you send the shown text from Gmail to an outside address | `email_dlp`, action quarantine |
| usb | guided: you plug in a USB flash drive; the script checks for a writable drive letter | `block_usb_devices`, blocked classes: Mass storage |

## Running it

1. In the dashboard, enable the policies in the table above. Turn off
   unrelated ones, such as webcam and Bluetooth, for a quiet run.
2. In an Administrator PowerShell, from the repository root:
   `tools\performance\Invoke-ChannelBlockingTest.ps1`. Do not touch the
   keyboard or mouse during the clipboard and print parts.
3. Wait about 2 minutes, then:
   `cd manager\server; node -r dotenv/config ..\..\tools\performance\count-channel-blocking.js ..\..\tools\performance\blocking-run-<id>.json`

## Results (2026-12-23)

Two runs on the development machine:

- Run `20261223T093316` covered all six channels.
- Run `20261223T100719` re-ran email and USB. Before it, the agent was
  reinstalled with the IBAN fix (commit 56721b2), and USB was switched to the
  `block_usb_storage` policy.

| Channel | Sensitive attempts blocked | Harmless attempts with an alert | Run |
|---|---|---|---|
| Clipboard | 10 / 10 | 0 / 10 | 093316 |
| Print | 9 / 10 | 0 / 10 | 093316 |
| Browser upload | 3 / 3 | 1 / 3 | 093316 |
| Gmail | 2 / 2 | 0 / 2 | 093316 |
| Email (outbox folder) | 10 / 10 | 0 / 10 | 100719 |
| USB mass storage | 5 / 5 | (none run) | 100719 |
| **Total** | **39 / 40 (97.5%)** | **1 / 35** | |

- **Target 1: met.** 97.5% of all sensitive attempts were blocked. Every
  attempt the agent detected was blocked (39 of 39).
- **Target 2: met with `block_usb_storage`.** 5 of 5 connections were
  blocked: no drive letter appeared. This policy stops the USB storage driver
  before the drive mounts. It raises no incident for the blocked drive, so the
  script's own check is the measurement here.
- **Target 5: met.** Run 093316 raised 53 alerts, and 1 was false (1.9%).
  Run 100719 raised 10 alerts, and none was false.

### What was missed, and why

- **Print, 1 of 10.** The first job reached the temporary printer before the
  agent had started watching it, so the agent never saw it. The script now
  waits 30 s after adding the printer.
- **Browser upload, 1 false alert.** A harmless `.txt` file was reported as
  "content not fully scanned", and the user cancelled the upload at the
  prompt.
- **Email in the first run, 3 of 10 missed.** All three carried a grouped
  IBAN. The installed agent predated the IBAN fix. After the reinstall all 10
  were quarantined.
- **USB with `block_usb_devices`, first run: 0 of 5.** The agent decided
  "block" every time, but Windows refused to disable the drive ("in use"). By
  then it was mounted, and Explorer, the indexer and the antivirus held it
  open. The agent now flushes and dismounts the drive's own volumes, keeps
  them locked, and retries the disable (`UsbDeviceSource.DismountVolumesOf`).
  This needs a re-run on real hardware.
