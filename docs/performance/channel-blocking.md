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

## Results

Not run yet. The numbers go here after the run.
