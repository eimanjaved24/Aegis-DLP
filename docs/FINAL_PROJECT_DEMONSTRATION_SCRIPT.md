# Final project demonstration script

About 15 minutes. Set up with `FINAL_DEMO_SETUP_GUIDE.md` and rehearse once.

**Rules:** use only made-up data (`4111 1111 1111 1111` is a public test card number). Use only the harmless files and programs below. Do not demonstrate automatic lock, network isolation, or blocking the keyboard or mouse.

**Basis:** "Team, 24 Dec" = done live on a Windows 11 laptop. "Lab, 25 Dec" = done with the Linux agent and a local database. Neither was this PC with the merged version, which is why the rehearsal matters.

## Before the audience arrives

Enable for this PC in **Policies**: PII / sensitive data discovery, Block sensitive printing, Email DLP (action quarantine), USB Monitor devices, and Detect phishing. Turn the others off.
Prepare in PowerShell:

```powershell
mkdir "$HOME\Documents\AegisDemo" -Force
Set-Content "$HOME\Documents\AegisDemo\harmless.txt" "demo file"
Copy-Item C:\Windows\System32\PING.EXE "$HOME\Documents\AegisDemo\demo-app.exe"
```

## Sequence

| # | Show | Do | Expect | Basis | If it fails |
|---|---|---|---|---|---|
| 1 | Overview | Open **Dashboard**, then **Endpoints** | This PC is Online, with its health and policy state | Lab, 25 Dec | Restart the agent service |
| 2 | Policy reaches the PC | **Policies**: edit the print policy, save, open its versions | A new version; the PC is in sync within 60 s | Lab, 25 Dec | **Endpoints > Refresh Policy** |
| 3 | Rollback | Roll back to the earlier version | A **new** version with the old settings; history is kept | Lab, 25 Dec | Show the version list |
| 4 | Sensitive file | `Set-Content "$HOME\Documents\AegisDemo\customers.txt" "Card number: 4111 1111 1111 1111"` | **File Activity** shows the file; **Incidents** shows a masked number | Lab, 25 Dec | Save it again in Notepad |
| 5 | Print blocking | Print that file from Notepad to Microsoft Print to PDF, twice | Blocked; shown in **Print Activity** | Team, 23 Dec | Show an earlier blocked job |
| 6 | Email blocking | In Gmail, send the same text to an outside address you own | Stopped before sending; shown in **Email DLP** | Team, 24 Dec | Check the extension is on |
| 7 | Correlation | Open **Security Intelligence**, then **Incidents** | One incident: "Repeated policy violations across several modules" | Team, 24 Dec; Lab | Wait two minutes, or show an earlier one |
| 8 | Risk | **User Behaviour**: open the user's risk explanation | A score with its reasons | Lab, 25 Dec | Open the device's score |
| 9 | Notification | **Enforcement Center > Notify user** | A message on this PC; result "succeeded" | Team, 24 Dec | Check a user is signed in |
| 10 | Quarantine, restore | Quarantine `C:\Users\<you>\Documents\AegisDemo\harmless.txt`, confirm the path, then restore it with its quarantine id | The file leaves, then returns | Team, 24 Dec | Show the result history |
| 11 | Terminate | Run `& "$HOME\Documents\AegisDemo\demo-app.exe" -t 127.0.0.1`. Get its id with `Get-Process demo-app`. **Terminate process** with the id and full path | The program closes; result verified | Team, 24 Dec | Close it with Ctrl+C |
| 12 | Safe refusal | Quarantine `C:\Windows\win.ini` | Refused: `protected_location` | Team, 24 Dec | - |
| 13 | Incident handling | Set the incident to investigating, then resolved | Status and resolver recorded | Lab, 25 Dec | - |
| 14 | Accountability | Open **Audit Log**, then **Reports** | Your actions are listed; export a PDF | Lab, 25 Dec | - |

Optional, if rehearsed on this PC: a USB drive under "Monitor devices", or the webcam in log-only mode.

## Simulated or limited parts: say so

| Topic | What to say |
|---|---|
| Linux endpoint | Real agent, tested on Ubuntu. It covers fewer modules than Windows |
| Phishing | Opening `http://portal-login.example` gives a "suspicious" warning. The address is made up |
| Anomaly detection | Needs at least 10 days of history, so there is nothing to trigger live |
| Screen text (OCR) | The pipeline exists, but no OCR engine is included |
| Endpoint isolation | Designed, not built |
| Incident assignment | Not built |

## If the live system fails

1. **Agent down:** continue with recorded events. The hosted database already has real incidents, alerts and enforcement results.
2. **Manager down:** `stop.bat`, then `run.bat`. The agent keeps its events and sends them once.
3. **No internet:** the console cannot work, because sign-in and data are hosted. Bring a **screen recording of the rehearsal** as the backup, plus a phone hotspot.

## Afterwards

Delete `Documents\AegisDemo`, disable the blocking policies and run `stop.bat`.
