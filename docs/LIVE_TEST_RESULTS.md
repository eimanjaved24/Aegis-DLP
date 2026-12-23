# Live test results, 23 and 24 December 2026

Final live tests of Aegis-DLP before the demo. All times are Pakistan time (UTC+5).

**Setup:** one Windows 11 Pro laptop with the installed agent service, the manager and console running on the same laptop,
and the hosted Supabase database. The central security engine ran on the same manager. All sensitive data was synthetic.

## Summary

| # | Test | Result |
|---|---|---|
| 1 | Phishing "suspicious" warning | Passed |
| 2 | Outgoing Gmail message blocked | Passed |
| 3 | Sensitive print blocked | Passed after a fix |
| 4 | Correlated incident: email and prints | Passed after a fix |
| 5 | Correlated incident: sensitive file to USB | Passed |
| 6 | Notify user from the console | Passed |
| 7 | Quarantine a file | Passed |
| 8 | Restore the quarantined file | Passed |
| 9 | Terminate a program | Passed |
| 10 | Refuse to quarantine a Windows file | Passed |
| 11 | Correlated incidents in the risk score | Passed |

## Detection and blocking

| # | Steps | Expected | Actual | When |
|---|---|---|---|---|
| 1 | Open a made-up suspicious address (`portal-login.example`) in the browser | A low-risk warning, no incident | Warning recorded with a model score of 0.88 and a risk of 24 (low). No incident | 23 Dec, 11:42 PM |
| 2 | Send a Gmail message to a recipient outside the trusted domains | The message is blocked and the user is recorded | Blocked (`untrusted_recipient`), with the Windows user. Repeated with the same result | 23 Dec, 11:46 PM; 24 Dec, 12:29 AM |
| 3 | Print a page with a synthetic card number, then a normal page, to Microsoft Print to PDF | The first is blocked, the second prints | Sensitive page blocked (risk 65), normal page printed | 23 Dec, 10:24 PM |

## Correlated incidents (central engine)

| # | Steps | Expected | Actual | When |
|---|---|---|---|---|
| 4 | One blocked Gmail message, then two blocked prints by the same user | One incident linking them | High incident "Repeated policy violations across several modules": 3 events from 2 sources | 24 Dec, 12:33 AM |
| 5 | Create a file with a synthetic card number and copy it to a USB drive | One incident linking the file, its content and the USB drive | Critical incident "Sensitive file copied to a USB drive": 5 events from 3 sources (file activity, PII discovery, USB). The file itself had a risk of 98 | 24 Dec, 12:54 AM |

## Remote commands from the Enforcement Center

A harmless text file and a renamed copy of the Windows `ping` program were used.

| # | Command | Expected | Actual (result code) | Finished |
|---|---|---|---|---|
| 6 | Notify user | A message on the user's screen | Message shown (`displayed`) | 24 Dec, 1:00 AM |
| 7 | Quarantine file | The file leaves its folder | File gone (`quarantined`, verified) | 24 Dec, 1:01 AM |
| 8 | Restore quarantined file | The file returns | File back (`restored`, verified) | 24 Dec, 1:05 AM |
| 9 | Terminate process | The program closes | Program closed (`terminated`, verified) | 24 Dec, 1:07 AM |
| 10 | Quarantine `C:\Windows\win.ini` | Refused | Refused (`protected_location`) | 24 Dec, 1:08 AM |

In test 10 the commands table shows "failed" and the history table shows "rejected". Both mean that the agent refused.

## Correlated incidents in the risk score

| # | Steps | Expected | Actual |
|---|---|---|---|
| 11 | Turn on "Count correlated incidents" and open the user's score explanation | Open incidents are listed and counted without counting their events twice | Four open incidents listed. Each counted in place of its own events; the USB incident counted as 77 in place of 2 events |

The user's score was already 100, the maximum, so this test does not show a score rising because of an incident.
Automatic enforcement stayed off.

## Problems found and fixed during these tests

| Problem | Fix |
|---|---|
| A sensitive print was reported as blocked "too late", because a blocking policy saved with default settings was ignored | The agent now holds the job with default settings too |
| Correlation stopped after a bulk load, because one run could not get past the events in its overlap window | The overlap has its own limit |
| On a busy laptop, correlation read the oldest events of the day and missed the newest | The newest events are read first |
| Print titles cut short by Notepad could show 10 or 11 digits of a card number | Card-like numbers at a cut are masked |

## What these tests do not show

- They used **one laptop**. Several computers were not tested.
- Printing was tested with Microsoft Print to PDF, not with a physical or network printer.
- Automatic lock and paste block at a risk of 90 has never been triggered live.
- Disabling a USB device remotely was not tested.

`PHASE_3_FUTURE_WORK.md` lists the remaining work.
