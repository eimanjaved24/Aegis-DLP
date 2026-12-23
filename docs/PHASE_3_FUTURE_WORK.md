# Phase 3 (FYP 3): future work

Status as of 24 December 2026, on `main`. This lists what is still open after the current phase:
checks that remain, improvements to what exists, and features not built yet. Finished work is in the
module documents and in `RISK_ENGINE_COMPLETION_REPORT.md`; live results are in `LIVE_TEST_RESULTS.md`.

**Priority:** High = affects how far results can be trusted, or blocks other work.
Medium = clear improvement. Low = useful, but nothing depends on it.

## 1. Built, but still to be checked on real systems

These work in automated tests. Unless a row says otherwise, they have not been shown working in real use.

| Item | What is left | Priority |
|---|---|---|
| Correlated incidents | Two rules confirmed live on 24 December: a blocked Gmail message with two blocked prints, and a sensitive file copied to a USB drive (Critical, 5 events from 3 sources). The other rules are tested only automatically | Medium |
| Correlated incidents in the risk score | Off by default. Turned on live on 24 December: four open incidents were counted in a user's score, each in place of its own events. That score was already 100, so a visible rise in a lower score is still to be shown | Medium |
| Automatic lock and paste block at a risk of 90 | Never triggered live. Test on a virtual machine, then decide whether to turn it on | High |
| Remote quarantine, restore, process kill and user notification | Confirmed live on one laptop on 24 December with a harmless file and program; quarantining a Windows file was refused (`protected_location`). Still to check: several computers and signed-in users, and disabling a USB device remotely | Low |
| Webcam blackout | Works on the test laptop. Retest speed and phones held at an angle | Medium |
| Network volume and behaviour analysis | Needs an isolated machine and at least 10 days of history. Nine checks are listed in `NETWORK_MODULE_COMPLETION_REPORT.md` | Medium |
| Print blocking | Works on Microsoft Print to PDF. Test physical and network printers | Medium |
| Browser uploads | Test pasted files, and content checks with the normal Windows file dialog | Medium |
| Job role lookup (Active Directory / LDAP) | Tested only with a small local server. Test with a real directory | Low |
| AI answers (triage assistant and explanations) | Answer quality has not been measured with real incidents | Low |

## 2. Improvements to existing modules

### Risk scoring and behaviour analysis
| Item | Why | Priority |
|---|---|---|
| Tune weights and thresholds with real data | The team accepted the defaults, but they are chosen values, not measured ones | High |
| Decide whether escalations should include behaviour | They use event scores only, so unusual behaviour alone does not open one | Medium |
| Notify on escalations, and stop them flapping | An admin must open the page to see them, and a score near a limit can reopen one repeatedly | Medium |
| Attribute browser uploads, screenshots and network events to a user | Without a user they count only towards the device | Medium |
| Score lock, idle and after-hours activity | Session risk ignores them today | Low |
| Lower the behaviour score of inactive users | They keep their last score | Low |

### Detection
| Item | Why | Priority |
|---|---|---|
| Retrain the phishing model | At the alert threshold it finds 63.4% of phishing URLs (target 85%). The new "suspicious" warning adds only about 5 points on a PhishTank sample, because it needs a visible sign in the address | High |
| False phishing alerts on short addresses | The model was trained mostly on pages with paths. It raises an alert on 3.5% (with `www`) to 6.4% of the home pages of 3,000 popular domains, for example bit.ly and wordpress.com. Add home pages to the training data, or a list of known sites | High |
| Blocked domains in Chrome | A blocked site opened in Chrome was not detected, probably because Chrome does its own DNS lookups. Control that setting by policy, or use the browser extension | High |
| Fewer false passport and ID matches | Serial and patch numbers can look like passport numbers | Medium |
| Retrain the webcam model with angled phones | Only if the retest in section 1 shows low scores | Medium |

### Enforcement
| Item | Why | Priority |
|---|---|---|
| Complete Bluetooth unpairing | Some phones keep a second, low-energy pairing after removal. The console can then show "not verified" | Medium |
| Release held email from the console | An admin has to move the file by hand | Medium |
| Prevent file copies instead of deleting them afterwards | The older `block_file_copy` policy reacts after the copy | Medium |

### Central engine
| Item | Why | Priority |
|---|---|---|
| Name the user for mail from the pickup folder | Gmail events carry the Windows user. Mail from the folder is known only to the device, so rules that need a user skip it | Low |
| Link correlated incidents to their source incidents | They appear side by side today | Medium |
| Lighter loading for busy devices | Each run reads the last 24 hours of a device again. On a busy laptop this took several seconds and can slow the console | Medium |
| Link activity across two devices | Rules compare events of one device only | Low |

## 3. New features

| Feature | Notes | Priority |
|---|---|---|
| Screen text recognition (OCR) | No OCR engine is included, so sensitive text on screen is not read. It would also allow scanning images | High |
| Email attachment scanning | Outgoing attachments in the mail folder are listed, not scanned | High |
| Outlook / Microsoft 365 | Gmail on the web is covered. Outlook and mobile apps are not | Medium |
| Machine-learning behaviour models | Named for Phase 3 in the project proposal. The current analysis is statistical | Medium |
| Endpoint isolation | Designed only (`ENDPOINT_ISOLATION_DESIGN.md`). Needs a safe test environment | Medium |
| SIEM / SOAR integration | Named as long-term work in the project proposal | Low |

## 4. Before wider deployment

- Settle the **licence of the webcam model**. It is based on Ultralytics YOLOv8 (AGPL-3.0 unless an
  Enterprise licence is held). The model file is in the public repository since 24 December 2026, with a notice beside it.
- Measure **speed and database growth** with real data. Risk engine figures so far are synthetic.
- Test on **several computers**. Most live checks used one Windows 11 laptop.

## 5. Windows limits, not planned work

- A Bluetooth device can only be blocked after it has paired.
- Windows does not report which application sent a print job, so print rules by application are not possible.
- Print blocking depends on pausing the job in time. A job that has already started may partly print.
- The browser extension cannot see every upload method. See `browser-upload-security.md`.

## Suggested order

1. Run the High checks in section 1. They show whether the existing features can be relied on.
2. Compare the risk scores of several users with correlated incidents on and off.
3. Retrain the phishing model, and improve Chrome coverage.
4. Add OCR, then attachment scanning, which can reuse it for images.
5. Tune the risk weights once enough real data has been collected.
