# FYP-1 partial items: what this branch completes

Branch: `feature/fyp1-partial-completion`, cut from `main` plus `feature/ueba-event-risk`.

Scope: the items the milestone progress report lists as **partial**. These are left out:

- OCR / Tesseract.
- Everything not yet started: Gmail API and Microsoft Graph, the Alert Triage Assistant, AD/LDAP lookup, an LLM reasoning layer.

## Summary

| FYP-1 item | Was | Now | Where |
|---|---|---|---|
| Automatic enforcement at a risk threshold | Escalations only; lock was manual | A score at or above the threshold (default 90) locks the workstation and blocks pasting for 30 minutes. Off by default. | migration 0070, `lib/ueba/risk/autoEnforcement.js`, agent `ClipboardLockdownState` |
| Camera detection and screen blackout | Log only; the overlay was not wired | Policy mode `blackout` covers the screen while a phone or camera is in view | migration 0071, agent `Services/Webcam/WebcamBlackout.cs` |
| Bluetooth spoofed devices | Class-based allow / block only | An input device that also offers file transfer, serial or network services is flagged as spoofed and blocked (or alerted) | migration 0072, agent `BluetoothSpoofCheck` |
| Event sources feeding the risk score | Docs said 10 of 12 | Webcam is scored too: 11 of 13 (application and session stay unscored) | `docs/RISK_ENGINE_COMPLETION_REPORT.md` |
| Tamper-resistant audit log | RLS only | Append-only (trigger plus grants) and hash-chained; Verify integrity button | migration 0073 |
| Compliance export (GDPR Art. 88, PCI-DSS 12.10) | Generic reports | A compliance report maps each requirement to evidence; CSV, XLSX and PDF | `lib/complianceReport.js` |
| Explainability | Structured data only | Plain-language explanation of every risk score and event score (template-based, no LLM) | `lib/ueba/risk/narrative.js` |
| Email DLP | Inbound phishing only | Outbound pickup-folder filter: PII scan, recipient-domain trust, quarantine, sender notice | migration 0074, agent `Services/EmailDlp/`, `docs/EMAIL_DLP.md` |

## Automatic enforcement (risk threshold)

**Where it's set.** In the risk settings, group `enforcement`, under **Automatic enforcement** on the Risk settings page. The fields are:

- `enabled` (default false) and `threshold` (default 90),
- `lockWorkstation` and `disableClipboard`, with `clipboardMinutes` (default 30),
- `cooldownMinutes` (default 60), `includeUsers`, and `commandExpiryMinutes`.

**When it runs.** The escalation evaluation does the work. It runs as the background job only when `RISK_ESCALATION_JOB_ENABLED=true` (every 900 s by default), or on demand through `POST /api/ueba/risk/escalations/evaluate`.

**What it does.**

- **Devices at or above the threshold.** It queues `lock_workstation` and `disable_clipboard` remote commands with `requested_role = 'system'`, at most once per cooldown per endpoint.
- **Users at or above the threshold.** It does the same on their latest endpoints, but only when `includeUsers` is set.
- **Record.** Every action is written to `risk_auto_enforcements`, which is append-only.
- **Console.** Recent actions show on the settings page.

**On the agent.** `disable_clipboard` blocks keyboard pastes in the user session for the given minutes; a later command extends the block and never shortens it. Admins can also send the command by hand from the endpoint menu.

## Webcam blackout mode

In `webcam_config`, set `mode: "blackout"` and `blackout_seconds` (5–600, default 30).

**What it does.**

- When the model detects a phone or camera, the helper covers every display with the existing privacy overlay.
- The overlay lifts once nothing is seen, or when `blackout_seconds` runs out.
- Manual and emergency restore always work.
- Any error leaves the screen uncovered (fail open).

**What's recorded.** Events carry `screen_blackout`. The incident is marked blocked, with "screen blacked out" in its summary.

**Not yet tested** with a real camera; see `docs/WEBCAM_HARDWARE_VALIDATION.md`.

## Bluetooth spoofed devices

**The check.** A device that declares itself a keyboard, mouse or other input device, but also offers file transfer, serial or network services, is treated as spoofed (reason `spoofed_device`, risk factor `identity:class_mismatch`, +50). Genuine keyboards are still protected.

**The setting.** `bluetooth_config.spoofed_device_action` is `block` (the default) or `alert`.

## Tamper-resistant audit log

**What protects it.**

- **No changes or deletes.** A trigger rejects every UPDATE and DELETE on `audit_logs`. The API roles have also lost UPDATE, DELETE and TRUNCATE.
- **Hash chain.** Each row carries `seq`, `prev_hash` and a SHA-256 `row_hash`.
- **Integrity check.** `verify_audit_log_chain()` (`GET /api/audit-logs/integrity`, and the **Verify integrity** button on the Audit Log page) names the first row that was changed, removed or reordered behind the trigger.

**Limits.**

- A rejected attempt is rolled back, so it is recorded only in the database's own log.
- If the database owner wipes the whole table, the result is an empty chain that still verifies. Compare row counts against an export or a backup.

## Compliance report

Report type **Compliance (GDPR Art. 88 / PCI-DSS 12.10)** on the Reports page.

**What it covers.** One row each for:

- GDPR Art. 88(1), 88(2), 5(1)(c), 5(2)/30, 33(5) and 35,
- PCI-DSS 12.10.1, .3, .5, .6 and .7.

**What each row shows.** How the product supports the requirement, the evidence for the chosen period, and a status. Requirements only the organisation can meet (a DPIA, an employee notice, a written incident response plan, staffing) show as *Organisation to provide*. It is a mapping, not a certification.

**PDF export.** It now prints wide reports landscape and grows rows to fit their text. It also no longer adds a blank page per footer line; before this fix, every PDF report had that problem.

## Explainability

**Where it appears.** The risk explanation and event-risk endpoints now return `narrative: { headline, points }`. The Score explanation panel shows it above the raw evidence.

**What it says.**

- the main driver (behaviour or events),
- the largest sources,
- the strongest event, with its factors in words,
- inputs the agent did not report,
- for a device, the users its activity is attributed to,
- where the score stands against automatic enforcement.

**How it's built.** Every sentence comes from stored numbers. There is no LLM, and no AD/LDAP lookup (both are not started).

## Email DLP

See `docs/EMAIL_DLP.md`.

## Other fixes on this branch

- **Duplicate migration number.** `0066_risk_score_history.sql` clashed with `0066_risk_entity_escalations.sql` and was renamed to `0069_risk_score_history.sql`. It is idempotent, so a database that already ran it under the old name is unaffected.
- **Phishing model checksum.** `agent/PhishingModel/*.json` is now checked out byte for byte (`.gitattributes`). CRLF conversion had broken its pinned SHA-256 and failed 9 agent tests.
- **Date-bound test.** `enforcementEngine.test.js` used fixed dates that fell out of its 7-day window.

## Deploy order

1. Apply migrations **0069 to 0074** in number order.
2. Deploy the manager.
3. Deploy the agents.

The new features stay off until configured:

- automatic enforcement (`enforcement.enabled`),
- webcam blackout (`mode: "blackout"`),
- email DLP (an `email_dlp` policy plus relay folders).

The Bluetooth spoof check is on by default for Bluetooth policies (action `block`).

## Not done (out of scope or not started)

- OCR / Tesseract screen intelligence.
- Gmail API / Microsoft Graph mail integration.
- Alert Triage Assistant.
- AD/LDAP lookup.
- LLM reasoning.
- Live hardware checks:
  - webcam blackout with a real camera,
  - Bluetooth spoofing with a real device,
  - email DLP against a real relay.
- Scanning email attachments.

## Known conflict elsewhere (not touched)

`origin/feature/event-processing` is based on an old `main` and adds migrations `0060` to `0067` (`canonical_*`). Those numbers are already used on `main`, so that branch needs renumbering before it merges. This branch does not touch it.
