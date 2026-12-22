# Outbound email DLP

Policy type `email_dlp` (migration 0074). The agent scans outgoing mail for sensitive data. If the data is addressed to a domain the organisation does not trust, the agent holds the message (or flags it) and tells the sender.

There is no Gmail API or Microsoft Graph integration. Outgoing mail reaches the agent through a **pickup folder**, the way many relays already hand off messages.

## How mail flows

```
mail client / relay ──writes .eml──▶ outbound folder ──▶ Aegis agent ──▶ release folder ──▶ relay delivers
                                                              │
                                                              └──▶ quarantine folder (held, never deleted)
```

| Folder | Agent setting | Default |
|---|---|---|
| Outbound (scanned) | `Agent:EmailDlpOutboundFolder` | `%ProgramData%\EndpointDLP\email-outbox` |
| Release (delivered by the relay) | `Agent:EmailDlpReleaseFolder` | `%ProgramData%\EndpointDLP\email-release` |
| Quarantine | `Agent:EmailDlpQuarantineFolder` | `%ProgramData%\EndpointDLP\email-quarantine` |

Other settings: `Agent:EmailDlpPollIntervalSeconds` (default 5) and `Agent:EmailDlpNoticeFrom` (the sender address of notices; empty means `postmaster@<sender's domain>`).

Point the relay's pickup or "send" step at the outbound folder, and its delivery pickup at the release folder. Examples are an SMTP relay with a pickup directory, a client add-in that saves outgoing mail, or a script. Nothing is scanned or moved while the outbound folder does not exist.

## What happens to each message

1. **Scan.** The agent scans the subject and body with the PII detector, for the types the policy selects. The default types are card numbers (Luhn-checked), IBANs, bank account numbers, national ID and passport numbers. Findings below `min_confidence` (default 0.7) are ignored.
2. **Collect recipients.** The agent reads every recipient from `To`, `Cc` and `Bcc`, plus the `X-Receiver` envelope lines a pickup file may carry.
3. **Decide:**

| Findings | Recipients | Result | Reported |
|---|---|---|---|
| none | any | released | no; each recipient domain counts one clean message |
| yes | all internal or trusted | released | yes: `released` / `trusted_recipients` |
| yes | any untrusted, action `quarantine` | moved to quarantine | yes: `quarantined` incident (blocked), critical alert |
| yes | any untrusted, action `alert` | released | yes: `alerted` incident (logged), warning alert |

A recipient domain is trusted when any of these holds:

- It is listed in `internal_domains` or `trusted_domains`, or is a subdomain of one.
- The endpoint has sent it at least `learn_trusted_after` clean messages (default 3; 0 turns learning off).

Only clean messages teach trust, so sending sensitive data to a new domain never makes that domain trusted. Learned counts are kept in `%ProgramData%\EndpointDLP\email-dlp-trust.json`, capped at 5000 domains.

**Sender notice.** With `notify_sender` on (the default), a quarantined or flagged message produces a plain-text notice in the release folder, addressed to the sender. It names:

- the kinds of data found and how many,
- the untrusted domains,
- for a held message, the quarantine reference.

It never contains the message's content, subject or the masked values. It carries `Auto-Submitted: auto-generated`.

**Policy off.** Messages are passed to the release folder unread, so disabling the policy never stops mail.

## What reaches the manager

`email_dlp_events` holds metadata only:

- the sender domain and recipient domains,
- the untrusted domains,
- finding types and counts, each with the detector's masked sample,
- the attachment count and the message hash,
- the decision, the quarantine file name, and whether the sender was notified.

The manager refuses any other field, so a subject, an address or content cannot be stored. Rows are readable by admin, auditor and super admin with MFA, the same rule as the other event tables.

## Policy settings (`email_dlp_config`)

| Key | Values | Default |
|---|---|---|
| `action` | `quarantine`, `alert` | `quarantine` |
| `internal_domains` | up to 50 domains | none |
| `trusted_domains` | up to 200 domains | none |
| `learn_trusted_after` | 0–100 | 3 |
| `notify_sender` | true / false | true |
| `detection_types` | `card_number`, `iban`, `bank_account`, `national_id`, `passport_number`, `phone`, `email`, `date_of_birth` | the first five |
| `min_confidence` | 0–1 | 0.7 |
| `incident_severity` | `info`, `warning`, `critical` | critical when quarantined, warning when alerted |

## Limits

- **Attachments are not scanned**, only listed. The PII detector works on text, and attachment extraction (and OCR) is out of scope for now.
- **Messages over 10 MB** are scanned only up to the parser's limit.
- **A held message stays in the quarantine folder.** To release it, an administrator moves the file to the release folder. There is no console button for this yet.
- **A message with no recipients** is moved to quarantine without an event, because there is nothing to judge.
- **The agent must be running for mail to flow.** This is inherent to a pickup-folder filter: messages wait in the outbound folder until it is.
- **Not yet verified against a live relay.** Everything above is covered by unit tests (agent) and database/route tests (manager).

## Deploy order

1. Apply migration 0074.
2. Deploy the manager.
3. Deploy the agents.
4. Create an `email_dlp` policy.
5. Point the relay at the folders.
