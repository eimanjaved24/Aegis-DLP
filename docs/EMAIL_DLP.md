# Outbound email DLP

Policy type `email_dlp` (migrations 0074, 0083 and 0090). The agent scans outgoing mail for sensitive data. If the data is addressed to a domain the organisation does not trust, the agent holds the message (or flags it) and tells the sender.

Outgoing mail reaches the agent in two ways:

- a **pickup folder**, the way many relays already hand off messages (below);
- **Gmail on the web**, checked by the browser extension before the message is sent (see [Gmail pre-send blocking](#gmail-pre-send-blocking)).

There is no Gmail API or Microsoft Graph integration: neither API can stop a message before it is sent.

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

## Gmail pre-send blocking

The browser extension (version 1.1.0 and later) holds Gmail's **Send** press (the button, or Ctrl/Cmd+Enter) in a compose or reply window. It reads the recipients, subject and body of that window and asks the agent. The agent applies the same `email_dlp` policy as the pickup folder: the same detection types, confidence, and internal, trusted and learned domains.

| The message | What happens | Event |
|---|---|---|
| No sensitive data | Sent. Each recipient domain counts toward learned trust. | none |
| Sensitive data, every recipient trusted | Sent. | `released` |
| Sensitive data, an untrusted recipient, action `alert` | Sent. | `alerted`, incident |
| Sensitive data, an untrusted recipient, action `quarantine` | **Not sent.** A notice in the compose window names the kinds of data and the untrusted domains. | `blocked`, incident (critical) |

Only sensitive data is stopped. If the agent or the native host cannot be reached, or does not answer within 10 seconds, the message is sent. Editing a blocked message and pressing Send again checks it again.

Events carry `channel: gmail_web`. As for the pickup folder, no address, subject or body text reaches the manager. The Email DLP page has a Channel column and filter.

Limits:

- Gmail on the web only, in Chrome or Edge with the extension installed (managed PCs). The Gmail mobile apps and other mail clients are not covered.
- Body text past 40,000 characters is not checked.
- Attachments are not read here. They are checked by the upload protection when they are attached.
- Gmail's page markup is not a stable API. The extension finds the Send button, recipients and body with the selectors Gmail uses today, and a Gmail redesign may need an extension update.
- The sender's own address is left out of the recipients (taken from the page title and the From field).

## Central engine

Since migration 0090 the central security engine reads these events as module `email_dlp`. A quarantined, blocked or alerted message is medium severity; a message to trusted recipients is informational.

A Gmail event also carries the Windows account that runs the browser, so it can be linked to the same user's other violations. This needs `monitor_user_activity` to be on. Mail from the pickup folder has no user.

Only the domain (when there is exactly one untrusted domain), the kinds of data and counts are passed on.

## Deploy order

1. Apply migrations 0074, 0083 and 0090. Older agents keep working: they never send `blocked`, `channel` or the user fields.
2. Deploy the manager. An older manager refuses events that carry the user fields, so it must come before the agents.
3. Deploy the agents.
4. Create an `email_dlp` policy.
5. Point the relay at the folders, and/or update the browser extension to 1.1.0 for Gmail.
