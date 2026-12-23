# Central Security Event Schema (version 1)

Status: **Phase 1 implemented and tested** (canonical model, normalizers, validation, idempotent persistence).
The ingestion routes do not feed it yet (Phase 2). Nothing here has been applied to hosted Supabase.

Code: `manager/server/src/lib/central/` · Migration: `manager/supabase/migrations/0059_canonical_security_events.sql`

## 1. What a canonical event is

A canonical event is a **source-neutral, privacy-minimised projection of one source row**. It is written by the
manager, never by an agent. The source row (in `file_events`, `usb_device_events`, ...) is unchanged and remains
the forensic evidence; the canonical event points back at it.

One canonical event per source row: `unique (source_table, source_row_id)`. `source_row_id` is the source table's
own primary key, because several sources have no agent `event_id` (`file_events`, `screen_text_events`,
`file_classifications`) or a nullable one (`print_events`, `pii_scan_events`, clipboard, phishing, browser).
`event_id` is a UUIDv5 of `"<source_table>:<source_row_id>"`, so re-normalising a row always yields the same id.

## 2. Columns

`R` = required, `O` = optional (NULL when the source does not have it).

| Column | R/O | Notes |
|---|---|---|
| `event_id` | R | PK, deterministic (above) |
| `schema_version`, `normalizer_version` | R | both 1 today; bump `schema_version` on a breaking change to the shape |
| `source_module` | R | `file_activity, file_classification, pii_discovery, clipboard, screen_text, print, usb, bluetooth, browser_upload, phishing_url, phishing_email, screenshot, network, user_activity` |
| `source_table`, `source_row_id` | R | the source reference; unique together |
| `source_event_id` | O | the agent-issued event id where the source has one |
| `event_type` | R | namespaced, e.g. `file.copy`, `usb.connected`, `network.dns_query`, `session.logon`; unknown source types become `other.unknown` (raw type in `metadata.source_event_type`, flag `unknown_event_type`) |
| `event_timestamp` | R | the source's own clock; falls back to receipt time if unusable (flagged, original kept in `metadata.original_event_timestamp`) |
| `ingestion_timestamp` | O | when the source table recorded the row (`phishing_url_events.received_at` added by 0076). NULL flags `ingestion_time_unknown` |
| `normalized_at` | R | DB-assigned; when the canonical row was written |
| `endpoint_id` | R | the platform's device identity (the conceptual `device_id`); FK to `endpoints`, cascade |
| `user_id`, `user_sid`, `windows_session_id` | O | see §3; `user_id` is the UEBA form (`domain\user`, lower-case) |
| `user_attribution`, `attribution_basis`, `attribution_confidence` | R | see §3 |
| `process_id`, `process_name` | O | base name only, never a path |
| `file_content_hash` | O | SHA-256 from the source, 64 lower-case hex |
| `file_path_hash` | O | `fp1-` + 128 bits of SHA-256 of the normalised path (below) |
| `file_extension`, `file_location_type` | O | |
| `source_address/port`, `destination_address/port`, `destination_host` | O | `inet`; inbound connections are oriented remote -> local; a DNS lookup's `destination_host` is the queried name |
| `classification` | O | only where the source states one: `public/internal/confidential/restricted` |
| `source_risk_score` (0-100), `source_risk_band`, `source_decision` | O | **as the source reported them**, never recomputed |
| `risk_indicators` | R | up to 16 vocabulary tokens (`blocked`, `source_alert`, `pii:card_number`, `rule:net_blocked_ip`, ...). No values |
| `severity`, `severity_basis` | O | NULL until Phase 4 is switched on (`CENTRAL_CLASSIFICATION_ENABLED`); then the unified severity, with `severity_basis` = `rules_v<n>` |
| `correlation_id` | O | **NULL in Phase 1.** Set by the correlation engine in Phase 5 |
| `quality_flags` | R | every judgement the normalizer made about the row (below) |
| `metadata` | R | scalars only, <= 4 KB, plus `source_keys` (string ids such as `attempt_id`, `connection_key`, `device_key`, `session_key`) |

Not supported, deliberately: **`tenant_id`**. The platform has no tenant concept (one organisation per
deployment). It is not faked.

### File identity (`file_identity` in the assignment)
Expanded into indexed columns instead of one JSON blob: `file_content_hash`, `file_path_hash`, `file_extension`,
`file_location_type`. **No path and no file name is stored.**

`file_path_hash` = `fp1-` + first 32 hex of `sha256(normalised path)`, where normalising is: `/` -> `\`, collapse
repeated `\` (keeping a leading `\\` for UNC), trim a trailing `\`, lower-case. Two sources that write the same
path differently get the same hash. It is a pseudonym, not a secret: the source rows (RLS-protected) still hold the
path. Limits: 8.3 short names, symlinks and junctions are not resolved.

Known gap: **browser upload events normally carry no path** (the agent nulls `selected_file_path`), so
`file_path_hash` is NULL for them and they match other sources on `file_content_hash` only. The agent's own
`path_hash` (algorithm not defined server-side) is kept as `metadata.agent_path_hash`; it is *not* comparable with
`file_path_hash`.

## 3. User attribution

The model keeps the strength of an identity visible so a later phase cannot treat a guess as a fact.

| `user_attribution` | `attribution_basis` | `attribution_confidence` | Where it comes from |
|---|---|---|---|
| `confirmed` | `session_token` | high | `user_activity_events` with `user_resolution = session_token` |
| `confirmed` | `process_token` | high | browser upload / browser phishing (`user_attribution = process_token`); network `process_user_status = resolved` |
| `confirmed` | `session_query` | medium | `user_activity_events` with `user_resolution = session_query` (a name, no SID) |
| `inferred` | `console_session` | medium | USB: the user of the active, unlocked console at plug-in; webcam: the console user when the phone or camera was seen |
| `inferred` | `event_user_name` | medium | clipboard, screen text, print, screenshot: the name the agent reported |
| `inferred` | `console_user_at_event_time` | low | `file_events.user_name` ("attribution, not proof of who acted", migration 0023) |
| `device_level` | `none` | none | the source has no user concept: PII scan, file classification, Bluetooth, e-mail phishing, rows from before migration 0058 |
| `unresolved` | `not_reported` | none | the source could have named a user and did not (no console user, token unreadable, status other than resolved) |
| `unresolved` | `service_account` | none | SYSTEM / LOCAL SERVICE / NETWORK SERVICE or a service SID: the machine, not a person |
| `unresolved` | `invalid_identity` | none | a name that is not a usable identity |

The confidence column is a **conservative initial model, not a measurement**; it is a lookup in
`constants.js` (`ATTRIBUTION_BASES`) and can be tuned there. Database CHECKs guarantee consistency: confirmed/
inferred always has a `user_id`; device-level/unresolved never has `user_id` or `user_sid`; confidence is `none`
exactly when the identity is device-level or unresolved.

## 4. Quality flags
`user_unresolved, service_account, identity_inferred` (identity) ·
`timestamp_missing, timestamp_future, timestamp_implausible` (event clock; shared with UEBA) ·
`ingestion_time_unknown` · `unknown_event_type` · `source_value_dropped` (e.g. an address that was not an IP).
Nothing is corrected silently.

## 5. What is deliberately NOT carried

File paths and names (only hashes), URLs, masked PII values, document names, printer names, e-mail subjects and
attachment names, window titles, executable paths, raw USB/Bluetooth serials and addresses, rule names, per-finding
detail. Enforced three ways: the normalizers never read those fields into the output; `validateCanonicalEvent`
rejects unknown fields and forbidden metadata keys; the table's CHECK rejects the forbidden metadata keys even if
application code regresses. Tests plant such values in every source and scan the stored canonical rows.

## 6. Per-source mapping

| Source table | Module / `event_type` | Identity basis | Notable carried fields |
|---|---|---|---|
| `file_events` | `file_activity` / `file.<create,delete,rename,modify,move,copy>` | console_user_at_event_time | content hash, path hash, ext, location; `source_path_hash`/`old_path_hash` for copy/move/rename |
| `file_classifications` | `file_classification` / `file.classified` | none | path hash, `classification`, risk score |
| `pii_scan_events` | `pii_discovery` / `pii.detected` | none | path hash, `pii:<type>`; no masked value |
| `clipboard_events` | `clipboard` / `clipboard.<copy,paste,paste_blocked>` | event_user_name | destination process, sensitivity -> classification, indicators |
| `screen_text_events` | `screen_text` / `screen_text.detected` | event_user_name | foreground process, indicators |
| `print_events` | `print` / `print.<allowed,blocked,attempted>` | event_user_name | decision, risk, `enforcement_incomplete`, `possible_leakage` |
| `usb_device_events` | `usb` / `usb.<connected,removed,...>` | console_session | device class/ids/serial *hash*, `source_keys.device_key`, `connection_id` |
| `bluetooth_device_events` | `bluetooth` / `bluetooth.<...>` | none | transport, categories, risk |
| `browser_upload_events` | `browser_upload` / `browser.upload_selected` | process_token | **content hash**, destination host, classification, browser process |
| `phishing_url_events` | `phishing_url` / `phishing.url_detected` or `phishing_email` / `phishing.email_detected` | process_token (browser) / none (e-mail) | destination host, match type, brand |
| `screenshot_events` | `screenshot` / `screenshot.<...>` | event_user_name | process, signals, `screenshot_correlation_id` |
| `network_events` | `network` / `network.<...>` | process_token | addresses/ports, destination host, process, `rule:<id>` indicators |
| `user_activity_events` | `user_activity` / `session.*`, `activity.*`, `app.usage` | session_token / session_query | process name, durations, `session_key` |
| `webcam_events` (migration 0085) | `webcam` / `webcam.<phone_detected,camera_device_detected,monitoring_started,monitoring_stopped,unavailable,detection_error>` | console_session | detected class, model confidence and version, recurrence count, status reason; `source_alert` when the policy raised an incident |
| `email_dlp_events` (migration 0090) | `email_dlp` / `email.<quarantined,blocked,alerted,released>` | process_token for Gmail, else none | channel, one untrusted domain or a count, kinds of data, counts; no address, subject, sample or message hash |

## 7. Backward compatibility
Additive only. No existing table, trigger, function or policy is altered (a test asserts the migration contains no
`ALTER`/`DROP` of a non-`canonical_` object and no trigger). Existing agents are unaffected: they do not know the
canonical layer exists. Rows from before migrations 0057/0058 normalise (device-level identity).

## 8. Access control
`canonical_security_events` and `canonical_event_rejections`: SELECT for `admin`, `auditor`, `super_admin`
(through `session_meets_role_requirements()`, so the MFA/aal2 rules for admin and super_admin still apply);
**`read_only` reads nothing**, like `ueba_events`, because these rows carry user attribution. No role but the
service role can write; the SQL functions are executable by `service_role` only.

## 9. Retention
`canonical_events_prune(p_before, p_batch)` (service role) deletes events older than `p_before` in bounded batches
and old rejection records; it refuses a cutoff inside the last day. **Phase 5/6 must extend it to keep every event
that supports an open or recent incident** once correlation evidence references canonical events. No scheduler is
added in Phase 1 (an operator or later phase calls it).
