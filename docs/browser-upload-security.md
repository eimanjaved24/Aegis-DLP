# Browser upload security: Phase 1

Phase 1 covers **detection, file identification, content classification, risk and warn-only policy evaluation**. It does **not** prevent uploads, and it does **not** confirm that an upload happened.

| You might assume | What Phase 1 actually does |
|---|---|
| An event means a file was uploaded | An event means a file was **selected** in a browser's file-picker dialog. The dialog may have been cancelled. `upload_status` is always `unknown`. |
| A "block" policy blocks uploads | A block decision is **recorded** (`policy_decision = block`) and raised as a warning. `effective_action` is `warn` or `monitor`, never `block`. `enforcement_status = block_not_supported`. The upload is not affected. |
| The destination is where the file went | The destination is the **host of the page** the browser was showing when the dialog closed, read from the address bar. That is where the user was, not proof of where bytes went. |
| A file with no findings is safe | Only a **completely scanned** file with no findings is `internal`. Unsupported, encrypted, oversized, changed, unreadable or partially scanned files are `unknown`, and the scan status says why. |

Code: `agent/Services/BrowserUploadSecurity.cs` (pure logic), `agent/Services/BrowserUploadDetector.cs` (signal, worker, queue, upload), `manager/server/src/lib/browserUploadSecurity.js`, `manager/supabase/migrations/0041_browser_upload_security.sql`, `manager/frontend/src/components/BrowserActivityPage.jsx`, `manager/frontend/src/components/BrowserUploadSecuritySettings.jsx`.

## 1. Before and after

**Before Phase 1.** `FileDialogWatcher` (UI Automation) recorded a filename with a monitored extension left in a Chrome, Edge or Firefox file-open dialog when it closed. The extension list came from the `block_file_copy` policy or a baseline. The address bar promoted the event to `high` confidence when the page was on a known cloud-storage host. The full address-bar text, including any query string, was written into `notes`. Each event became an `info` incident. There was no hash, no content inspection, no policy and no event id, so a resent event was stored twice.

**Phase 1** keeps that signal and adds, for each observation:

1. **Destination evidence.** The page host only: `http(s)` addresses, punycode, lowercase. The scheme, user info, port, path, query and fragment are discarded before anything is stored or logged. This fixes the old behaviour of logging full URLs.
2. **File metadata.** File name, extension, size, last-write time, a coarse location (`user_profile`, `local`, `network`, `removable`), and a path hash (`p-` plus 32 hex) for correlation. The full path stays on the endpoint unless `BrowserUploadReportFullPath` is set.
3. **SHA-256** of the bytes, with an explicit status.
4. **Content-aware classification** with the existing PII engine, for the formats listed in §4.
5. **Policy evaluation** under a dedicated `monitor_browser_uploads` policy, separating the decision from what was done.
6. **A risk score** whose factors add up to the score.
7. **Idempotent logging.** Each event has an `event_id` that the manager stores once.

### Pipeline and threading

1. **On the UI Automation thread.** `OnDetection` reads the address bar immediately, because the page can change a moment later. It then reduces the text to a host and calls a non-blocking `TryWrite` into a bounded channel (`BrowserUploadAnalysisQueueCapacity`, default 32).
2. **On one background worker.** The slow part runs off the UI Automation thread: metadata, hash, format detection, content scan, PII, classification, decision and risk (`BrowserUploadObservationProcessor`). The finished event goes into the durable encrypted queue.
3. **When the channel is full, or analysis throws.** The observation is still recorded, with `hash_status = not_attempted`, `hash_skip_reason = not_analyzed` and `content_scan_status = failed`. It is never dropped silently and never reported clean.
4. **Flush loop.** Batches go to `POST /api/agents/browser-upload-events`. A failed POST leaves the queue untouched for retry. The queue holds at most 20,000 events (`BrowserUploadEventQueue.MaxQueuedEvents`); beyond that, new events are refused and logged, like the other event queues.

## 2. Evidence model

| Field | Values | Meaning |
|---|---|---|
| `evidence` | `observed_file_selection` (always), `browser_page_observed`, `destination_inferred` | What was observed. `destination_inferred` means the page host is a known upload or file-sharing service (`UploadDomainMatchlist`). |
| `upload_status` | `unknown` | The only value. The schema, the API and the agent have no way to express "confirmed". |
| `destination_source` | `address_bar`, `none` | |
| `destination_confidence` | `none`, `low`, `medium` | `low` is any other site; `medium` is a known upload service. There is no `high`: nothing in Phase 1 confirms a destination. |
| `destination_category` | `known_upload_service`, `other`, null | |
| `confidence` (legacy) | `medium`, `high` | Kept for compatibility. `high` means the same as `destination_confidence = medium`. |

Host matching uses a dot boundary. `example.com` matches `files.example.com`, but not `notexample.com` and not `example.com.evil.net`. Unicode look-alikes, such as `drіve.google.com` with a Cyrillic `і`, are compared in punycode, so they never match the real name. `https://drive.google.com@evil.example/` is treated as `evil.example`.

## 3. Hashing

- SHA-256 reuses `FileContentHasher`. It streams 80 KB chunks from a pooled buffer, so memory use is constant whatever the file size.
- `hash_algorithm` is always `sha256`. `sha256` holds 64 lowercase hex characters, and is present **only** when `hash_status = completed`.
- Other statuses:

  | Status | When | `hash_skip_reason` |
  |---|---|---|
  | `skipped` | Over `BrowserUploadHashMaxBytes` (default 512 MB), or hashing disabled | `too_large`, `disabled` |
  | `failed` | The file couldn't be hashed | `gone`, `locked`, `access_denied`, `changed_while_hashing`, `not_regular_file`, `error` |
  | `not_attempted` | There was no usable path, or the observation was never analyzed | `path_unavailable` (for example a multi-select name without its folder, a device path or a relative path), `not_analyzed` |

  No empty or partial hash is ever reported.
- **Changed files.** Size and last-write time are compared before and after each attempt. A change triggers one retry (two attempts in total). If the file keeps changing, the hash is `failed` (`changed_while_hashing`) and the scan is `stale`.
- **Cache.** Results are cached by path, size, last-write time and policy for 10 minutes, up to 256 entries. Any metadata change misses the cache. Stale and timed-out results are never cached.
- **Links.** Symbolic links are resolved to their final target (the browser uploads the target), and only a regular file is read. `is_link` records that a link was followed. Folders and device namespace paths (`\\.\`, `\\?\`) are never opened.
- **What the hash proves.** It identifies the bytes that were hashed. It does not prove those bytes were uploaded.

## 4. Formats and content-scanning limits

Content is read **only while a `monitor_browser_uploads` policy is enabled**. Without a policy, files are hashed and typed, and `content_scan_status` / `pii_scan_status` are `not_enabled`.

Format is decided from the file's bytes (`FileTypeDetector`), not its extension. A content type that contradicts the extension sets `extension_mismatch`, for example an executable named `.pdf`.

| Format (detected) | Scanned? | How |
|---|---|---|
| Text, CSV, JSON | Yes | Bounded read of up to `BrowserUploadTextScanMaxChars` (default 4 M characters). Beyond that the result is `partial`. |
| DOCX, XLSX | Yes | The existing `OoxmlTextExtractors`: streamed, with ZIP entry, part-size, compression-ratio, worksheet and cell limits. Files over `BrowserUploadDocumentScanMaxBytes` (25 MB) are `too_large`. |
| PDF with a text layer | Yes | The existing `PdfTextExtractor`, limited to 500 pages and a 30 s budget. A PDF with **no** text layer is `unsupported_format` ("OCR is not performed"). A password-protected PDF is `encrypted`. |
| Empty file | Yes, trivially | `completed`, no findings |
| PPTX | **No** | `unsupported_format` |
| Legacy Office (`.doc`/`.xls`/`.ppt`) and password-protected OOXML (OLE2) | **No** | `unsupported_format` |
| ZIP and other archives | **No** | `unsupported_format`. Contents are not opened. |
| Images (PNG, JPEG, GIF) | **No** | `unsupported_format`. No OCR. |
| Executables / DLLs | **No** | `unsupported_format`. Never executed or loaded. |
| Anything else | **No** | `unsupported_format` |

Other statuses: `corrupt`, `unreadable` (gone, locked, denied or no path), `timeout` (over `BrowserUploadScanTimeoutSeconds`, default 30 s), `stale` and `failed`.

Safety rules that apply to every format:

- Nothing is executed or rendered.
- Macros and embedded objects are not run.
- No remote resource is fetched.
- No file content leaves the endpoint.

### Classification

| `classification` | Means |
|---|---|
| `restricted` | A checksum-validated finding (Luhn card, mod-97 IBAN), or bulk data (10 or more of one type). This is the existing `FileClassifier`. |
| `confidential` | Any other finding |
| `internal` | The **complete** scan found nothing |
| `unknown` | Not scanned, or only partly scanned, and nothing found. **Never treated as clean.** |

- `classification_basis`: `content`, `extension_only` (the extension is on the monitored list but the content wasn't classified) or `none`.
- `classification_evidence`: short codes only, such as `format:csv`, `pii:national_id:2`, `checksum_validated`, `bulk_pii`, `extension_mismatch:pdf->exe` or `scan:partial`.

## 5. PII detection and redaction

- **Engine.** The existing `PiiDiscoveryDetector`, with the same categories, confidence model, evasion normalization and test/sample suppression as PII discovery.
- **Categories.** `card_number`, `iban`, `bank_account`, `national_id` (CNIC), `phone`, `email`, `passport_number`, `customer_id`, `order_id`, `address` and `date_of_birth`.
- **Configuration.** The policy's `pii_detectors` (default: all of them) and `pii_min_confidence` apply. Custom regex and keyword rules from `pii_discovery` are **not** applied to browser uploads in Phase 1.
- **What is stored.** Only `pii_findings: [{type, count, max_confidence}]` and `pii_total`. No value, masked or not, is stored, sent, logged or shown.
- **What the manager refuses:**
  - any extra key on a finding;
  - free-text fields that contain a CNIC, an email address, a card-like digit run or an IBAN-like string;
  - a `destination_host` with a scheme, path or query.
- **`pii_scan_status`.** `completed`, `partial`, `not_performed` (no supported or readable content) or `not_enabled` (no policy). "No PII found" is only ever reported together with `completed`.

## 6. Policy: `monitor_browser_uploads`

A dedicated type: `block_file_copy` keeps its meaning unchanged. Targeting and precedence between policies of this type follow the existing resolver: the device policy beats the group policy, which beats the all-endpoints policy; ties are broken by the most recent `updated_at`, then by id. Changes reach the agent through the normal poll and refresh, and are cached in the encrypted `policy.json`. A change gives a new `resolved_hash`, and `policy_version` (the policy's `updated_at`) is recorded on every event.

`policies.browser_upload_config` (every key optional; defaults in brackets):

| Key | Values |
|---|---|
| `action` | `monitor` / **`warn`** / `block`. The decision for a violation. `block` is recorded only. |
| `scope` | **`monitored_extensions`** / `all_files` |
| `monitored_extensions` | Extensions [baseline: pdf, docx, doc, xlsx, xls, csv, txt, pptx, zip, rar, 7z]. Conflicts with `all_files`. |
| `min_classification` | **`confidential`** / `restricted` |
| `pii_detectors` | Built-in detectors [all]. An empty list is refused. |
| `pii_min_confidence` | 0–1 [0] |
| `pii_min_findings` | 1–100000 [1] |
| `blocked_file_categories` / `allowed_file_categories` | `document`, `spreadsheet`, `presentation`, `pdf`, `text`, `archive`, `executable`, `image`, `legacy_office`, `empty`, `unknown`. A category can't be in both lists. |
| `blocked_destinations` / `allowed_destinations` | Host names (subdomains included; no scheme, path or port), up to 500 each. A host in both lists, or an allowed host inside a blocked one, is refused. |
| `unknown_destination_action` | **`allow`** / `warn` / `block`. Used when no page host could be read. |
| `incomplete_scan_action` | `allow` / **`warn`** / `block`. Used when the content wasn't completely scanned. |
| `alert_min_risk` | 0–100 [50] |

Validation is the same in the console form, the API (`validateBrowserUploadConfig`) and the table (`browser_upload_config_is_valid`). Invalid or conflicting settings are refused with a specific message.

**No policy** (or a disabled one) is **not** an allow policy. Such events say `policy_source = none`, `decision_reason = no_policy`, `effective_action = monitor`, and content `not_enabled`. They keep the pre-Phase 1 behaviour: the same files are observed (the `block_file_copy` extension list or the baseline, as a fallback only) and medium- or high-confidence events still alert.

### Evaluation (deterministic; the first match wins)

1. Blocked destination → `action`
2. Blocked file category → `action`
3. Allowed destination → allow
4. Sensitive content: classification ≥ `min_classification` and `pii_total` ≥ `pii_min_findings` → `action`
5. Allowed file category → allow
6. Incomplete content scan → `incomplete_scan_action`
7. No page host observed → `unknown_destination_action`
8. Otherwise → allow (`default_allow`)

A violation under `action` is recorded as `warn`, or as `block` when `action = block`. Destination rules only match a host that was actually observed.

### Decision versus effective action

| `action` | `policy_decision` (violation) | `effective_action` | `enforcement_status` |
|---|---|---|---|
| `monitor` | `warn` | `monitor` | `not_requested` |
| `warn` | `warn` | `warn` | `not_requested` |
| `block` | `block` | `warn` | **`block_not_supported`** |
| (any, allowed) | `allow` | `monitor` | `not_requested` |

A rule-level `block` (from `incomplete_scan_action` or `unknown_destination_action`) gives the same `block_not_supported` status. `alert` is set when `effective_action = warn`, or when the risk is at or above `alert_min_risk`.

## 7. Risk

The risk score is a 0–100 policy heuristic, not a probability. Each factor counts once, and the factors always add up to the score.

| Factor | Points |
|---|---|
| Restricted content | 40 |
| Confidential content | 25 |
| Bulk personal data | 10 |
| Blocked destination | 20 |
| Known upload service | 10 |
| Page unknown | 5 |
| Blocked file category | 15 |
| Extension mismatch | 10 |
| Incomplete scan | 5 |

The largest possible total is exactly 100. Bands: low < 25 ≤ medium < 50 ≤ high < 75 ≤ critical.

## 8. Manager and console

- **Migration `0041_browser_upload_security.sql`** (forward-only, additive, idempotent):
  - adds the `monitor_browser_uploads` policy type and `policies.browser_upload_config` with a shape check;
  - adds the Phase 1 columns to `browser_upload_events`, including a unique `event_id`;
  - adds one consistency constraint. A legacy row has no Phase 1 values. A Phase 1 row must be complete and consistent: no upload confirmation, never an effective `block`, a block decision only with `block_not_supported`, a hash only with `completed`, findings that add up, `internal` only after a complete scan, and risk factors that add up;
  - adds indexes;
  - replaces the incident trigger.
- **Ingest.** `POST /api/agents/browser-upload-events` accepts both shapes in one batch. Legacy events are validated and inserted as before. Phase 1 events are fully validated and upserted on `event_id` with `ignoreDuplicates`, so a retry is not a duplicate. An invalid event rejects the whole batch with a message that names it.
- **Incidents.**
  - Legacy rows: unchanged (medium or high confidence produces an `info` incident).
  - Phase 1 rows: an incident only when `alert` is true. The summary always starts "File selected in a browser upload dialog (upload not confirmed)". A block decision reads "policy would block it (not enforced: upload blocking is not implemented in Phase 1)".
  - `action_taken` is always `logged`.
  - Severity: `critical` for risk band critical; `warning` for a block decision or band high; `info` otherwise.
- **Reads.** `GET /api/browser-upload-events` is open to all console roles and filters on endpoint, decision, classification, risk band, alert, confidence and dates. Admins see the full SHA-256, path hash and path. Other roles see a 12-character hash prefix and the file name only.
- **Policy writes.** Admin and super_admin only, in the UI and in the API (`requireRole`), as for every policy.
- **Browser Activity page.**
  - A banner states both limits: the upload is not confirmed, and nothing is blocked.
  - Columns: time, endpoint/user, browser, file (type, size, hash status, mismatch), content (classification, PII counts or scan status), page (host, category, confidence), decision ("block (not enforced)" and what was done), and risk.
  - Clicking a row shows the details: evidence, hash, scan detail, classification evidence, policy version and decision path, enforcement, and risk factors.
  - Includes loading, empty, error and retry states, plus a refresh button.
- **Policy form.** A "Browser upload security" section with the Phase 1 notice. Saving with any `block` setting asks for a confirmation that repeats it. Conflicts are shown live, and the policy version is shown when editing.

## 9. Deployment and compatibility

1. **Apply migration `0041_browser_upload_security.sql`** to the database first (after 0038–0040 if those are not applied yet). It is safe on a database that already holds browser upload rows. They keep their meaning, and the test suite covers that upgrade path.
2. **Deploy the manager server.** Old agents keep working: their events are accepted as legacy rows.
3. **Update agents.** A Phase 1 agent talking to a manager without 0041 gets a 500 on insert. Its events then stay queued, encrypted, until the manager is upgraded, so nothing is lost. Events queued by an old agent before the upgrade are sent as legacy events.
4. **Create a `monitor_browser_uploads` policy** to turn on content scanning and evaluation.

Agent options in `appsettings.json` (all optional):

- `BrowserUploadHashMaxBytes`
- `BrowserUploadTextScanMaxChars`
- `BrowserUploadDocumentScanMaxBytes`
- `BrowserUploadScanTimeoutSeconds`
- `BrowserUploadAnalysisQueueCapacity`
- `BrowserUploadReportFullPath`

The defaults are sized for low-memory endpoints: one file is analyzed at a time, hashing uses constant memory, and text and documents are capped as listed in §4.

## 10. Tests

| Suite | Command | Result |
|---|---|---|
| Agent: browser upload | `dotnet test EndpointDlp.Agent.Tests --filter FullyQualifiedName~BrowserUploadSecurityTests` | 58 passed |
| Agent: all | `dotnet test EndpointDlp.Agent.Tests` | 1330 passed (1272 before this change) |
| Server: browser upload | `node --test test/browserUploadSecurity.test.js test/browserUploadConfigForm.test.js` (in `manager/server`) | 21 passed |
| Server: all | `npm test` (in `manager/server`) | 433 passed (412 before this change) |
| Console | `npm run lint && npm run build` (in `manager/frontend`) | Pass. One pre-existing lint warning in `useAuth.jsx` and the existing chunk-size notice. |

What the tests cover:

- **Agent:**
  - SHA-256 against independent digests ("abc" FIPS vector, empty file, a 3 MB random file);
  - the size limit, missing, locked, folder and unusable paths;
  - cache invalidation, a file changing once (retried) and a file that keeps changing (stale);
  - PII categories and counts with no values in the output, checksum-validated content becoming restricted, detector selection and minimum confidence;
  - DOCX, XLSX and PDF;
  - an image-only PDF, PNG, OLE2, ZIP, executable and corrupt DOCX;
  - the text and document limits and extension mismatch;
  - behaviour without a policy;
  - URL and secret stripping, look-alike hosts and destination rules;
  - settings defaults and fallbacks, and scope;
  - every precedence step, and the three actions;
  - **the Phase 1 invariant over 756 combinations of settings, files and destinations** (never an effective block, `block_not_supported` exactly for block decisions, never "confirmed" or "was blocked");
  - risk arithmetic;
  - an end-to-end synthetic observation;
  - the queue round trip, legacy queue lines, the bound and wire names.
- **Contract.** The agent test writes `manager/server/test/fixtures/browser-upload-agent-events.json` from the real agent pipeline. The server test posts it through the real route into PGlite.
- **Server:**
  - config validation and conflicts;
  - event validation, including forged blocks and confirmations, raw PII, bad hashes and enums;
  - legacy events;
  - idempotent ingest, incidents, and refusal at table level;
  - policy delivery and hash change;
  - redaction by role;
  - vocabularies shared between the agent, server and migration;
  - **migration upgrade from 0040 with an existing row**.
- **Form.** The console form's config round-trips through the API validation.

**Local Supabase stack (2026-10-12).** Supabase CLI, Postgres 17, scratch project:

- **Migrations.** 0001–0040 applied; a pre-Phase 1 row was inserted; then 0041 was applied with `supabase migration up --local`. The legacy row and its incident were kept. 0041 re-applies cleanly.
- **Ingest.** The agent-produced fixture events were posted through the running manager server into PostgREST: 9 rows stored, a resend added nothing, and a forged `effective_action = block` was refused with a 400.
- **A bug the tests had missed.** This run found that `jsonb` values had been sent JSON-encoded. PostgREST stores those as jsonb strings, so the shape check refused them. The bug is fixed, and a regression test now pins it.
- **Headless Edge console walkthrough (23 checks).** Covered: admin login with TOTP; the policy form's no-blocking notice, live conflict and invalid-host feedback, and the block confirmation; the stored settings and version after a page reload; the Browser Activity badges, details, full hash for admin, decision filter, and the error-and-retry state; and for the read-only user, the redacted hash, no "New policy" button, and 403 on direct `POST` / `PATCH /api/policies`.
- **Policies list refresh.** The list updates only through realtime, and in this local stack it did not refresh after saving until the page was reloaded. That behaviour existed before this change.

**Integration boundary.** Every file-picker observation in the tests is **synthetic**: a `BrowserFileDialogDetection` built in code, plus temporary files. No live browser upload was performed or observed, so the UI Automation signal itself was not exercised by this work. It is unchanged apart from the scope predicate.

## 11. Known limitations

- **Selection, not upload.** The dialog closing with a file name cannot be told apart from a cancel. Drag-and-drop uploads, paste uploads, uploads from web apps that don't use the native dialog, and uploads by other browsers are not observed.
- **Destination.** The address bar is read when the dialog closes. It is unknown when the bar can't be read: a different window layout, kiosk mode or full screen. Single-page apps can upload to a host other than the page's.
- **Scanning gaps.** PPTX, legacy and encrypted Office files, archives and images (no OCR) are not scanned. A text file is scanned only up to the character limit. Custom `pii_discovery` rules are not applied.
- **Multi-select.** File names without a folder can't be hashed or scanned (`path_unavailable`).
- **In-flight observations.** An observation still waiting in the in-memory analysis channel when the agent stops is lost. Queued events are not.

## 12. Phase 2: actual prevention (not implemented)

Blocking needs a mechanism that sees the upload itself, inside the browser, before it is sent:

- **Managed browser extension (recommended).** Chrome and Edge allow a force-installed, policy-managed MV3 extension. It can intercept `<input type=file>` change events, drag-and-drop and paste. It can identify the real request target (`webRequest` / `declarativeNetRequest`, which can observe and cancel requests by URL but not inspect bodies in MV3), and ask the agent for a decision over native messaging, using the same evaluator. Firefox needs its own enterprise-policy-installed extension.
- **Endpoint proxy / TLS inspection.** Can see request bodies, but needs a trusted root certificate, breaks pinned apps and is heavy. Not consistent with this agent's current architecture.
- **Browser enterprise policies (`URLBlocklist`, `AllowFileSelectionDialogs`).** Coarse: they block sites or all file dialogs, not specific files.

Remaining work for Phase 2:

- the extension and native-messaging host;
- a decision protocol with timeouts and fail-open/fail-closed policy;
- an `upload_confirmed` evidence source (a request that completed) and a schema change to allow it;
- `effective_action = block` with verified enforcement, and new enforcement statuses;
- user notification UX;
- extension tamper detection.
