# Browser upload security

Two layers:

- **Phase 1 (Part A):** the agent observes files selected in browser file dialogs. It hashes and classifies them, and evaluates a policy. It never stops an upload.
- **Phase 2 (Part B):** a managed Chrome / Edge extension withholds selected files from the page until the agent decides, so supported uploads can really be **blocked**. Phase 2 is off unless a policy sets `enforcement: extension`.

| You might assume | What actually happens |
|---|---|
| An event means a file was uploaded | **Never confirmed.** No mechanism observes a remote server receiving a file. An allowed upload's outcome is always `unknown`. `prevented` (Phase 2) means the extension kept the file from the page, so that attempt could not send it. |
| A "block" policy blocks every upload | **Phase 2 only, supported paths only:** file inputs, drag and drop, and paste in pages of Chrome / Edge with the extension. Phase 1 rows and uncovered paths are recorded only (`block_not_supported`, or "not covered"). |
| "Blocked" can be claimed by anything | A row is `blocked` only if the extension reported "withheld" **with the agent's decision token** for that attempt. The API and the table refuse anything else. |
| The destination is where the file went | Phase 1: the page host from the address bar. Phase 2: the origin of the frame the file was handed to. Neither proves where a request went. |
| A file with no findings is safe | Only a **completely scanned** file with no findings is `internal`. Anything not fully scanned is `unknown`, and the policy decides (`incomplete_scan_action`). |

Code:

- **Phase 1:** `agent/Services/BrowserUploadSecurity.cs`, `agent/Services/BrowserUploadDetector.cs`.
- **Phase 2:**
  - `browser-extension/src/` (the extension);
  - `agent/Services/BrowserNativeHost.cs` (native-messaging host);
  - `agent/Services/BrowserExtensionBroker.cs` (pipe server);
  - `agent/Services/BrowserExtensionProtocol.cs` (protocol);
  - `agent/Services/BrowserUploadAttempts.cs` (decisions, states, events).
- **Manager:** `manager/server/src/lib/browserUploadSecurity.js` and migrations `0041`, `0042`.
- **Console:** `manager/frontend/src/components/BrowserActivityPage.jsx`, `BrowserUploadSecuritySettings.jsx`.

---

# Part A: Phase 1 (file-dialog observation)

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

The installed service runs in Session 0 and cannot see any user's windows. There, the dialog watcher and the address-bar read run in the per-session helper (`BrowserHelperSensors`), only while a `monitor_browser_uploads` policy is enabled. The helper sends the selected paths and the page's host over its pipe; `BrowserUploadDetector.OnHelperFiles` checks the browser belongs to that session, applies the scope, and continues at step 2. Step 1 below is the in-process path, used only by an agent started by hand in a user session.

The dialog's name field usually holds a name only: no folder, and no extension either while Explorer hides known extensions (the Windows default). `FileDialogPathResolver` looks the name up in the newest entries of the user's own recent-files list (`OpenSavePidlMRU`), which the dialog updates when Open is clicked. If that finds nothing (for example, the dialog was cancelled), the bare name is kept: without an extension it is outside the `monitored_extensions` scope, and without a folder it can't be hashed or scanned.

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

---

# Part B: Phase 2 (enforcement with the managed browser extension)

## B1. What can and cannot be blocked

Supported browsers: **Google Chrome and Microsoft Edge, version 120 or later** (MV3, `minimum_chrome_version` 120), with the Aegis-DLP extension force-installed and the native host registered. Tested on **Microsoft Edge 155** and **Chromium 151** (Playwright's build).

| Upload path | Intercepted? | How |
|---|---|---|
| `<input type=file>`, including a native `<form>` post, `fetch` / XHR uploads started from the input's `change` handler, multiple files, and inputs created dynamically | **Yes, blocked before upload.** Tested in both browsers. | The selection is taken out of the input before page code sees it. |
| Drag and drop onto a page element (not onto an `<input type=file>`; that case counts as the input) | **Yes.** Tested in both browsers. | The trusted `drop` event is cancelled before the page's handlers run. |
| Paste of files (`paste` with `clipboardData.files`) | **Implemented, not verified in a real browser.** | Same as drop. Pasting into the OS clipboard during tests was avoided. |
| An input inside a **closed** shadow root | **No.** Tested: the upload goes through and no attempt is recorded. | Its events are retargeted, so the extension can't see the input. |
| File System Access API (`showOpenFilePicker`) | **No** | No input or drop event exists. |
| Files a page already holds (IndexedDB, OPFS, an earlier selection, data generated by the page), and uploads from workers | **No** | |
| Browsers without the extension (other browsers, other profiles, the extension removed by an administrator) | **No** | Visible as missing coverage in the console. |
| Pages that aren't `http(s)` (`file:`, browser pages), and the browser's own features | **No** | |

**How the block works.** At `document_start`, before any page script, a content script registers capture listeners on `window` for `input`, `change`, `drop` and `paste`. For a trusted file selection it:

- copies the `File`s;
- empties the input (`input.value = ""`);
- stops both events.

The page never sees the selection. A form posted in the meantime has no file (the submit is held, with a message), and no request can contain it. On **allow**, the files are put back (`input.files = ...`) and `input` / `change` are dispatched again. Drop and paste work the same way: the original event is cancelled, and allowed files are re-dispatched in a new `DragEvent` / `ClipboardEvent`. Because the page never had the file, a **block cannot have sent any bytes**. Nothing is monkey-patched and no script runs in the page's own world.

The extension shows **"Upload blocked"** only after verifying that none of the selected files is in the input (for drop and paste, the event was cancelled first). It then reports `withheld`, and if verification fails it reports `withhold_failed`.

## B2. Components and trust boundaries

```
page ──(DOM events only)──> content script ──runtime messages──> service worker
   ──native messaging (stdin/stdout)──> native host (EndpointDlp.Agent.exe, user's session)
   ──named pipe \\.\pipe\AegisDlp.BrowserBroker──> agent service (LocalSystem, Session 0)
   ──existing authenticated API──> manager
```

| Boundary | Protection |
|---|---|
| **Page ↔ extension** | Pages can't message the extension: there is no `externally_connectable`. Only trusted (user) events start an attempt, and the extension's own re-dispatched events are marked and ignored. The frame origin comes from the browser (`sender.origin`), not the page. UI lives in a **closed** shadow root. |
| **Extension ↔ host** | The browser launches the host only for the extensions in the manifest's `allowed_origins`. The host also checks the origin it was launched for against `Agent:BrowserExtensionAllowedIds` and exits otherwise. |
| **Host ↔ agent** | Pipe ACL: SYSTEM full; INTERACTIVE logons read and write but can't create instances; NETWORK denied. The service creates the first instance at startup, so nobody can squat the name. The agent accepts a client only if its **process image** is in `Agent:BrowserHostAllowedPaths` (by default the agent executable, which is the host) and it is in a user session. The host connects only to a pipe served from **Session 0** (`BrowserBrokerRequireService`, read from `appsettings.json` beside the executable, never from the environment). |
| **Files** | The agent analyzes a path only if the browser's user can open it. It checks by **impersonating the pipe client**. |
| **Decisions** | Each decision carries an HMAC token: a per-agent-process key over the attempt, decision, effective action, policy version and expiry. The extension can't turn a block into an allow that counts, because an outcome is verified against the agent's own decision and token. |
| **Agent ↔ manager** | Unchanged: the agent API token over the existing API. The manager rejects inconsistent or forged states; the table enforces the same rules. |

Never in the extension: enrollment tokens, API keys, signing keys or database credentials. The manifest's `key` is a **public** key; it only fixes the development extension id.

## B3. Protocol v1

The framing is the same on both hops: a 4-byte little-endian length, then UTF-8 JSON of at most **64 KB**. Every message is `{"v":1,"type":...}` plus its own fields only. Unknown types, unknown fields and out-of-range values are refused (`invalid_message`). Another `v` gets `unsupported_version`. Nothing from a message body is logged.

**Extension → host**

| Type | Fields |
|---|---|
| `hello` | `browser` (chrome / edge), `browser_version`, `extension_version` |
| `evaluate` | `id` (UUID, the attempt / correlation id), `mechanism` (file_input / drag_drop / paste), `frame` (top / subframe), `origin` (null when opaque), `top_origin`, `files[]`, `observed_at` |
| `outcome` | `id`, `token`, `outcome`, `detail`, `at` |
| `fallback_report` | the attempt, plus `reason` (host_unavailable / agent_unavailable / decision_timeout), `fallback_mode`, `outcome` (must match the mode) |
| `ping` | |

Each entry in `files[]` is `{name (no path), size, last_modified, mime, sha256 (files up to 32 MB)}`.

**Host → agent**

- `host_hello` (`host_version`, `extension_origin`, browser and extension versions).
- The extension's messages, with `evaluate.candidates`: per file, up to 4 paths **the host observed** in the browser's file dialog. An extension can never send `candidates`.

**Agent → host → extension**

| Type | Fields |
|---|---|
| `hello_ack` | `agent` (connected / unavailable), `config` (`policy_active`, `enforcement`, `fallback_mode`, `decision_timeout_ms`, `warn_mode`, `policy_version`) |
| `config` | pushed within 5 s of a policy change |
| `decision` | `id`, `decision`, `effective_action`, `reasons[]`, `message` (sanitized: categories and counts only), `risk_score`, `policy_version`, `decided_at`, `expires_at` (60 s), `token`, `files[]` (per-file decision, classification, scan status, file identity, PII counts) |
| `ack` | |
| `error` | `code`: invalid_message, unsupported_version, agent_unavailable, busy, rate_limited, unknown_attempt or internal_error |
| `pong` | |

**Limits:**

- 32 files per attempt;
- 60 evaluations per minute and 4 concurrent per connection;
- 2 analyses at a time agent-wide;
- 512 pending attempts;
- an outcome window of 2 minutes;
- a replayed attempt id is refused.

There is no message that runs a command, reads arbitrary files, returns file content or changes policy.

## B4. Decision flow

1. The content script withholds the files, computes SHA-256 in the browser (files up to 32 MB), and asks the service worker.
2. The worker sends `evaluate` and waits up to `decision_timeout_ms`.
3. The host adds dialog-path hints and forwards the message.
4. The agent:
   - **Path:** uses a hint only if it is a usable full path, has the browser's file name, size and last-modified time (±2 s), and the browser's user can read it.
   - **File identity:** `verified_hash` when the browser's SHA-256 equals the agent's hash of that path, and `metadata_match` without a browser hash. `mismatch` means the file changed after selection: the scan is marked **stale**, so it is never decided on stale content and the policy's `incomplete_scan_action` applies. `unverified` means no usable path (drag and drop, paste, no dialog observed): content isn't analyzed and the scan is incomplete.
   - **Analysis:** the same Phase 1 hashing, format detection, extraction and PII engine (Part A).
   - **Policy:** the same `monitor_browser_uploads` evaluation, plus a **`max_file_size_mb`** rule (`file_too_large`). A blocked top-level host also blocks an upload widget framed inside it. An opaque origin is an unknown destination. Out-of-scope files (Part A §6 scope) are allowed without analysis and not recorded.
   - **Attempt decision:** the strictest file decision.
   - **Effective action:** `monitor` unless the policy is active with `enforcement: extension` and `action` isn't `monitor`; otherwise the decision itself.
5. The extension applies the result:
   - `block`: keep the files back, then show "Aegis-DLP blocked this upload: \<reason\>".
   - `warn`: with `confirm` (the default), ask "Upload anyway / Cancel upload", with Cancel focused. With `notify`, hand the files over and show the notice.
   - `allow` / `monitor`: hand the files over.
6. The extension reports the outcome with the token. The agent classifies it against its own decision (B6) and queues one event per in-scope file.

**Changed or stale state.** A decision expires after 60 s, and the extension doesn't apply an expired one. A policy change is pushed to connected hosts. Each event records the `policy_version` it was decided under. An agent restart invalidates outstanding tokens, so their outcomes are recorded as unverified.

## B5. Fallback: `fail_open` / `fail_closed`

Fallback applies when the native host is missing, the agent is unreachable or busy, or no decision arrives within `decision_timeout_ms` (1–60 s, default 15 s).

| Setting | Behaviour |
|---|---|
| `fail_open` (default) | The files are handed to the page. The attempt is recorded as `fallback_allowed`. |
| `fail_closed` | The files are kept back, with "Aegis-DLP could not check this file … the upload was stopped" and a **Try again** button (at most 3 retries). The attempt is recorded as `fallback_blocked`. |

- **Before the agent has ever answered,** the extension uses its enterprise-managed `fallback_mode` (`managed_schema.json`), and otherwise fail-open.
- **Late decisions** that arrive after a timeout are ignored by the extension. The agent records the attempt with `decision_timeout` in its history.
- **When the agent is down,** fallback reports are queued in the extension (at most 100) and sent once it reconnects.
- **A fail-closed stop is not a verified block.** Its incident is `logged`, not `blocked`.
- **No hanging:** the host answers `agent_unavailable` at once when the pipe is down. The content script has its own safety timeout, and inputs are never left disabled.
- **Coverage:** fail-closed protects only the paths in B1, and only in browsers with the extension.

## B6. Event states and enforcement status

`state_history` is a list of `{state, at}` entries. It is validated by the agent, the API and the table (`browser_upload_history_is_valid`).

```
file_selected -> upload_attempt_observed -> decision_requested -> decision_returned -> upload_blocked
                                         \-> enforcement_unavailable -> upload_blocked | upload_allowed_to_proceed
                       decision_requested/decision_returned -> decision_timeout -> upload_blocked | upload_allowed_to_proceed
                       decision_returned -> enforcement_failed | upload_outcome_unknown
                       upload_allowed_to_proceed -> upload_outcome_unknown
```

Terminal states are `upload_blocked`, `upload_outcome_unknown` and `enforcement_failed`. **`upload_completed` is reserved and can't be reached.** See B7.

`upload_status` is `prevented` exactly when the state is `upload_blocked`, and `unknown` otherwise.

| `enforcement_status` | Meaning |
|---|---|
| `blocked` | Decision block, outcome `withheld`, **token verified**. The incident action is `blocked`. |
| `warned_cancelled` / `warned_proceeded` / `warned_notified` | A warning, and what the user did |
| `allowed` / `monitor_only` / `not_enforced` | Handed over, by an allow decision, monitor mode, or no enforcement respectively |
| `fallback_blocked` / `fallback_allowed` | No decision; the fallback was applied |
| `enforcement_failed` | Withhold or release failed, or the files were released despite a block or a pending confirmation. Severity critical. |
| `outcome_unverified` | "Withheld" reported without this decision's token. **Never counted as blocked.** |
| `outcome_not_reported` | No outcome within 2 minutes |
| `superseded` | A new selection replaced this one before it was settled |

## B7. Upload completion

No Phase 2 mechanism produces a reliable completion signal, so **completion is never recorded**:

- The extension doesn't watch network requests, and a request ending wouldn't prove the server accepted the file anyway.
- Form submission, tab changes and `fetch` resolution are not completion signals.

An allowed attempt ends `upload_outcome_unknown`. Reporting completion would need a new signal (for example server-side confirmation integrated with a specific service) and a schema change.

## B8. Data and privacy

- **Extension → host:** file name (no path), size, time, MIME type and SHA-256. Never content.
- **Host → agent:** dialog-observed paths, as hints.
- **Manager:** categories and counts only, the host only (never a URL), and no full path unless `BrowserUploadReportFullPath` is set.
- **Messages and logs:** no message body is logged. The user-facing message lists PII categories and counts, never values.

## B9. Manager and console

**Migration `0042_browser_upload_enforcement.sql`** (forward-only, idempotent; apply after 0041):

- the new `browser_upload_config` keys: `enforcement` (off / extension, default off), `fallback_mode`, `decision_timeout_ms`, `warn_mode`, `max_file_size_mb`;
- 24 Phase 2 columns;
- the state-history validator;
- one shape constraint covering legacy, Phase 1 (schema 2, plus the `file_too_large` reason) and Phase 2 (schema 3) rows;
- `browser_extension_status` (health per endpoint and browser, with RLS);
- the incident trigger. Phase 2 summaries say what happened ("Aegis-DLP blocked it (the browser extension kept the file from the page)", "stopped by the extension's fail-closed fallback", "ENFORCEMENT FAILED").

**API:**

- `POST /api/agents/browser-upload-events` takes schema 2 and 3 events, validated as in B6, plus the forged-claim checks: a `blocked` without verification, `confirmed` / `completed`, inconsistent fallbacks and protocol versions.
- `POST /api/agents/browser-extension-status` takes agent health.
- `GET /api/browser-extension-status` serves the console.
- `GET /api/browser-upload-events?outcome=blocked|allowed|warned|timeout|failed|not_covered`.

**Console:**

- **Policy form:** an Enforcement section (record only / enforce with the extension; fail-open / fail-closed; timeout; warning mode; maximum size). The notice says exactly what is and isn't covered. Saving a policy that can stop uploads asks for confirmation and names those limits.
- **Browser Activity:**
  - coverage panel per endpoint and browser (connected, not connected, or no recent report → enforcement unavailable);
  - outcome filter;
  - rows show "Blocked by Aegis-DLP" only for verified blocks, and fallbacks and "not covered" rows are labelled as such;
  - details show the attempt, decision source, outcome verification, file identity, versions and state timeline.

## B10. Deployment

1. **Database:** apply 0038–0042 in order (0041 and 0042 are the browser-upload migrations).
2. **Manager server:** deploy. Older agents keep working; Phase 1 and legacy events are unchanged.
3. **Agent:** `agent/install.ps1` registers the native host machine-wide for Chrome and Edge:
   - `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.aegisdlp.browser_host` and `HKLM\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.aegisdlp.browser_host`;
   - the manifest is written next to the executable, with `allowed_origins` taken from `Agent:BrowserExtensionAllowedIds`.

   `uninstall.ps1` removes both registrations.
4. **Extension:** publish it, or self-host a signed CRX, and **force-install** it with the browsers' enterprise policy `ExtensionInstallForcelist`:
   - Group Policy, Intune, or for one machine `browser-extension/deploy/Set-AegisExtensionPolicy.ps1 -UpdateUrl <https url> [-FallbackMode fail_closed] [-WhatIf]`;
   - force-installed extensions are visible to users and can't be disabled by them;
   - publishing assigns a new extension id: put that id in `Agent:BrowserExtensionAllowedIds` and reinstall the agent to rewrite the host manifest. The id in the repository (`bhkdnhmbcfdkgnibeekknmpkfhkdjgbn`) comes from the manifest's public key and is for development.
5. **Policy:** set `enforcement: extension` on a `monitor_browser_uploads` policy. Start with `action: warn` and `fail_open`, review Browser Activity, then tighten.

**Compatibility:**

- Protocol v1 only. A mismatch gets `unsupported_version`, and the extension applies its fallback.
- Extension and host versions are reported per browser.
- Rollback: set `enforcement: off`. Within 5 s the extension stops withholding (`not_enforced`).

**Health:** the agent reports per browser every 60 s. The console treats a report older than 10 minutes as "enforcement unavailable". A disabled, removed or unregistered extension shows as missing, disconnected or stale. The agent cannot block browser uploads on its own.

## B11. Threat model and residual risks

| Threat | Handling |
|---|---|
| A page spoofing an upload or a decision | It can't message the extension. Untrusted events are ignored. |
| A compromised or outdated extension | It can always fail to enforce: the agent's records show the decision it made, and an inconsistent outcome is `enforcement_failed`. A forged `withheld` without the token is `outcome_unverified`. |
| A fake native host | Refused unless its process image is allowlisted. |
| A **local user running the host executable by hand** | Can talk to the pipe from their own session. They can ask for decisions about files they can read, and report outcomes for those attempts. Residual risk: their reports are their own attempts, never another user's, and a block still needs a token. |
| An unpacked extension forging the allowed id with the public key (for example in developer mode) | Residual risk. Enterprise policy should block developer-mode / unpacked extensions (`ExtensionInstallBlocklist` / `DeveloperToolsAvailability`) where this matters. |
| A stale or tampered policy | Only the agent's cached policy is used (encrypted), and the extension holds only its config. |
| A file changing after selection or after the scan | Hash mismatch (`mismatch`, stale) or a size / time mismatch (no path), so the decision is never based on stale content. |
| Simultaneous uploads / restarts / outages | Per-attempt ids, bounded queues, replay refusal, fallback and report queue, sweep of attempts with no outcome, dedup by `event_id`. |
| Bypass through uncovered paths or browsers | See B1. Shown in the console as missing coverage and "not covered" rows. |

## B12. Tests and verification

| Suite | Command | Result |
|---|---|---|
| Extension unit tests (fake native port) | `cd browser-extension && npm test` | 11 passed |
| Native host protocol (real host exe and real broker, no browser) | `node test/e2e/run-host-protocol.mjs` | 19 / 19 |
| **Real browser, Chromium 151** | `node test/e2e/run-e2e.mjs --browser chromium` | **21 / 21** |
| **Real browser, Edge 155** | `node test/e2e/run-e2e.mjs --browser edge` | **21 / 21**, and 21 / 21 again with events posted to a real manager |
| Agent: Phase 2 | `dotnet test EndpointDlp.Agent.Tests --filter FullyQualifiedName~BrowserUploadEnforcementTests` | 35 passed |
| Agent: all | `dotnet test EndpointDlp.Agent.Tests` | 1365 passed (1330 before Phase 2) |
| Server: Phase 2 | `node --test test/browserUploadEnforcement.test.js` (in `manager/server`) | 10 passed |
| Server: all | `npm test` (in `manager/server`) | 444 passed (433 before Phase 2) |
| Console | `npm run lint && npm run build` (in `manager/frontend`) | Pass. Only the pre-existing `useAuth.jsx` lint warning remains. |

**What the real-browser runs check:** real extension, real native host started by the browser, real broker, uploads to a local server.

- an allowed native form post arrives (byte hash checked);
- a policy block leaves the page without the file and the server with nothing;
- two files in one attempt are both withheld;
- warn plus cancel and warn plus continue;
- a slow agent with fail-closed (withheld, retry offered) and with fail-open (sent);
- drag and drop, blocked and allowed;
- the closed-shadow-root gap, reproduced;
- agent down with fail-closed: withheld, queued, and reported after reconnecting;
- no duplicate events, and nothing claims completion.

**Run against a local Supabase stack:**

- 0042 applied **incrementally** with existing Phase 1 rows;
- the Edge run posted through the real API: rows `blocked` / `prevented` with verified tokens, fallbacks `logged`, and the health row stored;
- a headless Edge console walkthrough passed **16 / 16**. It covered the coverage panel, the outcome filters, the blocked-row details, policy save and reload with fail-closed, the form refusing an invalid timeout, and a read-only user getting 403 on a policy PATCH.

**Not verified in a real browser:**

- Content-based decisions and "changed after scanning" with a **native file dialog** (`test/e2e/run-dialog-e2e.mjs`): the workstation was locked, and Windows blocks input to a locked desktop. The agent side of that flow (hints over the real pipe, access check by impersonation, SHA-256 identity, content block, hash-mismatch staleness) is covered by `BrowserUploadEnforcementTests`.
- Paste interception.
- Chrome-branded builds: only Chromium and Edge were tested.
- The installed agent service in Session 0, and HKLM registration through `install.ps1`.

## B13. Safe manual verification

1. Run `browser-extension/test/e2e/upload-server.mjs` (local only) and open its page.
2. With the agent installed (B10), load the extension (`edge://extensions`, Developer mode, Load unpacked `browser-extension/src`) or force-install it.
3. Create a policy: `enforcement: extension`, `action: block`, `blocked_destinations: ["127.0.0.1"]`.
4. Pick a harmless text file in "uploads with fetch". Expected: "Upload blocked", nothing in `/received`, and a row "Blocked by Aegis-DLP / upload: prevented" whose attempt id and policy version match.
5. Remove the rule. The same file uploads, and the row is "Allowed / outcome unknown".
6. Stop the agent service with `fail_closed`. Expected: the "could not check this file" message, nothing sent, and a "Stopped by fail-closed fallback" row after the agent returns.
7. Disable the extension (as an admin, through policy). The console's coverage panel turns red within the next report window.

Repeatable automation of the same steps: `run-e2e.mjs`, and `run-dialog-e2e.mjs` on an unlocked desktop.
