# PII / Sensitive Data Discovery — Verification Report

## Round 5 (2026-10-05): completing the 16-item requirement set

**Branch:** `main`. **Migration added:** `0034_pii_detector_expansion.sql`.
Everything below builds on the existing pipeline: the same detector class,
policy shape, queue, table and trigger. No parallel system was added.

### Status of all 16 items

| # | Item | Status | Where / how |
|---|---|---|---|
| 1 | PII Discovery | DONE | Policy-gated pipeline unchanged; all new detectors run through it (file scans, on-demand scans, clipboard) |
| 2 | Email Address Detection | DONE (new) | `email`: common unquoted addresses, structural checks (no `..`, length limits); asset names like `logo@2x.png` rejected |
| 3 | Phone Number Detection | DONE (extended) | Pakistani 03xx / +92 unchanged; added `+`-prefixed international numbers (E.164, 8-15 digits) and local numbers after a phone label |
| 4 | CNIC / National ID | DONE (unchanged) | Existing tests intact; context words now raise confidence |
| 5 | Credit/Debit Card | DONE (validation unchanged) | Luhn kept; spaces, dashes and no separators all tested; invalid checksums rejected |
| 6 | IBAN / Bank Account | DONE (completed) | IBAN mod-97 kept. New `bank_account`: 8-20 digits, only after an account label; CNIC, mobile and filler shapes excluded; an overlapping Luhn-valid card wins |
| 7 | Customer ID | DONE (new) | `customer_id`: an identifier after a customer/client label (`Customer ID: CUST-12345`, `Customer #: 12345`, `customer_id=...`) |
| 8 | Order ID | DONE (new) | `order_id`: an identifier after an order label (`Order ID: ORD-12345`, `order_id=ORD-2026-00123`) |
| 9 | Address | DONE (new, heuristic) | `address`: clusters of house/street/area/city/postal parts on one line; see limitations |
| 10 | Date of Birth | DONE (new) | `date_of_birth`: four date forms after a birth-date label; impossible, future or 130+-year-old dates rejected |
| 11 | Regex-Based Detection | DONE (hardened) | Built-in regexes now have a 2 s match timeout, and a detector that times out is skipped on its own. Custom rules keep the 500 ms timeout; empty matches ignored; invalid patterns skipped (tested) |
| 12 | Rule-Based Detection | DONE (extended) | New detectors join the per-policy enable list. Ignore words are now checked around a match, not inside it, so a keyword rule for "demo" no longer suppresses itself |
| 13 | PII Confidence Scoring | DONE (replaced) | Deterministic evidence score with named signals (below) |
| 14 | PII Classification | DONE (verified) | New types classify correctly (one finding = confidential, bulk = restricted); repeat scans tested; the live round trip produced the expected rows |
| 15 | PII Scan Event Queue | DONE (fixed and tested) | Two real bugs fixed (below); idempotency key added; first dedicated test class |
| 16 | PII Detection Result Storage | DONE (extended) | All three tables accept every type; `event_id` unique; masked values, confidence and file info stored intact (tested in PostgreSQL) |
| + | Configurable confidence threshold | DONE (new) | `discovery_config.min_confidence`, validated by the server and by a table CHECK |
| + | Passport (outside the list) | Kept | Detection unchanged; context words raise confidence |

### Detection types (one list everywhere)

`card_number`, `iban`, `bank_account`, `national_id` (CNIC), `phone`,
`email`, `passport_number`, `customer_id`, `order_id`, `address`,
`date_of_birth`, plus `custom_regex` / `custom_keyword`. Existing names are
unchanged, so stored data keeps its meaning.

The list used to be written out separately in the migration 0022/0031
CHECKs, `agents.js`, `policies.js`, `piiScanEvents.js`,
`textFindingEvents.js` and the policy form. It now has one source per layer:
- **Server:** `manager/server/src/lib/piiDetectionTypes.js`, imported by every route and validator.
- **Agent:** `agent/Services/PiiDetectionTypes.cs`, used by the detector and `PiiDetectorConfigCache`.
- **Database:** migration 0034 restates the list on `pii_scan_events`, `clipboard_events` and `screen_text_events`.
- **Check:** `test/piiDetectionTypesConsistency.test.js` parses the C# file, the config-cache mapping and the policy form. It also queries the three live constraints in PostgreSQL and runs every validator. It fails if any layer accepts a type that another layer rejects.

### Confidence scoring

`confidence` is a deterministic **evidence score**, not a probability. No ML
model or external service is involved. Each detection gets a base score for
its kind of evidence plus named bonuses or penalties. The result is clamped
and rounded to 2 decimals, which is what `numeric(3,2)` stores, so the
threshold compares exactly the persisted value.

| Evidence | Score |
|---|---|
| Checksum-validated (Luhn card, mod-97 IBAN) | 0.95; +0.03 with context words (card/visa/iban/bank...) |
| Email | 0.80; +0.08 with context (email/mail/contact) |
| Labeled date of birth | 0.85 (`born`/`birthday` 0.75); -0.05 for a two-digit year; -0.05 if day/month is ambiguous |
| Labeled bank account | 0.75 (`a/c`/`acct` 0.70); +0.10 with bank context |
| Labeled customer/order ID | 0.60; +0.10 for a letter prefix (CUST-/ORD-); +0.10 for an explicit ID/Number label |
| Labeled local phone | 0.70 |
| CNIC / Pakistani phone / passport (shape only) | 0.65; +0.15 with context (passport +0.20) |
| International `+` phone | 0.60; +0.15 with context |
| Address heuristic | 0.40 + 0.10 per part type, +0.10 with a label; max 0.80 |
| Custom regex / keyword | 0.60 / 0.50 |

Only checksum-validated matches can reach 0.90; everything else is capped
at 0.89. That keeps two existing rules meaningful: the "restricted"
classification band (risk ≥ 90) and the `warning` alert severity (set when
`checksum_valid`) still mean "mathematically validated". Ignore-word
context (test/sample/example...) still suppresses a match outright.
`risk_score` is confidence × 100, escalated to 100 for bulk.

### Confidence threshold

`discovery_config.min_confidence` (0-1, optional).
- **Where it applies:** inside `PiiDiscoveryDetector.Scan`, before overlap resolution and bulk counting. A detection below it produces no event, incident, alert, classification finding or bulk count, for file and clipboard scans alike.
- **Default:** absent or null means 0, which reports every detection, so existing policies behave exactly as before.
- **Validation:** the server accepts a number in [0, 1], rounded to 2 decimals, and returns 400 for anything else. A database CHECK backs this up. The agent clamps stale or hand-edited values.
- **Delivery:** the normal effective-policy route. A change bumps `updated_at`, so the resolved hash changes and the agent rebuilds its cached detector config (tested).
- **Console:** the *Minimum confidence* field on the policy form.

### Bugs found and fixed this round

1. **One unpaired UTF-16 surrogate made a file unscannable** (pre-existing). `string.Normalize` throws on it, so the whole scan failed and the file was neither detected nor classified; one stray character was enough to evade discovery. Unpaired surrogates are now replaced with U+FFFD first. Found by `MalformedInput_DoesNotThrow`.
2. **Non-ASCII digits broke checksums and could throw** (pre-existing). .NET's `\d` matches Arabic-Indic and Urdu digits, but the Luhn and IBAN code assumed ASCII. They are now folded to ASCII without changing offsets, so a phone written in Urdu digits or a card in Arabic-Indic digits is detected.
3. **Queue removal misaligned after an unreadable line** (pre-existing). The flusher removed `batch.Count` lines, but a line that decrypted yet wasn't a valid event was skipped in the batch. The last event sent stayed queued and was sent again, and a queue whose head held only such lines never drained. `PeekBatch` now reports how many lines it read, and the flusher removes exactly those.
4. **Retried batches could duplicate incidents** (gap noted in `docs/pii-api-contract.md`). Added `event_id`, a unique constraint and `ON CONFLICT DO NOTHING`.
5. **The overlap pass was O(n²)** on files with very many matches. It is now a sweep over clusters of overlapping matches, with the same result. A per-scan cap of 10,000 matches per detector/rule also bounds memory; bulk is reached long before that.
6. **Ignore words were checked inside the match itself**, so a keyword rule for "demo", or an address at example.com, suppressed itself. They are now checked only around the match.

### Migration added

`0034_pii_detector_expansion.sql` is additive and idempotent, and it applied
cleanly after 0001-0033 in every test run. It:
- widens the `detection_type` CHECKs on `pii_scan_events`, `clipboard_events` and `screen_text_events` (all earlier values kept);
- adds the `policies_discovery_min_confidence_range` CHECK on `discovery_config.min_confidence`;
- adds `pii_scan_events.event_id uuid` with a unique constraint.

Migrations 0022 and 0033 were not edited. The repository has no down
migrations. Reverting would mean restating the old constraint lists, which
fails while rows of the new types exist; that is deliberate, so no stored
finding is silently invalidated.

**Deployment order:** apply 0034 to the Supabase project **before**
deploying this manager server, because its insert names `event_id`. Then
update agents: a manager that has the new code accepts both older and newer
agents (older agents send no `event_id`), but an older manager would reject
the new detection types.

### Tests (all run on 2026-10-05)

| Suite | Before | After |
|---|---|---|
| Agent `dotnet test EndpointDlp.Agent.Tests` | 631 passed | **835 passed, 0 failed** |
| Server `npm test` (node:test, including PGlite database tests with every migration applied) | 275 passed | **296 passed, 0 failed** |
| Frontend `vite build` | builds | **builds** (pre-existing chunk-size warning only) |
| Frontend `oxlint` | n/a | 0 errors (1 pre-existing warning in `useAuth.jsx`) |

New test files (agent):
- `PiiDetectorCoverageTests.cs`: positive and negative cases for every type; scoring; threshold; enable/disable; mixed records; empty, malformed, Unicode, 2 MB and pathological input; the config cache; JSON.
- `PiiScanEventQueueTests.cs`: encryption at rest, restart, removal only after acknowledgement, failed-flush retry with stable `event_id`s, unreadable lines.
- `PiiDiscoveryEndToEndTests.cs`: the real `FileActivityWatcher.ScanFileForPii` path: queue contents, masking, threshold, disabled detectors, and classification including bulk and repeat scans.

New test files (server):
- `piiDetectionTypesConsistency.test.js`: the cross-layer type check described above.
- `piiDetectorExpansion.test.js`: every type through the route into PostgreSQL with the incident/alert trigger; stored values; idempotent re-send; legacy rows; `min_confidence` API and table checks; effective policy and hash change.

The clipboard detector test now covers every type. Four existing assertions
were updated: some encoded the old fixed scores ("Card A:" now scores 0.98
because of the "card" context word), others used `email` as their example
of an *invalid* type.

### Live verification

**What was run:** a cross-process round trip on the development machine.
The real manager `agents` router was served over HTTP by Node, backed by a
real PostgreSQL (PGlite) with migrations 0001-0034 and all their triggers.
The real agent code talked to it: `ManagerApiClient`, `PolicyStore`,
`FileActivityWatcher.ScanFileForPii`, the encrypted `PiiScanEventQueue` and
its flush. The input was a synthetic record containing one of every type,
plus a custom regex rule and a keyword rule. Results:

1. Policy created through the server's real `validateDiscoveryConfig`; the agent fetched it over HTTP: PASS
2. Every detector enabled: PASS (11 built-ins + 2 custom rules)
3. Sample PII detected: PASS; 14 detections in phase A (including two phones)
4. Confidence calculated: PASS (e.g. card 0.98, email 0.88, DOB 0.85, `Customer #` 0.60, keyword 0.50)
5. Threshold applied: PASS; with `min_confidence` 0.80 and email removed, 9 detections. customer_id (0.60), the +44 phone (0.75) and the custom rules were dropped
6. Events in the encrypted queue: PASS; the queue file contained neither field names nor any value
7. Manager received events: PASS; the queues drained to 0 after acknowledgement
8. `pii_scan_events` stores masked results: PASS; 23 rows, confidence stored as numeric(3,2) (e.g. `0.98`), and no raw value anywhere in the database dump
9. Incident/alert trigger: PASS; 23 incidents and 23 alerts with policy_id set. 4 were `warning` (2 card + 2 IBAN), the rest `info`
10. Classification produced: PASS; two `restricted` rows, with finding counts 14 and 9 (matching the threshold)
11. Disabling prevents detection: PASS; a disabled policy gave `NotScanned` and nothing was queued
12. Idempotency: PASS; each phase's already-stored batch was sent again, and there were still 23 rows and 23 incidents with no duplicate `event_id`

**Not performed:**
- The hosted Supabase project and the installed `EndpointDlpAgent` service were not touched. Doing so would require applying migration 0034 to the hosted database and replacing the service binaries. There are no database credentials on this machine, and that is an outward-facing schema change.
- The console UI was checked by building it, not by clicking through.

**Recommended after deploying:** apply 0034, create a policy with the new
detectors and a threshold in the console, put the synthetic record into
Documents on a test VM, and confirm the Alert Center and the File Activity
classification.

### Remaining limitations

- **Address** is a heuristic. The city list is short and case-sensitive (major Pakistani cities plus a few international ones). Multi-line addresses only match line by line, PO boxes aren't covered, and prose like "Chapter 12, Street Fighter review, Lahore" can still match. Its score is capped at 0.80, so a threshold can exclude it.
- **Customer/order IDs and bank accounts require a label**; an unlabeled identifier is deliberately not detected. Non-Pakistani phone numbers need a `+` or a phone label.
- **DOB** needs a birth-date label. Day/month order is ambiguous for numeric dates; such dates score lower but are never rejected if either reading is valid.
- **CNIC and passport** still have no checksum; context only raises confidence.
- Plain-text files are read whole, bounded by the existing 5 MB cap (documents by their extraction limits); there is no streaming scan.
- The server compile-checks custom regex rules with JavaScript syntax; a .NET-only construct is skipped on the agent with a warning.

---

## Earlier rounds

### Step 3 Verification Report

**Branch:** `feature/pii-file-discovery` (branched from `main`); additional hardening below shipped on a follow-up branch, `feature/pii-detector-hardening`.
**Status:** Ready to push — per original instructions, not to be merged except by the reviewer.

---

## Build Status

| Component | Check | Result |
|---|---|---|
| Agent | `dotnet build` | Clean — 0 warnings, 0 errors |
| Agent unit tests | `dotnet test` (`EndpointDlp.Agent.Tests`) | 29/29 passing (11 added since original sign-off — 2 for the phone-number fix in item 4, 9 more for the hardening work in items 5–10) |
| Manager server | `node -c`, `npm start` | Starts cleanly, serving on port 4000 |
| Manager frontend | `vite build` | Builds cleanly (pre-existing chunk-size warning, unrelated to this feature — one new component file, no new dependencies) |
| Migration | `0022_pii_discovery.sql` | Applied successfully after one correction (see [Bugs found and fixed](#bugs-found-and-fixed-during-this-round)) |

---

## Policy-Gating: Explicit Confirmation

Verified live, not just by code review:

- With **no** `pii_discovery` policy present, a file containing seeded card/IBAN data produced **zero** `[PII]` log activity and **zero** `pii_scan_events` rows (Phase 1).
- After creating and enabling a `pii_discovery` policy, the same class of file was correctly scanned (Phase 3).
- After disabling the policy again, a fresh seeded file produced **zero** activity again (Phase 9) — confirming the gate tracks live policy state in both directions, not just at first read.
- The ordering in `FileActivityWatcher.TryScanForPii` was designed so the policy/location/extension/size checks all run **before** the one line that reads file content (`File.ReadAllText`) — verified in Phase 6/7 logs, where skip decisions were logged before any read occurred.

---

## Live End-to-End Run

A seeded test file containing synthetic card, IBAN, CNIC, phone, and passport values, plus one custom-regex match and one custom-keyword match, produced:

- **7 correct detections** in the agent log
- **7 rows** in `pii_scan_events`, each with a correctly masked value (e.g. `4111 **** **** 1111`, never the raw number)
- **7 corresponding rows** in `incidents` (source `pii_discovery`, `action_taken = logged`), created automatically by the migration's trigger — no separate incident-writing code needed
- **7 corresponding rows** in `alerts`, visible in the manager frontend's Alert Center, with severity correctly split (`warning` for checksum-validated detections — card/IBAN, `info` for shape-only/custom ones)

---

## File-Type / Size-Limit Enforcement

- A `.docx` file was skipped and logged (`extension docx is not in the scanned set (txt, csv, log, json)`) **before any read** — zero `pii_scan_events` rows produced.
- A file exceeding 5MB was skipped and logged at every size checked, confirming the cap is enforced from file metadata alone, never from a partial read — zero `pii_scan_events` rows produced.

---

## Negative-Result Checks

- A file with realistic prose and no PII patterns produced zero detections (Phase 5).
- A file with checksum-valid-but-obviously-fake values (Visa test number, synthetic CNIC) placed near suppressive context words ("test", "sample", "dummy", "example") was correctly suppressed — zero detections (Phase 4).
- A file placed in a location the policy didn't enable scanning for was correctly skipped by the location-scope gate before the extension/size checks even ran (Phase 8).

---

## Bugs Found and Fixed During This Round

### 1. Migration constraint gap

The first version of `0022_pii_discovery.sql` rewrote `policies_type_check` without including `block_printing`, an existing type from a prior round that wasn't visible in the migration files reviewed at design time. Caught immediately by the database rejecting the migration (`check constraint ... violated by some row`) before any damage; fixed by querying the live constraint definition and correcting the type list.

### 2. Dead code path in the phone-number regex

Copied from `split/pii-detection`'s original pattern, `PhonePattern` used a single leading `\b` in front of an alternation between `0` (a word character) and `+92` (starting with a non-word character). Because `\b` requires a word/non-word transition, the `+92` branch could only ever match if immediately preceded by a letter or digit — never true in any real usage (preceded by whitespace, punctuation, or string start).

Found by a unit test (`Phone_InternationalFormat_IsDetected`), not by manual review — the bug was latent in the source branch and would have shipped silently otherwise. Fixed with per-branch boundary logic:
- `\b0` for the digit-led branch (unchanged behavior)
- `(?<!\d)\+92` for the plus-led branch (negative lookbehind for a digit, correctly permissive after whitespace/punctuation/string-start)

### 3. Duplicate PII scan triggering (found during live VM testing, not anticipated in the original design)

`FileSystemWatcher` routinely raises multiple `Changed` notifications for a single logical file write, because the watcher subscribes to both `NotifyFilters.LastWrite` and `NotifyFilters.Size`, and Windows/NTFS can flush those as separate events even for one save.

Observed in testing as a single Notepad save producing 2 identical detection passes (14 incidents/alerts instead of 7), and a multi-write PowerShell script producing many more.

**Fix:** Added a short-window (5 second), content-hash-based de-dupe cache in `FileActivityWatcher`: after reading a file's content (no extra read cost, since the content is already in hand for scanning), its hash is compared against the last hash scanned for that same path; a match within the window skips re-scanning and re-reporting entirely. Genuinely different content is never suppressed, even if scanned moments later.

Re-verified live after the fix: the same seeded file now produces exactly 7 detections, 7 incidents, 7 alerts — no duplicates.

### 4. +92 format still missed when a separator follows the country code (found after initial sign-off)

The boundary fix in item 2 correctly made the `+92` branch reachable, but the pattern only allowed an optional space/dash between the `3xx` exchange code and the final seven digits — never between the country code and the exchange code itself. So `+923001234567` matched correctly, but the equally common `+92 300 1234567` and `+92-300-1234567` silently did not.

Found during a follow-up local check after this report's original phases, testing real-world-formatted numbers rather than the compact form the existing test used.

**Fix:** Added a second optional `[- ]?` immediately after the `(?:\b0|(?<!\d)\+92)` group:

```
(?:\b0|(?<!\d)\+92)[- ]?3\d{2}[- ]?\d{7}\b
```

Confirmed to close exactly this gap without introducing new false positives (checked against bare digit runs, digits embedded mid-word, and numbers missing the `+`/`0` marker — none of these start matching).

**Verification:**
- Two regression tests added to `PiiDiscoveryDetectorTests.cs`: `Phone_InternationalFormat_WithSpaceAfterCountryCode_IsDetected` and `Phone_InternationalFormat_WithDashAfterCountryCode_IsDetected`. Full suite: 20/20 passing at that point.
- Manually confirmed via `dotnet test` against `+923001234567`, `+92 300 1234567`, `+92-300-1234567`, and the local `03001234567` format — all four produce correctly masked matches (e.g. `+92**********67`), and the pre-existing local-format behavior is unchanged.

**Status: Fixed.**

---

## Additional Hardening (Post-Sign-Off)

Everything below was found and fixed after the phases above, closer to how a mature DLP product (Microsoft Purview, Forcepoint, etc.) handles the same problems. None of it required touching the migration, the manager server, or the manager frontend — all of it lives inside the agent.

### 5. No positional information on detection results

Every match already had its index and length computed internally by `BuildMatch` (used to slice the negative-keyword context window), but `DetectionMatch` never exposed them — meaning two different matches with the same masked value were indistinguishable, and nothing downstream could reason about where a match sat in the text.

**Fix:** Added `StartIndex`/`EndIndex` to `DetectionMatch`, populated from values `BuildMatch` already had in hand.

### 6. No protection against the same text being reported under two detection types

Concretely demonstrated, not hypothetical: a CNIC's 13-digit shape (dashes stripped) also satisfies `CardNumberPattern`'s 13–19-digit shape. Only Luhn happening to fail on that particular digit sequence prevented an actual double-report — there was no rule guaranteeing that always holds.

**Fix:** Added `SuppressOverlappingMatches`, run after every detector finishes: when two matches' spans overlap, only the higher-confidence one survives.

**Verification:** `DetectionMatch_ExposesStartAndEndIndexOfTheMatch`, `Overlap_HigherConfidenceMatchWins_LowerConfidenceOverlapIsDropped`, `Overlap_NonOverlappingMatchesOfDifferentTypes_AreBothKept`.

### 7. IBAN matching was case-sensitive

`IbanPattern` required uppercase letters only. A genuinely valid IBAN typed in lowercase — a common, ordinary way people write them — was silently never matched at all.

**Fix:** Pattern now uses `RegexOptions.IgnoreCase`; the matched value is upper-cased once before checksum validation and masking, so everything downstream behaves identically regardless of the input's case.

**Verification:** `Iban_LowercaseInput_IsStillDetected`.

### 8. No resistance to basic evasion techniques

Two cheap, known ways to dodge a naive digit-shape scanner: invisible zero-width characters (`U+200B`/`200C`/`200D`, `U+FEFF`) inserted between digits, and full-width Unicode digit variants (`U+FF10`–`FF19`, e.g. copy-pasted from a CJK-locale input method) that look like ordinary digits to a human but aren't ASCII `0`–`9`.

**Fix:** `Scan` now runs a normalization pass — strip zero-width characters, then apply Unicode `NormalizationForm.FormKC` to fold full-width digits — before any pattern is evaluated. Known trade-off, documented in code: `StartIndex`/`EndIndex` are offsets into this normalized text, not the raw file bytes, since stripped characters no longer occupy space.

**Verification:** `CardNumber_WithZeroWidthSpacesBetweenDigits_IsStillDetected`, `CardNumber_WithFullWidthDigits_IsStillDetected`.

### 9. No signal from detection volume

A file with 1 instance of a detection type and a file with 200 instances of the same type were scored identically, even though bulk presence of the same sensitive-data type (a database export, a bulk report sent to the wrong place) is itself a strong signal on its own — the same instance-count-based severity idea Microsoft Purview's built-in sensitive-information types use.

**Fix:** Added `ApplyInstanceCountEscalation`. Matches are grouped by `(DetectionType, RuleName)`; any group reaching 10 or more instances has `RiskScore` escalated to the maximum for every match in it. `Confidence` is deliberately left untouched — it stays an honest per-match "is this really PII" probability, while `RiskScore` is the separate "how urgently should this be treated" signal that volume is a legitimate reason to raise.

**Verification:** `InstanceCountEscalation_BelowThreshold_RiskScoreUnaffected`, `InstanceCountEscalation_AtOrAboveThreshold_RiskScoreIsEscalated`.

### 10. Custom-regex match-time timeout wasn't actually guarded against

`FileActivityWatcher.GetOrBuildDetectorConfig` already compiled admin-supplied custom patterns with a 500ms `matchTimeout` — good instinct, but incomplete. `Regex.MatchCollection` is lazily enumerated, so the timeout can fire partway through the `foreach` over matches, not only when `Matches()` is first called. With no `try/catch` around that enumeration, a pathological pattern (accidental catastrophic backtracking — not necessarily a malicious one) would throw `RegexMatchTimeoutException` and abort the *entire* scan for that file, losing every other detector's results too, not just the one bad custom rule.

**Fix:** Custom-regex matches are now materialized into a list inside a `try/catch` for `RegexMatchTimeoutException`; a rule that times out is skipped, and every other detector/rule for that file still completes normally.

**Verification:** `CustomRegex_PathologicalPatternTimesOut_IsSkippedWithoutCrashingTheScan`, using the textbook `(a+)+$` catastrophic-backtracking pattern against a run of 'a's that can never complete a match.

### 11. Bulk detections still produced one incident/alert per match

Once item 9 above existed, a file with 50 leaked card numbers still produced 50 separate `pii_scan_events` rows — and since incidents/alerts are created by migration 0022's trigger on that table, 50 separate incidents and 50 separate alerts, flooding the Alert Center with near-identical entries instead of reading as the one serious event it actually is.

**Fix:** Added `CollapseBulkMatchesForReporting` in `FileActivityWatcher.TryScanForPii`. Matches are grouped the same way as item 9; any group at or above the bulk threshold collapses to a single queued event with the count folded into `masked_value` (e.g. `"4111 **** **** 1111 (+49 more instances of card_number in this file)"`). Groups below the threshold are queued exactly as before, one event per match.

This intentionally stays entirely inside the agent: it does not add a new `pii_scan_events` column for the count, since that would mean touching the migration and the manager's ingest route, neither of which this fix touches. A structured `instance_count` column would be the more correct long-term version of this.

**Not unit-tested:** `FileActivityWatcher` has no automated test coverage at all in this repo — item 3 above and the rename/move gap below were both verified live on a VM instead of via unit tests. `CollapseBulkMatchesForReporting` is `private`, consistent with that existing pattern; it was verified by manual reasoning and (recommended before merge) a live check: seed a file with 12+ instances of the same valid card number and confirm the agent log reports one queued event, not twelve.

---

## Not Live-Verified, and Why

- **Multi-endpoint / group-vs-device targeting precedence specifically for `pii_discovery`.** The precedence/exclusion resolver (`policyResolver.js`) is shared, unmodified code already covered by its own existing test suite (`policyResolver.test.js`), and `pii_discovery` participates in it identically to every other policy type — but no live two-endpoint test was run to confirm this end-to-end for this specific type. Risk is low given the resolver has zero `pii_discovery`-specific logic, but it wasn't clicked through.
- **Bulk-event collapsing (item 11).** Verified by reasoning and existing detector-level tests (the grouping logic mirrors item 9's, which is unit-tested), not by a live seeded-file run against the real queue/manager pipeline.

---

## Known, Stated Gaps (By Design — Deferred, Not Incomplete Work)

> Superseded in part by Round 5 above: a confidence threshold now exists and
> confidence is no longer fixed per type. Rename/move and on-demand scanning
> were completed in later rounds (see README).

- **Rename/move events.** Rename/move into the scanned extension set is implemented but not yet live-verified. `OnRenamed` now calls `TryScanForPii` when a rename/move transitions a file's extension from outside the scanned set into it (e.g. `notes.tmp` → `notes.csv`), reusing the same policy/location/size/dedupe gating as create/modify. This was added after the phases above were run and has been unit-reviewed but not exercised on the VM — a live test (create a non-scanned-extension file with seeded PII, rename it into a scanned extension, confirm the resulting detection; then rename an already-scanned file to another already-scanned extension and confirm no duplicate re-scan occurs) is still outstanding.
- **Only `.txt`, `.csv`, `.log`, `.json` are scanned.** No binary, Office document, or PDF text extraction this round — an explicit, stated scope boundary per the approved plan, not a partial implementation.
- **Only `on_change` (event-driven) scanning is implemented.** No on-demand or scheduled scan of files that already existed before a policy was enabled. The wire format (`DiscoveryConfig.Trigger`) already supports adding this later without another schema/API change.
- **ML.NET confidence scoring is deferred**, per the approved scope for this round. Detection is checksum validation (Luhn, IBAN mod-97) plus negative-keyword-context suppression only — fully deterministic and testable against known vectors, at the cost of the extra precision an ML stage could add for ambiguous shape-only matches (CNIC, phone, passport). Item 9's instance-count escalation adds a second, separate signal into `RiskScore`, but doesn't change this — per-match `Confidence` is still checksum/shape-only.
- **Network-drive and USB location scanning** depend entirely on `FileActivityWatcher`'s pre-existing drive-detection timing and limitations (e.g. a drive mapped after monitoring starts isn't picked up until the console user session changes) — unchanged, inherited behavior, not something this feature altered or re-verified independently.
- **No admin-configurable confidence threshold, no hash-based allow-listing.** A policy currently can't say "only alert above X confidence" or "always ignore this specific known-safe value" — negative-keyword suppression is the only false-positive control today. Noted as a reasonable next step, not built this round.
- **Passport detection has no validation lever at all.** `\b[A-Z]{2}\d{7}\b` (2 letters + 7 digits) matches plenty of non-passport identifiers (invoice numbers, tracking codes) and has no checksum digit to validate against, unlike card/IBAN. It's entirely dependent on negative-keyword suppression today.

---

## Scope Discipline

- No changes were made to phishing detection, file classification, forensic evidence, clipboard monitoring, screen OCR, or any Round 1–3 feature.
- No manager/server or manager/frontend changes were made beyond what this feature required (policy CRUD validation, the new agent-facing ingest route, and the policy form's new conditional section). The additional hardening in items 5–11 above stayed inside the agent for the same reason.
- The existing `incidents`/`alerts` schema was reused exactly as scoped — no parallel detections table was created.

---

## Branch Status

Original work (items 1–4, the live-verified phases above) is on `feature/pii-file-discovery`, branched from current `main` (not from `split/pii-detection`, which was used only as a salvage/reference source per Step 1's findings).

The additional hardening (items 5–11) is on a follow-up branch, `feature/pii-detector-hardening`, layered on top of the same code once it reached `main`.

Ready to push; per the original instructions, this work should not be merged except by the reviewer.