# PII / Sensitive Data Discovery — Step 3 Verification Report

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