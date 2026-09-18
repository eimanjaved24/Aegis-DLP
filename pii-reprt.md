# PII / Sensitive Data Discovery — Step 3 Verification Report

**Branch:** `feature/pii-file-discovery` (branched from `main`)
**Status:** Ready to push — per original instructions, not to be merged except by the reviewer.

---

## Build Status

| Component | Check | Result |
|---|---|---|
| Agent | `dotnet build` | Clean — 0 warnings, 0 errors |
| Agent unit tests | `dotnet test` (`EndpointDlp.Agent.Tests`) | 20/20 passing (2 added for the phone-number fix in [Bugs found and fixed, item 4](#4-92-format-still-missed-when-a-separator-follows-the-country-code-found-after-initial-sign-off)) |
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
- Two regression tests added to `PiiDiscoveryDetectorTests.cs`: `Phone_InternationalFormat_WithSpaceAfterCountryCode_IsDetected` and `Phone_InternationalFormat_WithDashAfterCountryCode_IsDetected`. Full suite: 20/20 passing.
- Manually confirmed via `dotnet test` against `+923001234567`, `+92 300 1234567`, `+92-300-1234567`, and the local `03001234567` format — all four produce correctly masked matches (e.g. `+92**********67`), and the pre-existing local-format behavior is unchanged.

**Status: Fixed.**

---

## Not Live-Verified, and Why

- **Multi-endpoint / group-vs-device targeting precedence specifically for `pii_discovery`.** The precedence/exclusion resolver (`policyResolver.js`) is shared, unmodified code already covered by its own existing test suite (`policyResolver.test.js`), and `pii_discovery` participates in it identically to every other policy type — but no live two-endpoint test was run to confirm this end-to-end for this specific type. Risk is low given the resolver has zero `pii_discovery`-specific logic, but it wasn't clicked through.

---

## Known, Stated Gaps (By Design — Deferred, Not Incomplete Work)

- **Rename/move events.** Rename/move into the scanned extension set is implemented but not yet live-verified. `OnRenamed` now calls `TryScanForPii` when a rename/move transitions a file's extension from outside the scanned set into it (e.g. `notes.tmp` → `notes.csv`), reusing the same policy/location/size/dedupe gating as create/modify. This was added after the phases above were run and has been unit-reviewed but not exercised on the VM — a live test (create a non-scanned-extension file with seeded PII, rename it into a scanned extension, confirm the resulting detection; then rename an already-scanned file to another already-scanned extension and confirm no duplicate re-scan occurs) is still outstanding.
- **Only `.txt`, `.csv`, `.log`, `.json` are scanned.** No binary, Office document, or PDF text extraction this round — an explicit, stated scope boundary per the approved plan, not a partial implementation.
- **Only `on_change` (event-driven) scanning is implemented.** No on-demand or scheduled scan of files that already existed before a policy was enabled. The wire format (`DiscoveryConfig.Trigger`) already supports adding this later without another schema/API change.
- **ML.NET confidence scoring is deferred**, per the approved scope for this round. Detection is checksum validation (Luhn, IBAN mod-97) plus negative-keyword-context suppression only — fully deterministic and testable against known vectors, at the cost of the extra precision an ML stage could add for ambiguous shape-only matches (CNIC, phone, passport).
- **Network-drive and USB location scanning** depend entirely on `FileActivityWatcher`'s pre-existing drive-detection timing and limitations (e.g. a drive mapped after monitoring starts isn't picked up until the console user session changes) — unchanged, inherited behavior, not something this feature altered or re-verified independently.

---

## Scope Discipline

- No changes were made to phishing detection, file classification, forensic evidence, clipboard monitoring, screen OCR, or any Round 1–3 feature.
- No manager/server or manager/frontend changes were made beyond what this feature required (policy CRUD validation, the new agent-facing ingest route, and the policy form's new conditional section).
- The existing `incidents`/`alerts` schema was reused exactly as scoped — no parallel detections table was created.

---

## Branch Status

All work described above is on `feature/pii-file-discovery`, branched from current `main` (not from `split/pii-detection`, which was used only as a salvage/reference source per Step 1's findings). Ready to push; per the original instructions, this branch should not be merged except by the reviewer.