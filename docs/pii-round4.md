# PII / Sensitive Data Discovery — Step 4 Verification Report

**Branch:** `feature/pii-discovery-console-and-fixes` (continuing from Step 3)
**Status:** Ready to push — not to be merged except by the reviewer, same as Step 3.

Scope of this round: (1) a new manager-side console read API for
`pii_scan_events`, the one piece of the write-side feature that Step 3
explicitly left out of scope; (2) two agent-side bugs found live while
manually verifying that new API against real (not synthetic) data.

---

## What was added

**`GET /api/pii-scan-events`** — console-facing, paginated, filterable
(`endpoint_id`, `detection_type`, `location_type`, `checksum_valid`,
`policy_id`, `risk_min`/`risk_max`, `from`/`to`) read of the table Step 3
already built. No new migration (0022 already covers the data model), no
change to the existing agent-facing ingest route
(`POST /api/agents/pii-scan-events`). Full contract documented in
`docs/pii-api-contract.md`.

Unit test coverage added for both the new route's query-parsing logic and
the existing (previously untested) `validatePiiScanEventItem` from the
ingest route — 30 new tests, 55/55 total passing.

---

## Build Status

| Component | Check | Result |
|---|---|---|
| Manager server | `npm test` | 55/55 passing |
| Manager server | boot + manual route check | `GET /api/pii-scan-events` returns `401` unauthenticated (registered, gated correctly), `200`/expected data once authenticated |
| Agent | `dotnet build` | Clean — 0 warnings, 0 errors |
| Agent unit tests | `dotnet test` (`EndpointDlp.Agent.Tests`) | 18/18 passing (unrelated to this round's changes — these cover `PiiDiscoveryDetector`, which neither fix touches; see [Not covered by automated tests](#not-covered-by-automated-tests)) |

One local hiccup during agent testing, not a code issue: the first
`dotnet test` run after rebuilding failed all 18 tests identically with
`FileLoadException (0x800711C7)` — a Windows Code Integrity/Smart App
Control block on the freshly-built, unsigned test DLL, confirmed via
Event Viewer (`CodeIntegrity/Operational`, "did not meet the Enterprise
signing level requirements"). Unrelated to test logic (a real regression
would fail specific assertions, not every test identically at assembly
load). Resolved by disabling Smart App Control's evaluation mode on the
dev machine.

---

## Live End-to-End Run (host machine, not VM this round)

Testing this round was done on a real Windows 11 host (not the VM used
in Step 3), specifically because it surfaced a real-world configuration
(OneDrive Known Folder Backup) the VM likely didn't have.

- Manager read API: queried live via the console session's own Supabase
  JWT, confirmed correct filtering (`detection_type=card_number`),
  correct pagination metadata, and that `masked_value` never exposes raw
  data in the response.
- Agent ingest, end-to-end: real device token pulled from
  `%ProgramData%\EndpointDLP\config.json` on an enrolled host, POSTed a
  synthetic detection manually, confirmed insertion plus the matching
  `incidents`/`alerts` rows created by the existing trigger.
- After both fixes below: seeded card-number files on both
  OneDrive-redirected Desktop and (once policy-enabled) Downloads each
  produced exactly one detection, one incident, one alert — confirmed via
  the agent log (`[PII] N detection(s) found in <path>`) and the manager
  dashboard/API in agreement.

---

## Bugs Found and Fixed During This Round

### 1. Duplicate detection gap in the Step 3 dedupe fix

Step 3's content-hash dedupe cache correctly suppresses a second
identical read of *unchanged* content (the original bug: `FileSystemWatcher`
raising duplicate `Changed` notifications for one save). It cannot, by
design, suppress two reads that see *genuinely different* content — which
is what happens when a single logical save reaches disk in more than one
OS-level flush. Found live: two real (not synthetic) detection pairs from
actual agent traffic, `phase.txt` and `phase3-seeded-pii.txt.txt`,
0.13–0.35s apart, each pair sharing `created_at` (same flush batch) but
different `occurred_at` — two genuinely separate scans of a file whose
content grew between reads, both correctly detecting the same PII, both
correctly reported per the existing logic, but duplicated from a human's
perspective.

**Fix:** a ~750ms per-path debounce (`SchedulePiiScan`/
`RunScheduledPiiScan`, `System.Threading.Timer`-based) in front of the
scan entry points (`OnFsEvent`'s create/modify branch, `OnRenamed`'s
extension-transition branch). A qualifying event no longer scans
immediately — it restarts a short timer for that path, and only once the
burst settles does the scan actually run, against the file's settled
content. Collapses both failure modes (duplicate notifications of
unchanged content, and a multi-write burst of changing content) into one
scan. The hash-based dedupe from Step 3 is unchanged and kept as a second,
independent safety net.

**Verified live:** a file written in two flushes ~150ms apart (`Set-Content`
then `Add-Content`, same pattern as the real `phase.txt` case) produced
exactly one `[PII] 2 detection(s) found in ...combined-test.txt` log
line — one scan, not two. (The "2" is correct, not a regression: the test
content itself contained the card number twice.)

### 2. Desktop/Downloads/Documents resolution breaks under OneDrive Known Folder Backup

`ReconcileUserScopedWatchers` resolved these three locations with a
literal `Path.Combine(profileDir, "Desktop"/"Downloads"/"Documents")`,
assuming they always sit directly under the profile directory. On a real
host with OneDrive Known Folder Backup enabled (on by default on many
Microsoft 365 / Intune-managed machines), the classic
`<profile>\Desktop` folder did not exist at all — not a symlink pointing
elsewhere, genuinely absent — with only a `LogWarning` from
`TryAddWatcher`'s `Directory.Exists` check as any indication, meaning
desktop PII scanning was silently disabled for that user for as long as
that condition holds.

**Fix:** `ResolveKnownFolder` reads the real location from
`HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\User
Shell Folders` (same `HKEY_USERS\<SID>` pattern already used by
`ResolveMappedNetworkDrives`, since the service runs as LocalSystem and
needs another user's loaded hive), handling the `%USERPROFILE%` token by
substituting the already-resolved target profile directory (not
`Environment.ExpandEnvironmentVariables`, which would wrongly resolve to
SYSTEM's own profile), falling back to the classic path if the registry
read fails or returns an unrecognized token.

**Second issue found live during verification of the first fix:** on this
same test machine, the Downloads Known Folder registry value resolved to
`C:\WINDOWS\system32\config\systemprofile\Downloads` — this service's own
(SYSTEM) profile, not the target user's — while the user's own live HKCU
read of the identical key showed the correct value (`C:\Users\Affaf\Downloads`)
moments later. Most likely a timing race (the service's user-change
handler fires at session start, before Explorer/OneDrive finish writing
the corrected per-user value), not permanent corruption, though the
practical effect is the same either way. Added a second check:
`ResolveKnownFolder` rejects any resolved path falling under this
service's own profile (`Environment.GetFolderPath(SpecialFolder.UserProfile)`,
which — since this service always runs as SYSTEM — reliably means the
SYSTEM profile) and falls back to the classic path instead of trusting
it.

**Verified live:** `Watching desktop at C:\Users\Affaf\OneDrive\Desktop.`
at startup, correct detection on a seeded file there. Separately,
`[Warning] ...resolved to C:\WINDOWS\system32\config\systemprofile\Downloads,
...falling back to the classic path` followed immediately by
`Watching downloads at C:\Users\Affaf\Downloads.` — the fallback firing
and correcting to the right path in the same startup sequence, then a
real detection confirmed there too once the test policy was updated to
include `downloads` as a scanned location (initial "no detection" in
Downloads was a policy config gap, not a code issue — confirmed by
checking the policy's `discovery_config.location_types` before assuming
a bug).

---

## Not Covered by Automated Tests

Same limitation as Step 3, and the same reasoning: this repo has no
route-level (HTTP) or agent-integration test coverage for any
agent-facing insert route or the file-activity watcher itself — test
coverage added this round follows the existing convention (pure-function
unit tests via `node --test` / `dotnet test`), not a new integration-test
layer. Specifically:

- `SchedulePiiScan`/`RunScheduledPiiScan`/`ResolveKnownFolder` have no
  unit tests — they depend on real timers, the filesystem, and the
  registry in ways that aren't easily isolated without introducing new
  test infrastructure. All three were instead verified live, as described
  above.
- The 18 passing `EndpointDlp.Agent.Tests` cover `PiiDiscoveryDetector`
  only, which neither fix touches — their passing confirms no regression
  in detection logic, not correctness of this round's changes.

## Known, Stated Gaps Carried Over From Step 3 (Unchanged)

Rename/move live-verification, Office/PDF text extraction, on-demand/
scheduled scanning, and ML confidence scoring remain exactly as scoped
and stated in the Step 3 report — none of this round's work touched any
of them.

## Also Observed, Not Part of This Round's Scope

- `install.ps1` reinstalling the service (as done repeatedly during this
  round's testing) triggers the Step 3 self-protection feature's
  "unauthorized stop" tamper alert every time, since it stops/deletes the
  old service without writing the `authorized-stop.marker` file that only
  `uninstall.ps1`/`restart_agent` write. Expected behavior given how
  self-protection works, not a new bug, but worth knowing if you see a
  string of these alerts during iterative agent testing.

---

## Branch Status

All of this round's work is on `feature/pii-file-discovery`, continuing
from Step 3. Ready to push; not to be merged except by the reviewer.