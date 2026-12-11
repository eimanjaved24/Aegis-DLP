# Screenshot Security — Test Plan

All automated tests use fakes or an in-memory database. None of them installs a real keyboard hook, reads or
changes the real clipboard, sends keystrokes, launches or terminates processes, or touches hosted Supabase.
Run them serially on low-memory machines.

## Automated

| Suite | Command | Covers |
|-------|---------|--------|
| Agent | `dotnet test EndpointDlp.Agent.Tests --filter FullyQualifiedName~ScreenshotSecurityTests` | 70 tests, listed below |
| Agent regression | `dotnet test EndpointDlp.Agent.Tests --blame-hang-timeout 90s` | all suites, including paste interception (some RealHook tests briefly install a non-blocking hook, as before) |
| Server | `node --test test/screenshotSecurity.test.js` | 19 tests, listed below |
| Form | `node --test test/screenshotConfigForm.test.js` | the frontend lib against the API |
| Frontend | `npm run lint && npm run build` | static checks |

What the agent suite covers:

- Shortcut recognition: every modifier combination.
- Key monitor: auto-repeat, key-up-only, bounded queue, ordinary keys untouched.
- Shared hook: paste and screenshot consumers coexist; a throwing consumer never blocks a key.
- Paste regression.
- Protocol: round-trip in each direction, validation, unknown fields refused.
- Settings and evaluator: defaults are detection-only; enforcement keys only from block; exclusions; allowed tools; thresholds.
- Catalogue and matcher: signed / packaged / renamed / name-only / forged signer / unknown.
- Rules.
- Correlator: all six rules and window edges.
- Sensitive classifier: categories, no text in the output, whole-word keywords.
- Analyzer: reports `unavailable`.
- Detection service:
  - events per kind, dedupe;
  - clear requested only under block with evidence;
  - confirmed only on the helper's confirmation;
  - failures (key-up, capture after block, clear failed, helper gone, hook not installed), once per outage;
  - excluded users;
  - sink errors swallowed.
- Upload contract: allowed keys only, no paths.
- Encrypted queue.
- Helper sensors with a fake window and probe: start/stop by policy, honest install failures, dedupe by sequence, clear outcome.
- Composite sensors, supervisor, router, application monitor.

What the server suite covers:

- Config validation: API and table.
- Enforcement keys refused on monitor.
- Event validation: content, titles and paths refused; forged claims refused.
- Every earlier policy type and incident source preserved.
- Ingest: auth, whole-batch validation, batch limit, idempotency.
- Incidents and alerts: severity and "blocked only when confirmed".
- Table constraints without the API.
- RLS.
- Policy delivery and hash change.
- Read route for all four roles.
- Agent / server / migration vocabulary contract.

## Manual — disposable Windows VM only (not performed)

Requires explicit approval. Do not run on a working desktop.

1. Enroll the VM. Assign `monitor_screenshots` to it.
2. Press PrtScn, Alt+PrtScn, Win+PrtScn and Win+Shift+S.
   - Expect `shortcut_detected` per press.
   - Expect a confirmed `screenshot_detected` when the image lands on the clipboard.
3. Start Snipping Tool, a renamed copy of a portable tool, and Notepad.
   - Expect `application_detected` for the first two, with the right match basis.
   - Expect nothing for Notepad.
4. Copy an ordinary image from a browser. Expect `clipboard_image_detected` only.
5. Switch to `block_screenshots` with `block_shortcuts: ["win_shift_s"]` and `clipboard_image_action: "clear"`.
   - Win+Shift+S: expect `shortcut_blocked` (unverified) and no overlay.
   - PrtScn: expect `screenshot_detected`, then `clipboard_image_cleared` (confirmed); pasting gives nothing.
   - Ctrl+V paste blocking (clipboard security) still behaves as before.
6. Kill the helper process. Expect one `enforcement_failed` / `helper_unavailable`, then recovery.
7. Focus an elevated window and press Win+Shift+S. Expect no suppression, and record what was logged (documents the UIPI limit).
8. Dashboard:
   - filter by endpoint, user, date, event type, source and decision;
   - check that incidents show source "Screenshot";
   - check that read_only and auditor can view but not edit policies.
9. Apply migration 0056 to a local Supabase (not hosted) and repeat the ingest via the real REST layer.
