# Screenshot Security — Architecture

Section 8 of the Aegis-DLP module list. Migration `0056_screenshot_security.sql`.

## Principles

- **Detection by default.** `monitor_screenshots` never acts. `block_screenshots` enforces only what its
  config turns on (`block_shortcuts`, `clipboard_image_action: "clear"`); with default config it also only detects.
- **Metadata only.** No screenshot, frame, clipboard image bytes, clipboard text, OCR text, window title or
  executable path leaves the endpoint. Images are described by format, width, height and bit depth.
- **Honest outcomes.** A suppressed shortcut is `unverified` (the shell can still capture). Only a clipboard
  clear the agent saw take effect is `confirmed`. Blocked applications are reported `unsupported`; nothing is
  terminated in v1. Every failure is an `enforcement_failed` event and always alerts.
- **No universal-prevention claim.** Phones, remote/elevated/secure-desktop capture, GPU capture,
  `BitBlt` from arbitrary processes and screen-recording tools are out of scope.

## Components and data flow

```
 user session (helper process, same exe, per session)            Session 0 (Windows service)
 ┌─────────────────────────────────────────────┐   named pipe    ┌────────────────────────────────────────────┐
 │ SharedKeyboardHook (ONE WH_KEYBOARD_LL)     │  (ACL'd, v1     │ SessionHelperSupervisor  ── policy ──┐     │
 │   ├─ PasteKeyHook        (clipboard sec.)   │   JSON frames)  │ SessionHelperMessageRouter            │     │
 │   └─ ScreenshotKeyMonitor ──────────────────┼── shortcut ────▶│   ├─ ClipboardScanHandler             │     │
 │ HelperMessageWindow (ref-counted listener)  │                 │   └─ ScreenshotDetectionService ◀─────┘     │
 │   └─ WindowsClipboardImageProbe ────────────┼── image meta ──▶│        ├─ ScreenshotCorrelator (Module 1)   │
 │        TryClear(seq) ◀──────────────────────┼── clear(seq) ───│        ├─ ScreenshotPolicyEvaluator (6)     │
 │                         ────────────────────┼── cleared ─────▶│        ├─ ISensitiveScreenAnalyzer (5)      │
 └─────────────────────────────────────────────┘                 │        └─ IScreenshotEventSink              │
                                                                 │ ScreenshotApplicationMonitor (3)            │
                                         WMI Win32_ProcessStartTrace ─▶ WindowsExecutableIdentityResolver   │
                                                                 │ ScreenshotEventQueue (DPAPI, encrypted)     │
                                                                 │ ScreenshotEventUploader ────────────────────┼──▶ POST /api/agents/screenshot-events
                                                                 └────────────────────────────────────────────┘
 manager: validate → screenshot_events (event_id unique) → trigger incidentize_screenshot_event → incidents + alerts
 dashboard: GET /api/screenshot-events (filters) → Screenshot Activity tab; Policies → screenshot settings
```

Correlation runs in the service because keyboard and clipboard signals come from the helper and process
signals come from the service. The helper is a sensor plus one actuator (clipboard clear), which acts only
on the service's request for an exact clipboard sequence number.

## The eight modules

| # | Module | Where |
|---|--------|-------|
| 1 | Screenshot detection | `ScreenshotCorrelator`: image + shortcut / tool evidence → none / suspected / confirmed |
| 2 | Shortcut detection | `ScreenshotKeyRecognizer`, `ScreenshotKeyMonitor` on the shared hook |
| 3 | Application detection | `ScreenshotAppCatalogue`, `ScreenshotAppMatcher`, `WindowsExecutableIdentityResolver`, `ScreenshotApplicationMonitor` |
| 4 | Screen capture event | `ScreenshotEventItem` contract; `screenshot_events` table |
| 5 | Sensitive screen detection | `SensitiveScreenClassifier` (reuses `ClipboardSensitiveDetector`), `OcrSensitiveScreenAnalyzer` (reports `unavailable`) |
| 6 | Policy evaluation | `ScreenshotPolicySnapshot`, `ScreenshotSettings`, `ScreenshotPolicyEvaluator` → `ScreenshotPolicyDecision` |
| 7 | Allow / block | helper suppression + clipboard clear, outcome reporting in `ScreenshotDetectionService` |
| 8 | Event logging | queue/uploader, API validation, table + indexes, incident trigger, RLS, dashboard |

## Correlation rules (Module 1)

Evaluated in order when an image appears on the clipboard:

1. The clipboard owner is a catalogued tool matched at medium/high confidence → **confirmed** (match confidence).
2. An unsuppressed capture shortcut within the window (default 5 s, 1–30) → **confirmed, high**.
3. A suppressed shortcut within the window → **suspected, medium**, and an `enforcement_failed`
   (`capture_after_block`) event.
4. The owner matched by process name only → **suspected, low**.
5. A catalogued tool launched within the window → **suspected, medium**. One seen in the last 10 min → **suspected, low**.
6. Otherwise none: an image on the clipboard is not, by itself, a screenshot.

## Application identity (Module 3)

Process name, `OriginalFilename`, `ProductName`, signature (WinVerifyTrust, no UI, no network revocation)
and SHA-256 are combined. Confidence levels:

- **high:** a verified signer and a matching name/resource, or a protected install path (WindowsApps / System32 / SystemApps).
- **medium:** a version-resource match, which survives renames.
- **low:** the process name only.

Hashing and signature checks run only for catalogue candidates or when a `sha256:` or `signer:` rule exists.
Results are cached by (path, size, mtime). Paths are used locally and never uploaded.

## Policy model (Module 6)

Both types may be assigned (all / group / device, with exclusions, usual precedence). If both apply,
`block_screenshots` keys win. Enforcement keys come only from `block_screenshots`. The decision carries:

- policy id, type and resolved hash;
- detection type;
- decision: `allow` / `alert` / `block` / `would_block`;
- reason;
- enforcement mode: `alert` / `enforce`;
- enforcement action;
- the matched rule.

Excluded users produce nothing.
