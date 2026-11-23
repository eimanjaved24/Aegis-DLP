# Webcam Privacy Protection: Windows Blackout Enforcement

Teammate 3's module of Aegis-DLP Webcam Privacy Protection
(shared contract: [`docs/webcam-privacy-contract.md`](../../docs/webcam-privacy-contract.md)).

```
Webcam → OpenCV → YOLO detection → Detection event → Privacy decision → [ Windows blackout overlay ]
                                                                          ^ this module
```

It takes detection events (already produced upstream, or simulated) and
decides whether to black out the screen, for how long, and when to restore.
It needs no webcam and no model, and never touches images.

## Layout

| Path | What |
|---|---|
| `src/EndpointDlp.WebcamPrivacy.Enforcement/` | Class library (net8.0-windows, WPF) |
| `├─ PrivacyDetectionEvent.cs` | Incoming event contract + JSON parsing/validation |
| `├─ PrivacyEnforcementOptions.cs` | Configuration + validation + hard ceilings |
| `├─ PrivacyEnforcementController.cs` | Decision logic: thresholds, persistence, cooldown, timeout, state |
| `├─ PrivacyRestoreController.cs` | Restore with retry, timeout, fail-open; who may restore |
| `├─ PrivacyEnforcementState.cs` | State snapshot, decisions, audit record, wire names |
| `├─ IBlackoutOverlay.cs` | Overlay + display interfaces, display selection |
| `└─ Windows/` | Real implementation: `WpfBlackoutOverlay`, `BlackoutOverlayWindow`, `Win32DisplayProvider` |
| `demo/EndpointDlp.WebcamPrivacy.Enforcement.Demo/` | Console demo with simulated events |
| `tests/EndpointDlp.WebcamPrivacy.Enforcement.Tests/` | xUnit tests (fakes + manual clock; opt-in real-UI smoke tests) |

**Why it is not under `agent/`:** `agent/EndpointDlp.Agent.csproj` compiles
every `.cs` file below `agent/`, so files placed there would silently become
part of the agent build. Keeping it at `WebcamPrivacy/Enforcement/` (next to
the planned `WebcamPrivacy/Capture/` and `WebcamPrivacy/Detection/`) leaves
the agent completely untouched.

## Windows framework and process architecture

- **WPF**, the same framework the agent already references
  (`Microsoft.WindowsDesktop.App.WPF`).
- The agent runs as a **LocalSystem Windows Service in Session 0**
  (`install.ps1`: `New-Service` without `-Credential`). A Session 0 service
  **cannot show a window on the user's desktop**. The agent hit exactly this
  with `LockWorkStation` (see `agent/Services/InteractiveSessionLauncher.cs`).
  So the overlay must run **in the interactive user's session**, never in
  the service itself.
- `WpfBlackoutOverlay` owns its own background STA thread and Dispatcher,
  so it works from any host (console, WPF app, the session helper) without
  needing the caller's UI thread.

## Overlay behaviour

- One borderless, **topmost, solid black** window per covered monitor,
  positioned in physical pixels with `SetWindowPos` (correct across mixed DPI).
- **Primary monitor only** by default; `monitor_all_displays: true` covers every monitor.
- Optional minimal text on the primary window: *"Aegis Privacy Protection
  Active"* / *"Potential visual capture device detected. Screen protection
  is active."*, a **Restore screen (Esc)** button (if manual override is
  enabled), and the hint *"Emergency restore: Ctrl+Shift+R"*.
- Never shows, captures or saves screenshots or webcam frames. No network.

## Detection event contract (input)

```json
{
  "event_id": "demo-event-001",
  "detection_type": "phone",
  "confidence": 0.94,
  "detected_at": "2026-11-23T18:30:00Z",
  "camera_id": "camera-0",
  "reason": "confirmed_phone_detection",
  "confirmed": true,
  "consecutive_detections": 3
}
```

| Field | Required | Meaning |
|---|---|---|
| `event_id` | yes | Unique id (≤128 chars) |
| `detection_type` | yes | `phone` or `camera` |
| `confidence` | yes | 0.0–1.0 |
| `detected_at` | yes | ISO-8601 timestamp; events older than `max_event_age_seconds` are ignored |
| `camera_id` | no (default `camera-0`) | Which webcam |
| `reason` | no | Upstream reason; reused as the activation reason |
| `confirmed` | no (default false) | Upstream already confirmed persistence → skip local consecutive counting |
| `consecutive_detections` | no | Upstream frame count; satisfies the persistence check when ≥ the requirement |
| `action` | no | Informational only; enforcement makes its own decision |

Unknown fields are ignored (forward compatible). There is **no field for
images, frames or crops**, by design.

Entry point: `PrivacyEnforcementController.HandleDetectionAsync(PrivacyDetectionEvent, CancellationToken)`.
Also `ClearDetectionAsync()`, `RestoreAsync(RestoreReason)`, `UpdateOptionsAsync(options)`, `State`, `DisposeAsync()`.

### Audit record (output)

`EnforcementRecorded` emits exactly the shared Privacy Event Contract fields:
`event_id, detection_type, confidence, detected_at, camera_id, action, reason`.
It fires only for real outcomes (`blackout_activated`, `log_only`,
`activation_failed`, `restored`, `restore_failed`, `restore_denied`), not for
every 2–5 FPS frame.

## Configuration

| Option (snake_case JSON) | Default | Range | Shared-contract name |
|---|---|---|---|
| `enabled` | true | | `enabled` |
| `blackout_enabled` | true | false = `log_only` | `blackout_enabled` |
| `target_detection_classes` | `["phone","camera"]` | non-empty subset | `target_detection_classes` |
| `minimum_confidence` | 0.6 | 0–1 | `confidence_threshold` |
| `required_consecutive_detections` | 3 | 1–100 | `consecutive_detection_threshold` |
| `consecutive_window_seconds` | 3 | 1–60 | (enforcement only) |
| `blackout_duration_seconds` | 30 | 1–**600** | `blackout_duration` |
| `cooldown_seconds` | 10 | 0–3600 | `cooldown_seconds` |
| `restore_on_detection_clear` | true | | (enforcement only) |
| `manual_override_enabled` | true | | (enforcement only) |
| `monitor_all_displays` | false | | (enforcement only) |
| `show_status_message` | true | | (enforcement only) |
| `max_event_age_seconds` | 30 | 1–300 | (enforcement only) |

`detection_fps` belongs to capture/detection, not here. **Team action:** the
shared contract and this task use different names for three settings (right
column). Agree on one set before policy sync is wired up. Invalid
configuration is never enforced: status becomes `ConfigurationInvalid`
and nothing is blacked out.

## Decision rules

1. Disabled / invalid config / stopped → ignored.
2. Invalid event → rejected. Stale or future-dated event → ignored/rejected.
3. Class not targeted → ignored.
4. Below `minimum_confidence` → ignored, and the consecutive count for that class resets.
5. Already active → `already_active`: never restarts or extends the overlay.
6. In cooldown → `suppressed_by_cooldown`.
7. Not yet persistent (unless `confirmed` / `consecutive_detections`) → `counted (n/required)`.
8. `blackout_enabled: false` → `log_only`.
9. Otherwise activate. Ends on timeout, detection clear (if enabled), manual,
   emergency, user closing the overlay, overlay self-expiry, config change, or shutdown.
   Cooldown starts after every restore.

All operations (and the timeout timer) are serialized through one async gate,
so simultaneous events cannot double-activate.

## Recovery mechanisms (fail-open)

The blackout is a temporary privacy curtain, never a lock:

| Mechanism | Can it be disabled? |
|---|---|
| Automatic timeout (`blackout_duration_seconds`, hard max 600s) | No |
| Overlay self-expiry: closes itself at duration + 5s even if the controller is stuck or gone | No |
| Emergency restore: **Ctrl+Shift+R** on the overlay | No |
| Alt+F4 / closing the window → treated as a restore | No |
| Manual restore: **Esc** or the *Restore screen* button | Yes (`manual_override_enabled`) |
| Process exit/crash: overlay runs on a background thread; Windows destroys a dead process's windows | No |
| Ctrl+Alt+Del, Ctrl+Shift+Esc (Task Manager), Alt+Tab, Win key | Never intercepted |

Failure handling: overlay activation errors, activation timeouts (5s), no
usable monitor, display enumeration errors → `activation_failed`, nothing
left on screen. Restore errors are retried once and bounded by a timeout; if
the overlay still can't be confirmed hidden, enforcement still ends
(`restore_failed`, logged) and the self-expiry closes the windows. A show
that times out but completes later is cleaned up automatically. A cancelled
activation never leaves windows up.

It does **not**: install global keyboard/mouse hooks, block input, disable
Task Manager or shortcuts, touch the registry, lock the workstation, or
persist across reboots.

## Demo mode

All events are **SIMULATED** (the demo says so on start); no webcam, no model.

```powershell
cd WebcamPrivacy\Enforcement
dotnet run --project demo\EndpointDlp.WebcamPrivacy.Enforcement.Demo                 # interactive menu
dotnet run --project demo\EndpointDlp.WebcamPrivacy.Enforcement.Demo -- --auto       # scripted end-to-end check
dotnet run --project demo\EndpointDlp.WebcamPrivacy.Enforcement.Demo -- --event my-event.json --duration 10
#   options: --duration <s> (default 10, --auto 3), --all-displays
```

Interactive keys: `1` phone, `2` camera, `3` low-confidence, `4` three
unconfirmed frames, `5` detection cleared, `r` manual restore, `e` emergency
restore, `s` state, `q` quit. **The demo really blacks out your screen.** Run it
only when you mean to, and warn anyone sharing the machine.

## Testing

```powershell
cd WebcamPrivacy\Enforcement
dotnet test tests\EndpointDlp.WebcamPrivacy.Enforcement.Tests      # 83 tests, no display needed
$env:AEGIS_OVERLAY_UI_TESTS = "1"; dotnet test tests\EndpointDlp.WebcamPrivacy.Enforcement.Tests --filter WpfOverlaySmokeTests   # real overlay (blacks out the screen)
```

The unit tests use a fake overlay, fake displays and a manual clock. They
cover activation, restore, confidence thresholds, persistence, repeated
events, cooldown, timeout, manual/emergency restore, cancellation, multiple
monitors, invalid configuration, UI failures/timeouts and shutdown during a blackout.

### Verified (2026-11-24, Windows 10, one 1920×1080 monitor)

- 83/83 unit tests, stable over 5 runs; 4/4 real-overlay smoke tests.
- `--auto` demo against the real overlay: all checks pass (window visible,
  topmost, exact monitor bounds; timeout restore; emergency restore through the
  API; shutdown restore; no windows left afterwards).
- Esc on the live overlay restored it (`manual_restore`).

### Not yet verified

- **Ctrl+Shift+R typed on the live overlay.** Only the API path and the
  event wiring are tested. My synthetic keypress test was stopped before it finished.
- **Multiple monitors on real hardware** (only one monitor available); covered by unit tests only.
- **Focus when started from a background process.** Windows may refuse to
  give the overlay keyboard focus. The user then has to click the black
  screen before Esc/Ctrl+Shift+R work. The timeout and Alt+F4 after a click still apply.

## Integration with the main agent (not done here, by design)

No agent file was changed. The intended path:

1. **Host:** run the overlay inside the existing **per-session helper**
   (`SessionHelperHost`, launched into the user's session by
   `SessionHelperSupervisor` via `InteractiveSessionLauncher`), not in the
   Session 0 service. The helper creates `WpfBlackoutOverlay` +
   `Win32DisplayProvider` + `PrivacyEnforcementController`.
2. **Protocol:** add a typed message to `SessionHelperProtocol`
   (service → helper), e.g. `privacy_detection` carrying the event fields
   above, plus webcam settings on `HelperPolicy`. Following that protocol's
   rules: fixed shape, validated, no images.
3. **Back to the service:** helper → service message carrying
   `PrivacyEnforcementRecord` (metadata only) for upload/audit.
4. **Policy:** a `webcam_config` JSONB on `public.policies` with a
   `webcam_config_is_valid` check, like `network_config` (migration 0043).
   The next free migration number must be agreed with the team.
5. **Single webcam watcher:** capture stays in Teammate 1's module; the agent
   must not open the webcam itself.

Owners of those files (session helper, protocol, policy sync, migrations)
make those changes. This module only exposes the interfaces above.
