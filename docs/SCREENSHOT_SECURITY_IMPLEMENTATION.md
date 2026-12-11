# Screenshot Security — Implementation

## Agent (`agent/`)

| File | Contents |
|------|----------|
| `Models/ScreenshotModels.cs` | `ScreenshotConfig` (policy JSON), `ScreenshotEventItem` (upload contract), batch request/response |
| `Services/ScreenshotSecurity.cs` | vocabularies, `ScreenshotSettings`, `ScreenshotAppRule`, `ScreenshotPolicySnapshot/State`, `ScreenshotPolicyEvaluator` |
| `Services/ScreenshotApplications.cs` | catalogue (8 tools), matcher, `WindowsExecutableIdentityResolver`, `WmiProcessStartSource` |
| `Services/SharedKeyboardHook.cs` | the single per-process `WH_KEYBOARD_LL` hook; consumers register; `PasteKeyHook`'s hook thread moved here |
| `Services/ScreenshotHelperSensors.cs` | key recognizer/monitor, clipboard image probe (header-only) and clear, `ScreenshotHelperSensors`, `CompositeHelperSensors` |
| `Services/ScreenshotDetection.cs` | sensitive-screen classifier/analyzer, correlator, `ScreenshotDetectionService`, `ScreenshotApplicationMonitor`, queue, uploader, `SessionHelperMessageRouter` |

Modified files:

- `PolicyModels.cs`: `screenshot_config`.
- `AgentOptions.cs`: `ScreenshotEventFlushIntervalSeconds` = 15.
- `ManagerApiClient.cs`: `UploadScreenshotEventsAsync`.
- `PolicyWorker.cs`: applies the snapshot; both types are known.
- `Program.cs`: DI.
- `PasteKeyHook.cs`: now a consumer of the shared hook. Behaviour is unchanged: it decides on key-down only.
- `HelperMessageWindow.cs`: per-owner, reference-counted clipboard listening.
- `SessionHelperProtocol.cs`: new messages `screenshot_shortcut`, `screenshot_clipboard_image`, `screenshot_clipboard_cleared` and `screenshot_clipboard_action`. `HelperPolicy.Screenshot` and two optional `HelperStatus` flags. All are validated, and unknown fields are refused.
- `SessionHelperConnection.cs`, `SessionHelperClient.cs`: dispatch.
- `SessionHelperSupervisor.cs`: starts a helper for a screenshot policy alone, and reports unexpected helper exits.

Keyboard hook constraints:

- One hook per helper; screenshot and paste share it.
- The callback stays trivial: a recognizer and a bounded report queue (32).
- Auto-repeat is not re-reported. The key-up of a swallowed key-down is also swallowed.
- A PrtScn seen only on key-up (some keyboards and shells) is reported but never "suppressed". Under a block policy it becomes `enforcement_failed` / `key_up_only`.
- No synthetic input is ever sent. Injected keystrokes are flagged (`input_injected`), not trusted.

Clipboard:

- Only the image header is read (`BITMAPINFOHEADER`, PNG IHDR). The helper's own window's images are ignored.
- A clear is executed only for a `screenshot_clipboard_action` whose sequence is still current. It is confirmed only if the sequence changed and no image format remains. Otherwise the result is `clipboard_busy`, `clipboard_changed` or `clear_not_confirmed`.

## Database (`manager/supabase/migrations/0056_screenshot_security.sql`)

The migration is additive and idempotent:

- `policies_type_check`: restated in full, adding `monitor_screenshots` and `block_screenshots`.
- `policies.screenshot_config` jsonb, with `screenshot_config_is_valid(cfg, type)` and the `policies_screenshot_config_shape` check. Enforcement keys are allowed on the block type only.
- `incidents_source_check`: restated in full, adding `screenshot`.
- `screenshot_events`: typed CHECKs on every vocabulary, plus consistency constraints:
  - failure reason ⇔ failed/unsupported;
  - status needs an action;
  - `confirmed` only for an observed clipboard clear;
  - termination only as `unsupported`;
  - `enforcement_failed` ⇒ failed.
- Indexes on endpoint, time, type, `lower(user_name)`, decision, source and correlation id.
- `incidentize_screenshot_event` (security definer). For alerting events and every `enforcement_failed` it writes:
  - an incident (`source 'screenshot'`): `blocked` only when the outcome was confirmed, else `logged` / `allowed`;
  - an `incident_created` alert: critical for failures; warning for block / would_block, sensitive or high-confidence screenshots; otherwise info.
- RLS: select for `authenticated` via `session_meets_role_requirements()`; all privileges revoked from anon/public.

## Manager API (`manager/server/`)

- `src/lib/screenshotSecurity.js`: `validateScreenshotConfig`, `validateScreenshotEventItem` (whole batch rejected on the first bad item; paths and unknown fields refused; enforcement-honesty rules), `toScreenshotRow`, `parseScreenshotQuery`.
- `POST /api/agents/screenshot-events`: agent token; ≤ 1000 events; upsert on `event_id` (idempotent re-send).
- `GET /api/agents/policy`: adds `screenshot_config`.
- `POST/PATCH /api/policies`: new types; config validated against the (new or stored) type. Leaving a screenshot type clears the config. Changing between the two types re-validates the stored config, so enforcement keys can't survive a move to monitor. Admin / super_admin only, audited, with a `policy_changed` alert.
- `GET /api/screenshot-events`: any dashboard role (super_admin, admin, auditor, read_only).
  - Filters: `endpoint_id`, `user_name` (with or without domain, case-insensitive), `from`, `to`, `event_type`, `detection_source`, `decision`, `enforcement_status`, `app_key`, `correlation_id`.
  - Paginated (default 50, max 200).

## Dashboard (`manager/frontend/src/`)

- `lib/screenshotConfig.js`: form state ↔ config (defaults omitted, so a default policy saves `null`), impact warnings shown before saving, labels, query builder.
- `components/ScreenshotSecuritySettings.jsx`: settings in the policy form. Enforcement controls appear only for `block_screenshots`.
- `components/ScreenshotActivityPage.jsx`: the new **Screenshot Activity** tab, with filters, an evidence summary, and expandable detection / application / policy details.
- `PolicyFormModal.jsx`, `PoliciesPage.jsx`, `App.jsx`, `incidentLabels.js`, `api.js`: wiring and labels.

## Windows limitations

- `WH_KEYBOARD_LL` does not see keys sent to elevated windows (UIPI), the secure desktop, or Win+L. Suppression is therefore best effort and reported `unverified`.
- Windows may still capture after a suppressed key; this is detected afterwards as `capture_after_block`.
- Win+PrtScn writes a file directly; a file-only capture with no clipboard image is detected only as a shortcut.
- Tools that capture without the clipboard or a known shortcut (save to file, upload, screen recorders) are seen only as application launches.
- WMI process tracing needs the service's privileges. If it fails, application monitoring logs a warning and stays off.
- No OCR engine ships in this build, so sensitive-screen classification reports `unavailable`. Adding one would need approval:
  - `Windows.Media.Ocr` requires a TFM change;
  - Tesseract requires a new dependency.
  The classifier itself is implemented and tested.
- Applications are never terminated (v1). There is no capture shield or overlay.
