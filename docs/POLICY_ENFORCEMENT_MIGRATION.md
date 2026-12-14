# Moving enforcement modules onto the central evaluator

Status as of 2026-12-14, uncommitted. "Migrated" means three things: the
module's decisions go through `IPolicyEvaluationService`, its events carry
decision provenance, and the manager validates and stores that provenance.

## Matrix

| Module / policy types | Decision function | Status | Provenance on events | Failure behaviour |
|---|---|---|---|---|
| USB: `monitor_usb_devices`, `block_usb_devices` | `UsbPolicyEvaluator.Evaluate` | **Migrated (pilot)** | `usb_device_events` | fail-static |
| Bluetooth: `monitor_bluetooth_devices`, `block_bluetooth_devices` | `BluetoothPolicyEvaluator.Evaluate` | **Migrated** | `bluetooth_device_events` | fail-static |
| Print: `monitor_printing`, `block_sensitive_printing`, `block_printing` | `PrintPolicyEvaluator.Evaluate` (pre-decision and final) | **Migrated** | `print_events` | existing path: job released unjudged |
| Screenshots: `monitor_screenshots`, `block_screenshots` | `ScreenshotPolicyEvaluator.Evaluate` (5 call sites, partly in the user-session helper) | Not migrated: next group | none | unchanged |
| Browser uploads: `monitor_browser_uploads` | `BrowserUploadPolicyEvaluator.Evaluate` in the agent, plus the extension's own decision | Not migrated: needs an agreed extension/agent contract | none new (already has `policy_version`/`policy_hash` text fields) | unchanged (the extension's `fail_open`/`fail_closed` setting) |
| Clipboard: `monitor_clipboard`, `block_sensitive_clipboard` | `ClipboardSecurity.Decide`, `PasteKeyHook.ShouldBlock` | Not migrated: the paste decision runs inside a low-level keyboard hook with a hard time budget; needs measurement first | none | unchanged |
| Legacy `block_usb_storage`, `block_file_copy` | `PolicyWorker` (`Find(type)?.Enabled`), driver-wide | Exception: binary on/off, no per-item decision | USB events already report `legacy_usbstor_driver` decisions | unchanged |
| `pii_discovery`, `detect_phishing_url`, `detect_screen_text`, `monitor_network`, `monitor_user_activity` | detection and monitoring, not allow/block decisions | Exception: no enforcement decision to centralise | none | unchanged |

## How each migration was done

1. Add `PolicyProvenance` to the module snapshot in `FromPolicies`, from the
   same `PolicyItem` the module already uses. Print records one per policy,
   because it attributes by action.
2. Add `XxxPolicyRuleSet : IPolicyRuleSet<...>` that delegates to the existing
   evaluator and states the module's mode and failure behaviour.
3. Replace the direct call with `_evaluator.Evaluate(XxxPolicyRuleSet.Instance, ...)`;
   the evaluator is optional in the constructor (defaulting to `Shared`) and
   injected in `Program.cs`.
4. Add the three event fields as `init` properties with
   `JsonIgnore(WhenWritingNull)`. They are filled only for a versioned policy.
5. Manager: split `PROVENANCE_KEYS` off before the module validator
   (`splitKeys`, the same pattern as 0058 attribution), validate with
   `validatePolicyProvenance`, and store with `provenanceColumns`. Add the
   columns and check in `0060_policy_decision_provenance.sql`.
6. Tests:
   - parity: every fixture × policy shape equals the direct call;
   - provenance present when versioned, absent when not;
   - failure behaviour;
   - manager ingest stores, validates and rejects;
   - the module's existing suite still passes.

## Next group, and what it needs

- **Screenshots:** the same steps. The helper-process path decides in the user
  session, so the provenance must travel over the helper pipe. Five call sites.
- **Browser uploads:** decide which side's decision is authoritative and
  carries the decision id, given the extension's own `fail_open`/`fail_closed`.
  Reuse the existing `policy_version` text field, or move to the integer
  column, without breaking older extensions.
- **Clipboard:** measure the evaluator's overhead inside the hook (it allocates
  a GUID and a record per decision) before routing `PasteKeyHook.ShouldBlock`
  through it. `ClipboardSecurity.Decide` (off the hook) can move first.
