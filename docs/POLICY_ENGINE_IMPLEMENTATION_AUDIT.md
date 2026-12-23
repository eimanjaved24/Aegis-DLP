# Policy engine: implementation audit (Stage 1)

Audited 2026-12-14 on `main` at `9c14d8d`, matching `origin/main`. The working tree was
clean apart from the untracked `.kilo/` and `pii_watcher.diff`, plus `stash@{0}`, all left
untouched. No branch or commit from another contributor touches policies. No central
security-event engine or unified risk engine exists in the repository yet (searched `src/`,
`lib/`, `agent/` and the remote branches).

## 1. Existing architecture

```
console (PoliciesPage, PolicyFormModal)
  → /api/policies (routes/policies.js, admin/super_admin + MFA for writes)
  → public.policies (one row per policy; per-type *_config jsonb)
agent PolicyWorker (poll) → GET /api/agents/policy
  → resolveEffectivePolicies (lib/policyResolver.js): one winner per type for this endpoint
  → { policies[], resolved_hash, poll_interval_seconds }
agent: if resolved_hash differs from the cached one → ApplyEffectivePolicies → save the cache (PolicyStore, DPAPI)
  → POST /api/agents/policy/ack { policy_ids, resolved_hash } → policy_acknowledgments
console sync status: GET /api/policies/:id/sync-status, GET /api/endpoints/sync-status
  compare each ack's applied_hash with the current resolved hash
```

## 2. Policy types (current `policies_type_check`, migration 0058)

| Type | Config column | Agent consumer |
|---|---|---|
| `block_usb_storage` (legacy) | — | `PolicyWorker` → `IUsbEnforcer` (USBSTOR driver switch); also an input to `UsbSecurity.Evaluate` |
| `block_file_copy` | `extensions` | `PolicyWorker` → `IFileCopyEnforcer` |
| `block_printing` (legacy) | — | `PrintSecurity` (legacy switch) |
| `pii_discovery` | `discovery_config` | `FileActivityWatcher` (scan on change) |
| `detect_phishing_url` | `phishing_config` | `PolicyWorker` → `PhishingDetectionState.Settings` |
| `detect_screen_text` | — | screen-text OCR |
| `monitor_clipboard`, `block_sensitive_clipboard` | `clipboard_config` | `ClipboardPolicyState` → `ClipboardSecurity.Decide`, `PasteKeyHook` |
| `monitor_printing`, `block_sensitive_printing` | `print_config` | `PrintSecurity.Evaluate` |
| `monitor_usb_devices`, `block_usb_devices` | `usb_config` | `UsbSecurity.Evaluate` + `UsbEnforcementPlanner` + device enforcer |
| `monitor_bluetooth_devices`, `block_bluetooth_devices` | `bluetooth_config` | `BluetoothSecurity.Evaluate` |
| `monitor_browser_uploads` | `browser_upload_config` | `BrowserUploadSecurity.Evaluate`, `BrowserUploadAttempts.Decide` |
| `monitor_network` | `network_config` | `NetworkMonitoring` (monitoring only, no enforcement) |
| `monitor_screenshots`, `block_screenshots` | `screenshot_config` | `ScreenshotSecurity.Evaluate` |
| `monitor_user_activity` | `user_activity_config` | `UserActivityMonitor` (monitoring only) |

Webcam blackout is **not** policy-controlled: it has no policy type. Common columns: `id`,
`name`, `type`, `enabled`, `target_type` (`all` / `device` / `group`), `target_id`,
`excluded_group_id`, `created_by`, `created_at`, `updated_at`.

## 3. Decision logic by module (agent)

Each module builds its own snapshot from the policy list
(`XxxPolicySnapshot.FromPolicies(policies, resolvedHash)`) and decides with its own pure
function:

| Module | Snapshot | Decision function | Decision → enforcement | Provenance on events today |
|---|---|---|---|---|
| USB devices | `UsbPolicySnapshot` | `UsbSecurity.Evaluate` → `UsbDecision` (`allow` / `alert` / `block` + reason + rule) | `UsbEnforcementPlanner.Plan` → device enforcer; `enforcement_status` reported | `policy_id`, `policy_hash`, `decision`, `decision_reason`, `matched_rule`, `would_block`, `enforcement_status` |
| Bluetooth | `BluetoothPolicySnapshot` | `BluetoothSecurity.Evaluate` | post-pairing remediation | `policy_id`, `policy_hash`, `would_block`, `enforcement_stage` |
| Print | `PrintPolicySnapshot` | `PrintSecurity.Evaluate(snapshot, job, verdict)` | spooler pause/cancel | `policy_id`, `policy_hash`, `would_block`, `enforcement_result` |
| Screenshot | `ScreenshotPolicySnapshot` | `ScreenshotSecurity.Evaluate` | helper (opt-in) | `policy_id`, `policy_type`, `policy_hash`, `decision`, `enforcement_mode`, `enforcement_action` |
| Browser upload | `BrowserUploadPolicySnapshot` | `BrowserUploadSecurity.Evaluate`, `BrowserUploadAttempts.Decide` | extension (opt-in) | `policy_id`, `policy_version` (text), `policy_hash`, `policy_decision`, `enforcement_*` |
| Clipboard | `ClipboardPolicySnapshot` | `ClipboardSecurity.Decide`, `PasteKeyHook.ShouldBlock` | paste block in the helper | `policy_hash` |
| Legacy USB storage / file copy | none (in `PolicyWorker`) | `Find(type)?.Enabled` | driver / file enforcer | file events: `policy_id`, `policy_hash` |
| PII discovery, phishing, screen text, network, user activity | per module | detection / monitoring only | none | `policy_id` on PII and phishing events |

The modules already separate "decided" from "enforced" (for example `would_block` and
`decision` against `enforcement_status`). But every module does it in its own format.

## 4. Synchronization

- **Poll:** `PolicyWorker` polls `GET /api/agents/policy`. It re-applies and acknowledges
  only when `resolved_hash` differs from the cached one.
- **Failed apply:** if applying fails, the new set is not saved and not acknowledged, so it
  is retried.
- **Ack:** the ack is refused (409) if a policy id is no longer effective for the endpoint.
  The echoed hash is stored as `applied_hash` and is not checked against the current hash.
- **Status:** `synced` when `applied_hash` equals the current resolved hash, `pending` when
  it differs, `never_synced` with no ack, and `overridden` or `excluded` for non-winners.

## 5. Hashing

`computeResolvedHash(winners)` = SHA-256 of
`JSON.stringify([{id, type, enabled, updated_at}] sorted by type)`.

- **Content changes are seen only through `updated_at`:** the config, targeting and
  exclusion contents are not hashed.
- **Every PATCH changes it:** `PATCH /policies/:id` always sets `updated_at`, so even a
  no-op save changes the hash and makes every targeted agent re-apply and re-acknowledge.
- **No per-policy hash:** there is no per-policy content hash and no version number.

## 6. Audit history

`logAuditAction` records `policy.create` (new value), `policy.update` (old and new) and
`policy.delete` (old), plus a `policy_changed` alert. There is no queryable version
history, no version numbers and no rollback.

## 7. Tables

- **`policies`:** RLS lets every signed-in role read, subject to
  `session_meets_role_requirements`, so admins need MFA. Writes go only through the service
  role in the API.
- **`policy_acknowledgments`:** keyed by `(endpoint_id, policy_id)`.
- **`audit_logs`:** the audit trail.

## 8. Roles

- **`GET /policies` and sync status:** `requireRole(null)`, meaning any signed-in role.
- **Create, update, delete:** `requireRole(['admin','super_admin'])`, and the middleware
  requires `aal2` (MFA) for those roles.

## 9. Tests

- **Manager:**
  - `policyResolver.test.js` (17 tests: precedence, exclusions, ties, hash order);
  - policy-form and config tests per module (`*ConfigForm`, `*Security`).
- **Agent:**
  - per-module `Evaluate` tests (USB, Bluetooth, Print, Screenshot, Browser upload, Clipboard);
  - `PolicyWorker` behaviour tests.

## 10. Gaps and sequence

| Gap | Plan |
|---|---|
| No version history or rollback | Migration 0059: `policy_versions` with immutable full snapshots, written by a trigger in the same transaction as the policy write; a version number allocated under the row lock with a unique `(policy_id, version)`; rollback through a `SECURITY DEFINER` function. |
| Hash ignores content | A content hash per policy, computed in the database from a canonical JSONB of every behaviour field (`policy_content_hash`). The effective-set hash moves to version 2 over `(type, id, content_hash)`, with a JS mirror of the canonicalisation for tests and as a fallback. |
| No shared decision contract | Agent `PolicyDecision`, `PolicyEvaluationRequest` and `PolicyEvaluationService`. The per-type rules (the existing pure `Evaluate` functions) are registered behind the service. Enforcement stays in the modules. |
| Provenance lacks version and decision id | `PolicyItem.version` and `content_hash` from the manager; event fields `policy_version`, `policy_content_hash` and `policy_decision_id` (pilot: USB). |
| Console | A version-history panel, comparison and rollback on the existing Policies page |

Sequence: versioning and hashing (manager) → evaluator foundation (agent) → USB pilot →
further modules in small groups → console → provenance → validation.

## Post-implementation status (2026-12-14)

This audit describes the state **before** the work. Its gaps were then addressed as follows:

- versioning and rollback: `POLICY_VERSIONING.md` (migration 0059);
- content hashing: `POLICY_HASHING.md`;
- the agent evaluator, with USB, Bluetooth and Print migrated: `CENTRAL_POLICY_EVALUATOR.md`
  and `POLICY_ENFORCEMENT_MIGRATION.md` (migration 0060).

`POLICY_ENGINE_COMPLETION_CHECKLIST.md` lists what remains.
