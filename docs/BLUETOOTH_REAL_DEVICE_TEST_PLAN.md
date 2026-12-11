# Bluetooth Security — Real-Device Test Plan

**Status: plan only. None of these live tests has been executed.**

**Repository state:**
- Prepared against `main` at `9b3f4a2`.
- The Bluetooth implementation is `32d8c58`; no Bluetooth file changed between `32d8c58` and `9b3f4a2`.
- The working tree was clean apart from the untracked `.kilo/` and `pii_watcher.diff`.

**Evidence labels:**
- **[code]** means read from source.
- **[test]** means covered by an automated test that passes today.
- **[unverified]** means predicted from code and never observed on hardware.

Hardware and environment: `BLUETOOTH_HARDWARE_REQUIREMENTS.md`. Results sheet: `BLUETOOTH_TEST_RESULTS_TEMPLATE.md`.

---

## 0. How the implementation actually works

Each point below matters for testing.

**Data source [code]: `WindowsBluetoothDeviceSource`**
- Device tree: `SetupDiGetClassDevs(DIGCF_PRESENT | DIGCF_ALLCLASSES)`.
  - Device nodes `BTHENUM\DEV_<addr>` (Classic) and `BTHLE\DEV_<addr>` (LE) are treated as paired devices.
  - Service nodes `BTHENUM\{uuid}…_<addr>` and `BTHLEDEVICE\{uuid}…_<addr>` supply service/GATT UUIDs and Device ID `VID&…_PID&…`.
- Win32 Bluetooth API: `BluetoothFindFirstDevice` with authenticated + remembered + connected and **`fIssueInquiry = FALSE`**.
  - This is the radio's cache; there is no air scan.
  - It supplies Class of Device, `fConnected` and `fAuthenticated` for **Classic devices only**.
- No pairing keys, link keys or PINs are read.

**Change detection [code]: `BluetoothDeviceMonitor`**
- `CM_Register_Notification` on the Classic and LE device-interface classes triggers a rescan, debounced by 750 ms.
- There is also a periodic rescan every **30 s**.
- Each rescan is diffed against the persisted inventory, which is DPAPI-encrypted at `%ProgramData%\EndpointDLP\bluetooth-devices.json`.
- Nothing is emitted unless something changed.
- An enumeration *error* is skipped and never read as removal ([test] `EnumerationFailure_IsNotRemoval`).

**Event types [code]**
- `discovered`: first run with no saved inventory.
- `paired`: a new or returning device.
- `removed`.
- `connected` / `disconnected`: Classic only; LE connection state is always `unknown`.
- `metadata_updated`.
- `policy_applied`: the decision or enforcement status changed.

**Identity [code]**
- Device key = `"bt-" + SHA-256("bt-device:" + ADDRESS)[:24]`.
- If Windows gives no address, the key falls back to a hash of the instance id (`identity_status = instance_only`).
- Only `…:EE:FF` (`address_suffix`) of the address is uploaded.
- Embedded addresses in names are replaced with `[address]`.
- The manufacturer comes only from a Device ID vendor id, never from the name.

**Decision order [code]: `BluetoothPolicyEvaluator`. First match wins:**
1. Block device rule.
2. Allow device rule.
3. Blocked category.
4. Allowed category.
5. Unknown device (no address, or category `unknown`) → `unknown_device_action` (default `alert`).
6. `require_approval` → `unapproved_device_action` (default `alert`).
7. Otherwise `allow`.

Device rules take three forms: `bt-<24 hex>`, `vendor:sig|usb:vvvv[:pppp]`, and the console input `address=AA:BB:…`, which is stored only as its key.

**Remediation [code]: only under an enabled `block_bluetooth_devices`, only when the decision is `block`, and only after pairing**

`disable_device` (default):
- `CM_Disable_DevNode(CM_DISABLE_UI_NOT_OK)` on the `BTHENUM\DEV_…` / `BTHLE\DEV_…` node.
- Verified by `CM_Get_DevNode_Status` showing `CM_PROB_DISABLED`.
- Reversible: re-enabled with `CM_Enable_DevNode` when the decision stops being `block`, the device turns out to be protected input, or the policy is switched off.

`remove_pairing`:
- `BluetoothRemoveDevice(address)`.
- Verified by up to 3 snapshots, 500 ms apart, no longer showing the device paired.
- **Not reversible by the agent**: the user must pair again.
- When the device disappears, the `removed` event carries `remediated_confirmed`.

Remediation is never attempted when:
- the device is protected input (`keyboard`, `mouse`, `input`) → `protected_input`;
- the device has no address → `remediation_unsupported`;
- the node is already disabled by someone else → `already_remediated`, and it is left as is.

Failures and backoff:
- A failure → `remediation_failed`; a non-verified success → `remediation_unverified`.
- After 3 failed attempts → `backoff`, with one retry per hour.
- `apply_to_paired_devices = false` makes a decision change on an already-paired device be reported but not acted on.

**Risk [code]: `BluetoothRiskScorer`**

| Factor | Points |
|---|---|
| `rule:blocked_device` | 60 |
| `rule:blocked_category` | 45 |
| `policy:unapproved` | 30 |
| `policy:unapproved_input` | +10 |
| `identity:no_address` | 15 |
| `identity:unknown_category` | 10 |
| `capability:file_transfer` (not when `file_transfer` is itself the blocked category) | 10 |
| `capability:network_or_serial` | 5 |
| `enforcement:not_remediated` (failed / unverified / unsupported / backoff) | 15 |
| `history:repeated` | 5 per earlier block decision, max 15 |
| `rule:allowed_device_cap` (negative) | caps an allowed device at 15 |
| `score:clamp` | caps the score at 100 |

- Bands: low < 25 ≤ medium < 50 ≤ high < 75 ≤ critical.
- An alert is raised for: a block or alert decision; failed / unverified / unsupported / restore_failed; or risk ≥ `alert_min_risk` (default 50).
- The manager *refuses* an event whose factors don't sum to the score, or whose band doesn't match.

**Delivery [code]**
- Encrypted queue `%ProgramData%\EndpointDLP\bluetooth-events-queue.jsonl`, at most 20,000 lines; when full, new events are dropped and an error is logged.
- The uploader runs every 30 s with batches of 100 to `POST /api/agents/bluetooth-events`.
- Event ids are deterministic per (machine, device, sequence, time), so a re-sent event is stored once (`upsert … onConflict event_id ignoreDuplicates`).

**Manager [code]**
- Validation refuses: addresses, device paths, unknown fields, inconsistent enforcement claims, and risk factors that don't sum to the score.
- The `bluetooth_devices` latest-state table is kept by trigger, and late events are ignored.
- Incidents are created by trigger **only for `alert = true` rows of type `discovered`, `paired` or `policy_applied`**.
  - Severity: `remediation_failed` → critical. Other remediation statuses (including `protected_input`) → warning. Otherwise by band: critical → critical, high → warning, else info.
  - `action_taken`: `blocked` only for `remediated_confirmed` / `already_remediated`.
- RLS lets signed-in dashboard roles read. The API returns the full device key only to `admin` / `super_admin`; other roles get an 11-character prefix.

### Code-derived risks to look for during testing

| # | Observation | Status | Covered by |
|---|---|---|---|
| R1 | Turning the radio off may make the paired-device nodes non-present without an enumeration error. The snapshot is then "usable" with 0 devices, so **every device may be reported `removed`**, then `paired` (seen before) when the radio returns. Under a block policy, a returning device is remediated again and its `history:repeated` risk grows. | [unverified] | T-EDGE-03 |
| R2 | Any non-2xx upload response (400 validation error, 401 expired token, 5xx) throws. The batch stays at the head of the queue and is retried every 30 s. One event the manager rejects blocks all later Bluetooth events from that endpoint. | [code] | T-LOG-10, T-LOG-11 |
| R3 | Switching the policy off (no Bluetooth policy left) re-enables agent-disabled nodes (`RestoreAll`) but **emits no events**. The dashboard keeps showing the last remediation state. | [code] | T-ENF-F2 |
| R4 | LE connection state is never read (`Connected = null` for LE), so there are **no `connected`/`disconnected` events for LE**. Classic connection changes are noticed only by the 30 s rescan, so `occurred_at` is the *scan* time, up to ~30 s after the real change. | [code] | T-PAIR-04, T-PAIR-07 |
| R5 | Remembered but unauthenticated Classic devices from the radio cache (`fReturnRemembered`) can appear with `paired = no`. | [code], hardware [unverified] | T-DISC-08 |
| R6 | When a protected device's node was disabled earlier, its restore result is not checked on the protected-input path. | [code] | T-BLK-06 |
| R7 | `remove_pairing` under a policy that still blocks: if the user re-pairs, the device is removed again, with risk rising by `history:repeated`. | [code] | T-ENF-C2 |
| R8 | Resolvable private addresses (LE): stable keys rely on Windows reporting the identity address for bonded devices. | [unverified] | T-ID-05 |

---

## 1. Global preconditions (every live test)

1. The test machine, devices and manager are as in `BLUETOOTH_HARDWARE_REQUIREMENTS.md`. The wired keyboard and mouse are connected.
2. The agent is installed as a service:
   - `Get-Service EndpointDlpAgent` (or the installed name) is Running;
   - `(Get-CimInstance Win32_Service -Filter "Name='<svc>'").StartName` is `LocalSystem`.
3. The endpoint is enrolled and visible in the console. Note its endpoint id.
4. A dedicated **test group** contains only the test endpoint. All Bluetooth test policies target that group (or that device), never `all`.
5. Baseline captured. Save the output of:
   ```
   Get-PnpDevice -Class Bluetooth | Select Status,Class,FriendlyName,InstanceId
   Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'BTH*' | Select Status,FriendlyName,InstanceId
   ```
   Also take a screenshot of Settings → Bluetooth & devices.
6. A System Restore point or disk image has been taken.
7. Agent log location noted (the service's logging configuration). Search for lines prefixed `[BT]` and `[POLICY] monitor_bluetooth_devices`.
8. The tester knows each spare device's address. It is needed only to create `address=` rules in the console, and is shown in Device Manager → device → Details → "Bluetooth device address" / the `DEV_` part of the instance id.

**Policy changes are test-system changes.**
- Each policy edit is made in the console by an admin, on the test group only, and recorded in the results sheet with the resolved hash shown by the agent log.
- The agent picks up a change at its next policy poll. Wait for the `[POLICY] monitor_bluetooth_devices = …` log line before acting.

---

## 2. Module procedures

Each test ID below is also a row in the matrix (§3) and in the results template.

### Module 1 — Device discovery

| ID | Scenario | Steps | Expected |
|---|---|---|---|
| T-DISC-01 | First run, existing paired devices | 1. Delete nothing. With no Bluetooth policy, confirm the inventory file `%ProgramData%\EndpointDLP\bluetooth-devices.json` is absent (first-ever run), or note that it exists. 2. Assign `monitor_bluetooth_devices` (default config). 3. Wait up to 60 s. | Log: `Bluetooth device monitoring started (pairing-request interception: unsupported)`. With no prior inventory, every paired device appears as `discovered` ("In existing inventory"). With a prior inventory, previously-known devices are reconciled (`reconciled = true`), not re-emitted unless changed. The radio itself is not a device. |
| T-DISC-02 | Paired Classic device found | The spare audio device is paired beforehand. | Device row: transport `classic`, `metadata_sources` includes both `device_tree` and `bluetooth_api`, `paired = yes`. |
| T-DISC-03 | Paired BLE device found | The spare BLE device is paired beforehand. | Transport `le`, `connected = unknown`, sources `device_tree` only. No "not in the Bluetooth API's device list" error for LE. |
| T-DISC-04 | Addition detected | Monitor policy on. Pair the spare audio device in Settings. | A `paired` event within ~2 s (notification) or ≤ 30 s (periodic rescan). Record the actual delay. |
| T-DISC-05 | Removal detected | Settings → Remove device on the spare audio device. | A `removed` event, `paired = no`, last-known categories, `enforcement_status = not_requested`. |
| T-DISC-06 | Re-addition of a known device | Pair the same device again. | `paired` event with `seen_before = true`, the **same device key** as before. |
| T-DISC-07 | Duplicate suppression | Leave the device paired and idle for 5 min. Toggle its power twice quickly (Classic). | No repeated `paired`/`discovered` events. Only `connected`/`disconnected` pairs (Classic), at most one per scan. |
| T-DISC-08 | Remembered but unpaired device (R5) | If the radio cache holds a remembered, unauthenticated device, note how it appears. | Inventory shows it with `paired = no`. Document whatever is observed. [unverified] |
| T-DISC-09 | No air scanning | During T-DISC-01..07, observe with Settings closed. | No "searching" activity is initiated by the agent. The code issues no inquiry (`fIssueInquiry = FALSE`). Nearby unpaired devices never appear. |
| T-DISC-10 | No radio (VM or adapter absent) | Run the agent on a machine or VM without a radio, with the monitor policy. | Monitoring starts, the inventory stays empty, and no errors spam the log. |

**Out of scope:** nearby **unpaired** device discovery is not implemented. It would need a radio inquiry (`fIssueInquiry = TRUE`) or an LE advertisement watcher. That is an optional future enhancement with two costs:
- radio activity and battery or interference costs;
- privacy: it records devices of people near the endpoint who never consented.

Do not enable it as part of testing.

### Module 2 — Device identification

| ID | Scenario | Steps | Expected |
|---|---|---|---|
| T-ID-01 | Key derivation matches the manager | Compute the key offline for the spare device's address, e.g. in PowerShell: `$a='AABBCCDDEEFF'; 'bt-'+([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes("bt-device:$a"))) -replace '-','').Substring(0,24).ToLower()`. Compare with the dashboard, as admin. | Identical keys. Also identical to the key produced by the console from `address=AA:BB:CC:DD:EE:FF`. |
| T-ID-02 | No full address anywhere | Search the agent log, the dashboard page, `GET /api/bluetooth-devices` and `/api/bluetooth-device-events` responses, and the DB rows for the full address in `AABBCCDDEEFF` and `AA:BB:…` forms. | Not found. Only `…:EE:FF` appears. Before upload, the event queue is DPAPI-encrypted (unreadable as plain text). |
| T-ID-03 | Metadata | Inspect the device's expanded row. | Class of Device (Classic) as 6 hex chars. Service UUIDs present. `manufacturer` is "Bluetooth SIG vendor xxxx" / "USB-IF vendor xxxx" only if a Device ID exists, else `unknown`. Vendor/product ids only from the `VID&…_PID&…` hardware ids. |
| T-ID-04 | Stable identity across rescans, restart and reboot | Note the key. Restart the agent service. Reboot. Re-pair. | Same key every time. |
| T-ID-05 | LE address stability (R8) | Pair the BLE device, then unpair and re-pair it. Power-cycle it. | Same key (Windows reports the bonded identity address). [unverified]: record the outcome. |
| T-ID-06 | Address in the device name | If a device's name contains its address (e.g. `Tracker-A1B2C3D4E5F6`), check the name field. | Shown as `Tracker-[address]`. |
| T-ID-07 | Role-based key exposure | Open Bluetooth Devices as `read_only` and as `auditor`, then as `admin`. | read_only/auditor: the key is shown as its first 11 characters plus `…`. Admin: the full key. Nobody sees an address. |

### Module 3 — Pairing detection (after completion)

| ID | Scenario | Steps | Expected |
|---|---|---|---|
| T-PAIR-01 | New pairing | Pair the spare audio device. | `paired` event, `seen_before = false` (first time ever), timestamp within the delay recorded in T-DISC-04. |
| T-PAIR-02 | Removal | Remove it. | `removed` event. |
| T-PAIR-03 | Connect / disconnect (Classic) | Power the paired speaker on, then off. | `connected`, then `disconnected`. Each appears within ≤ 30 s (R4); record the delay. Neither is a new `paired` event ([test] `ConnectionChanges_AreTheirOwnEvents_AndReconnectIsNotAPairing`). |
| T-PAIR-04 | LE connect / disconnect | Power-cycle the BLE device. | **No** connected/disconnected events (R4); `connected` stays `unknown`. Documented limitation. |
| T-PAIR-05 | Metadata change | Rename the device in Settings (if supported) or let Windows install additional services. | A `metadata_updated` event with the previous state. |
| T-PAIR-06 | Duplicate notifications | Pair a device, which produces multiple PnP notifications. | Exactly one `paired` event. |
| T-PAIR-07 | Timestamp accuracy | Note the wall-clock time of each action. Compare with `occurred_at` (UTC) and the dashboard's local time. | `occurred_at` is the scan time: ≤ 2 s after notification-driven changes, ≤ 30 s after connection changes. The dashboard shows local time correctly. |

### Module 4 — Pairing request detection (unsupported)

What the code says [code]: `BluetoothCapabilities.PairingRequestMonitoring = "unsupported"`.
- WinRT `DeviceInformationCustomPairing.PairingRequested` only fires for pairings the calling process starts itself.
- `BluetoothRegisterForAuthenticationEx` would make a Session-0 service the authentication handler for every Classic pairing on the machine, taking over the user's own pairing UI.

Neither is used. Do **not** attempt to intercept, replace or automate the Windows pairing dialog, inject input, or use undocumented APIs.

| ID | Scenario | Steps | Expected |
|---|---|---|---|
| T-REQ-01 | Limitation is stated | Start monitoring and read the log. | The start line contains `pairing-request interception: unsupported`. The `[POLICY]` line reports it too. |
| T-REQ-02 | Pairing proceeds normally | Under `block_bluetooth_devices` with a block rule for the spare speaker, pair it. | The Windows pairing dialog behaves normally and pairing **completes**. Only then is the device remediated (T-ENF-B1). No event claims a pre-pairing block: `enforcement_stage` is `post_pairing_remediation` or `none`, never anything else. |
| T-REQ-03 | Cancelled pairing | Start pairing and cancel it in the dialog. | No event (nothing paired). |

### Module 5 — Classification

Rules [code]:

**From Class of Device (Classic), by major class:**

| Major | Category |
|---|---|
| 1 | `computer` |
| 2 | `phone` |
| 3 | `network` |
| 4 | `audio` |
| 5 | peripheral; see below |
| 6 | `imaging` |
| 7 | `wearable` |
| 8 | `peripheral` |
| 9 | `health` |

Major 5 (peripheral) is split by the minor bits:
- keyboard → `keyboard`;
- pointing → `mouse`;
- combo → `keyboard` + `mouse`;
- joystick, gamepad, remote, digitizer or pen → `input`;
- else `peripheral`.

Service-class bits add categories:
- object transfer → `file_transfer`;
- telephony → `phone`;
- networking → `network`.

**From service/GATT UUIDs:**

| UUIDs | Category |
|---|---|
| 1101 | `serial` |
| 1103, 1115–1117 | `network` |
| 1104–1106 | `file_transfer` |
| 1108, 1112, 110a–110f, 111e, 184e, 1850 | `audio` |
| 111f, 112f, 1132 | `phone` |
| 1124, 1812 | `input` |
| 180d, 1808, 1810 | `health` |

**Combination rules:**
- A device can be in several categories.
- `input` is dropped when `keyboard` or `mouse` is present.
- No evidence → `unknown`.

| ID | Scenario | Device | Expected |
|---|---|---|---|
| T-CLS-01 | Audio | spare speaker/headset | `audio`, evidence `class_of_device` and `service:110b` / `110e` / `111e`, etc. |
| T-CLS-02 | Keyboard | spare BT keyboard | `keyboard`, `protected = true` |
| T-CLS-03 | Mouse | spare BT mouse | `mouse`, `protected = true` |
| T-CLS-04 | LE HID | BLE mouse or keyboard | `input` from `gatt:1812`, unless a CoD says keyboard/mouse. `protected = true`. |
| T-CLS-05 | Health (LE) | BLE heart-rate strap | `health` from `gatt:180d` |
| T-CLS-06 | Phone (optional) | test phone | `phone` plus usually `file_transfer` / `network` (CoD service bits, OBEX/PAN services) |
| T-CLS-07 | Unknown | a device with no CoD and no known service (often a BLE tag) | `unknown`, error "no class of device or known service to classify by" |
| T-CLS-08 | Multi-category | phone or combo device | Several categories, each with its own evidence entry |
| T-CLS-09 | Stability | rescan, restart and re-pair any device | Identical categories and evidence each time ([test] determinism) |
| T-CLS-10 | Optional categories | `computer`, `imaging`, `wearable`, `serial`, `peripheral`, `network` | Only if spare hardware is available; otherwise rely on unit tests and mark "not run (no hardware)" |

### Module 6 — Allowlist

Policies below are created on the test group, using the console's Bluetooth settings.

| ID | Scenario | Config | Expected |
|---|---|---|---|
| T-ALW-01 | Approved device | monitor, `require_approval: true`, `allowed_devices: [address=<speaker>]` | Speaker: `allow`, reason `allowed_device_rule`, rule = its key, risk ≤ 15. Other devices: `alert`, reason `unapproved_device`. |
| T-ALW-02 | Approved vendor | `require_approval: true`, `allowed_devices: ["vendor:sig:<vvvv>"]` (needs a Device ID device) | That device is allowed with rule `vendor:sig:vvvv`. A device with no Device ID is **not** matched (missing identifiers never match). |
| T-ALW-03 | Approved product | `vendor:sig:<vvvv>:<pppp>` | Matches only the exact product. Specificity: a product rule beats a vendor rule; a device key beats both. |
| T-ALW-04 | Approved category | `require_approval: true`, `allowed_categories: ["audio"]` | Speaker `allow` (`allowed_category`). BLE health device `alert`, `unapproved_device`, risk 30. |
| T-ALW-05 | Approved-only mode, unlisted device | `require_approval: true`, `unapproved_device_action: alert` | Unlisted device: `alert`, risk 30 (+10 if input). Never remediated under monitor. |
| T-ALW-06 | Conflicting rules | Try saving the same rule in both lists, or the same category in both. | Console and API refuse ("is in both"). The DB constraint refuses it too ([test]). |
| T-ALW-07 | Policy change and sync | Edit the policy (add or remove an allowed device). | Agent log shows the new resolved hash. Affected devices get a `policy_applied` event with the new decision. Unaffected devices get no event. |
| T-ALW-08 | Device allow beats category block | block policy (see T-BLK) with `blocked_categories: ["audio"]` and `allowed_devices: [address=<speaker>]` | Speaker allowed (`allowed_device_rule`). A second audio device is blocked. |

### Module 7 — Blocklist

| ID | Scenario | Config | Expected |
|---|---|---|---|
| T-BLK-01 | Blocked device (monitor only) | monitor, `blocked_devices: [address=<speaker>]` | `block`, `would_block = true`, `enforcement_status = not_requested`, alert, risk 60 (high). **Nothing is disabled** ([test] `MonitoringOnly_ReportsWouldBlock_AndNeverActs`). |
| T-BLK-02 | Blocked vendor | `blocked_devices: ["vendor:sig:<vvvv>"]` | Matching device `block` with that rule. |
| T-BLK-03 | Blocked category | `blocked_categories: ["audio"]` | Speaker `block`, `blocked_category`, risk 45 (medium). |
| T-BLK-04 | Block beats allow (device level) | Block and allow rules matching the same device through different identifiers (device key in block, vendor in allow) | `block` (`blocked_device_rule`). |
| T-BLK-05 | Unknown device | `unknown_device_action: block` | The unknown-category device is decided `block`. If it has no address, it is **never** remediated (`remediation_unsupported`) ([test] `UnknownIdentity_IsNeverRemediated…`). |
| T-BLK-06 | **Protected input: category** | Try to save `blocked_categories: ["keyboard"]` / `mouse` / `input`. | Refused by the console, the API ("cannot be blocked") and the DB constraint. |
| T-BLK-07 | **Protected input: explicit device rule** | **block** policy, `blocked_devices: [address=<spare BT keyboard>]` | Decision `block`, `enforcement_status = protected_input`, stage `none`, remediation `none`, incident warning. **The keyboard keeps working.** Verify by typing with it. Device Manager shows it enabled and it stays paired. ([test] `InputDevices_AreNeverRemediated_EvenByAnExplicitRule`) |
| T-BLK-08 | Protected input: unknown/unapproved rules | `require_approval: true`, `unapproved_device_action: block`, block policy, spare BT mouse not allowed | `block`, `protected_input`; the mouse keeps working. |

### Module 8 — Pairing allow/block enforcement (post-pairing remediation)

**Highest-risk area.** "Block" here always means *after* the pairing completed. Disabling a device node and removing a pairing are **different** operations:
- **disable:** the pairing remains, the node is disabled, and it is reversible by the agent;
- **remove:** the pairing is gone, and the user must pair again.

All tests use **only the spare speaker** (or the spare BLE device where stated). They require the agent running as LocalSystem.

#### A. Allowed device: no remediation

| Step | Detail |
|---|---|
| Windows state before | Speaker paired, node enabled (`Get-PnpDevice -InstanceId 'BTHENUM\DEV_<addr>*'` → Status OK). |
| Policy | `block_bluetooth_devices`, `allowed_devices: [address=<speaker>]`, `blocked_categories: ["audio"]`. |
| Action | Wait for the policy; power-cycle the speaker. |
| Agent should detect | `policy_applied` or no change, decision `allow` (`allowed_device_rule`). |
| Enforcement | None: `not_requested`, stage `none`. |
| Verify | Device Manager: enabled. Audio plays. |
| Restore | Nothing to restore. Delete the test policy. |

#### B. Blocked device: reversible disable (`disable_device`, the default)

| Step | Detail |
|---|---|
| Windows state before | Speaker **unpaired**. Baseline `Get-PnpDevice` output saved. Speaker in pairing mode. |
| Policy | `block_bluetooth_devices`, `blocked_devices: [address=<speaker>]`, remediation default (`disable_device`). |
| Action | B1: pair the speaker in Settings. |
| Agent should detect | `paired` event. |
| Enforcement | `CM_Disable_DevNode` on `BTHENUM\DEV_<addr>`, then status check. Event: `enforcement_status = remediated_confirmed`, stage `post_pairing_remediation`, remediation `disable_device`, alert, risk 60 (high). Incident `action_taken = blocked`, severity warning. |
| Verify | `Get-PnpDevice -InstanceId 'BTHENUM\DEV_<addr>*'` → Status **Error/Disabled** (problem code 22). Settings still lists the speaker as paired. Audio does not route to it. |
| Restore | Edit the policy to remove the rule (or allow the speaker). Expect `policy_applied`, `enforcement_status = restored`. Device Manager: enabled. |
| If restore fails | Event `restore_failed`. Manually: Device Manager → right-click → Enable device. Or, elevated, `Enable-PnpDevice -InstanceId '<id>' -Confirm:$false`. Then remove the pairing and re-pair. |
| Also check | B2: restart the agent service while the speaker is disabled → reconciled, and no duplicate remediation (`already_remediated` or no event). B3: an LE variant with the spare BLE device (`BTHLE\DEV_…`). |

#### C. Blocked device: pairing removal (`remove_pairing`)

| Step | Detail |
|---|---|
| Windows state before | Speaker unpaired. |
| Policy | Same as B, plus `remediation: remove_pairing`. |
| Action | C1: pair the speaker. |
| Agent should detect | `paired`, then the removal. |
| Enforcement | `BluetoothRemoveDevice(address)`, verified by up to 3 rescans. Events: `paired` with `remediated_confirmed`, remediation `remove_pairing`; then `removed` with `remediated_confirmed`, alert. **There is no incident for the `removed` row** (the trigger only covers discovered/paired/policy_applied); the incident comes from the `paired` row. |
| Verify | Settings no longer lists the speaker. `Get-PnpDevice` shows no present `BTHENUM\DEV_<addr>` node. |
| Restore | Remove the rule **first**, then pair the speaker manually again. The agent cannot undo a removal. |
| C2 (R7) | Re-pair while the rule is still active: the device is removed again, `history:repeated` +5 → risk 65. Then remove the rule. |

#### D. Failed remediation

The only non-invasive way to make remediation fail on real hardware is to run the agent **without** the rights it needs. Do not try to break the Bluetooth stack.

| Step | Detail |
|---|---|
| Setup | D1: change the agent service to run as a standard local user account (Services → Log On). **Record the original setting (LocalSystem) to restore it.** |
| Policy | As in B. |
| Action | Pair the speaker. |
| Expected | `remediation_failed` with detail "access denied: the agent service must run as LocalSystem / administrator", alert, risk 75 (critical: 60 + 15), incident severity **critical**, `action_taken = logged`. After 3 failed attempts the status becomes `backoff`, with one retry per hour. |
| Verify | The speaker stays enabled and usable. Make sure the dashboard does not claim it is blocked. |
| Restore | Set the service back to LocalSystem and restart it. The next rescan retries: either `remediated_confirmed` or, inside the backoff hour, `backoff`. Then restore as in B. |
| Note | Whether a non-admin service account can still enumerate devices is [unverified]. If enumeration itself fails, record that instead. `remediation_unverified` cannot be produced deliberately on real hardware; it is covered by unit tests only. |

#### E. Reconnection after remediation

| Step | Detail |
|---|---|
| E1 (after B) | With the node disabled, power-cycle the speaker. Expected: no reconnection (node disabled). At most a `disconnected`/`connected` pair if the radio cache still flips; no new remediation. Document. |
| E2 (after C) | After removal the speaker can't reconnect without re-pairing. That is C2. |

#### F. Restoration after reversible disable

| Step | Detail |
|---|---|
| F1 | After B: change the rule to allow → `restored`, node enabled (covered in B). |
| F2 (R3) | After B: **disable or unassign the Bluetooth policy entirely.** Expected: the agent log says "N of M agent-disabled device(s) re-enabled", and the node is enabled. **No event is uploaded**; the dashboard still shows the last `remediated_confirmed`. Record this as a known gap. |
| F3 | After B: switch the remediation mode to `remove_pairing` while disabled. Expected: a decision-key change → the node is re-evaluated. Document the sequence actually observed. [unverified] |
| F4 | After B: uninstall or stop the agent while the node is disabled. Expected: the node **stays disabled**; nothing re-enables it while the agent is stopped. Recovery: re-enable manually (see §5). [code] |

### Module 9 — Event logging (end to end)

The flow under test:

```
Windows Bluetooth subsystem → endpoint agent → encrypted local queue → HTTPS POST /api/agents/bluetooth-events
→ manager validation → bluetooth_device_events (+ bluetooth_devices trigger) → incidents/alerts trigger → Bluetooth Devices tab
```

| ID | Scenario | Expected |
|---|---|---|
| T-LOG-01 | Discovered event (T-DISC-01) | A row in `bluetooth_device_events`, `event_type = discovered`. Inventory row created. |
| T-LOG-02 | Paired (T-PAIR-01) | Row; inventory `last_event_type = paired`. |
| T-LOG-03 | Removed (T-PAIR-02) | Row; inventory `paired = no`, kept, not deleted. |
| T-LOG-04 | Connected / disconnected (T-PAIR-03) | Rows; inventory `connected` updated; no incidents. |
| T-LOG-05 | Allow decision | `decision = allow`. Incident only if risk ≥ `alert_min_risk`. |
| T-LOG-06 | Block decision (monitor) | `would_block = true`, alert, incident `logged`. |
| T-LOG-07 | Successful remediation (B) | Incident `blocked`, warning. |
| T-LOG-08 | Failed remediation (D) | Incident `logged`, critical. |
| T-LOG-09 | Duplicates | Restart the agent before an upload finishes, or let the agent retry after a manager outage (T-LOG-10). Each `event_id` is stored once (count rows per `event_id`). |
| T-LOG-10 | Manager unreachable | Block outbound access to the manager (e.g. a Windows Firewall outbound rule for the manager host, added by the tester and removed after), then pair/unpair the speaker. Expected: the agent log says "still buffered locally; retrying next cycle". The queue file grows. After removing the rule, all events arrive once, in order. |
| T-LOG-11 | Expired or invalid token / rejected batch (R2) | **Only on a non-production manager.** Revoke or rotate the endpoint's token per the manager's procedure. Expected: the upload fails every 30 s and the events stay queued; after re-enrolment they flow. Document that a single rejected event would block the queue. |
| T-LOG-12 | Authentication required | Covered by [test]. Optional live check: `curl -X POST <manager>/api/agents/bluetooth-events -d "{}"` without a token returns 401. |
| T-LOG-13 | Device association | Every row's `endpoint_id` is the test endpoint. |
| T-LOG-14 | Timestamps | `occurred_at` is UTC from the agent; `received_at` is set by the DB. The dashboard renders local time. |
| T-LOG-15 | Dashboard filters | Endpoint, category, transport, decision, enforcement, severity (risk band), paired (devices view), event type, from/to (events view), pagination, expandable details, error + retry. |
| T-LOG-16 | Late event ordering | After an outage (T-LOG-10), check that inventory rows reflect the newest event (the trigger ignores older `last_seen_at`). |

### Module 10 — Risk scoring

Expected scores below are computed from the code for the given scenario. Compare the value on the dashboard, the API and the DB row.

| ID | Scenario | Expected factors → score / band |
|---|---|---|
| T-RISK-01 | Allowed by default (known audio, address, no rules) | none → 0 / low; no alert (below 50) |
| T-RISK-02 | Unknown category, has address | `identity:unknown_category` 10 → 10 / low; decision `alert` (unknown_device_action) → alert |
| T-RISK-03 | Unknown with no address | 15 + 10 → 25 / medium |
| T-RISK-04 | Blocked device rule (monitor) | 60 → 60 / high |
| T-RISK-05 | Blocked device, remediation failed (D) | 60 + 15 → 75 / critical |
| T-RISK-06 | Blocked category `audio` | 45 → 45 / medium |
| T-RISK-07 | Phone with file transfer, category `file_transfer` blocked | 45 (no file-transfer factor) + 5 (network/serial, if the phone offers PAN/DUN) → 45 or 50 |
| T-RISK-08 | Phone allowed by default | 10 (file_transfer) + 5 (network) → 15 / low |
| T-RISK-09 | Unapproved keyboard (`require_approval`) | 30 + 10 → 40 / medium |
| T-RISK-10 | Explicitly allowed device with risky capabilities | capped to 15 via a negative `rule:allowed_device_cap` |
| T-RISK-11 | Repeated violations (C2) | +5 per earlier block decision, max 15 |
| T-RISK-12 | Threshold | Set `alert_min_risk: 10`; T-RISK-02 and T-RISK-08 now alert. Set 100; only block/alert decisions and remediation problems alert. |
| T-RISK-13 | Consistency | The factor list sums to the score, and the band matches, everywhere. The manager would refuse the event otherwise, so a stuck upload queue (R2) is also a sign of a mismatch. |
| T-RISK-14 | Persistence | The inventory row carries the latest `risk_score` / `risk_band`; the severity filter finds it. |

---

## 3. Test matrix

**Abbreviations used in the matrix:**
- **M** = manual on hardware.
- **A** = already automated with fakes or PGlite.
- **A+M** = logic automated, hardware behaviour manual.
- **Mon** = a `monitor_bluetooth_devices` policy; **Blk** = a `block_bluetooth_devices` policy.
- **Risk** = the risk of performing the test, not the device risk score.

| Test ID | Module | Scenario | Preconditions | Test steps | Expected agent result | Expected backend result | Expected dashboard result | Risk | Manual/Automated |
|---|---|---|---|---|---|---|---|---|---|
| T-DISC-01 | 1 | First run inventory | Mon policy, paired devices | Assign the policy | `discovered` per device; log line states "unsupported" | rows + inventory | "In existing inventory" | Low | A+M |
| T-DISC-02 | 1 | Classic found | Speaker paired | Observe | classic, 2 sources | stored | transport Classic | Low | M |
| T-DISC-03 | 1 | LE found | BLE paired | Observe | le, connected unknown | stored | Low Energy | Low | M |
| T-DISC-04 | 1 | Addition | Mon | Pair the speaker | `paired` ≤ 2 s / 30 s | row | event listed | Low | A+M |
| T-DISC-05 | 1 | Removal | Mon | Remove the speaker | `removed` | inventory paired=no | Removed | Low | A+M |
| T-DISC-06 | 1 | Re-addition | after 05 | Pair again | `paired`, seen_before, same key | same key | same device row | Low | A+M |
| T-DISC-07 | 1 | Duplicate suppression | Mon | Idle 5 min, power toggles | no duplicate pairing events | no dupes | — | Low | A+M |
| T-DISC-08 | 1 | Remembered unpaired (R5) | radio cache | Observe | paired=no row | stored | Paired: No | Low | M |
| T-DISC-09 | 1 | No inquiry scan | Mon | Observe | no unpaired devices | — | — | Low | M |
| T-DISC-10 | 1 | No radio | VM/no adapter | Assign Mon | empty inventory, no crash | none | empty | Low | M |
| T-ID-01 | 2 | Key derivation | speaker address | Compute and compare | key = SHA-256 rule | matches | admin sees the full key | Low | A+M |
| T-ID-02 | 2 | No full address | after module 1 | Search log/API/DB/page | none | none (API also refuses) | suffix only | Low | A+M |
| T-ID-03 | 2 | Metadata | speaker | Inspect | CoD, UUIDs, vendor if Device ID | stored | detail panel | Low | M |
| T-ID-04 | 2 | Stability | speaker | Restart, reboot, re-pair | same key | same row | — | Low | A+M |
| T-ID-05 | 2 | LE address stability (R8) | BLE | Re-pair, power-cycle | same key? | — | — | Low | M [unverified] |
| T-ID-06 | 2 | Address in name | such a device | Observe | `[address]` | refused if raw | redacted | Low | A |
| T-ID-07 | 2 | Key redaction by role | 3 accounts | View page/API | — | short key for non-admins | prefix + … | Low | A+M |
| T-PAIR-01 | 3 | New pairing | Mon | Pair | `paired` | row, incident if alerting | event | Low | A+M |
| T-PAIR-02 | 3 | Removal | Mon | Remove | `removed` | row, no incident | event | Low | A+M |
| T-PAIR-03 | 3 | Classic connect/disconnect | Mon | Power on/off | events ≤ 30 s | rows | events | Low | A+M |
| T-PAIR-04 | 3 | LE connect (R4) | Mon | Power-cycle | **none** | none | connected Unknown | Low | M |
| T-PAIR-05 | 3 | Metadata change | Mon | Rename | `metadata_updated` | row | event | Low | A+M |
| T-PAIR-06 | 3 | Duplicate notifications | Mon | Pair | one event | one row | one event | Low | A+M |
| T-PAIR-07 | 3 | Timestamp accuracy | Mon | Record times | scan time | UTC | local time | Low | M |
| T-REQ-01 | 4 | Limitation stated | Mon | Read log | "unsupported" | — | — | Low | M |
| T-REQ-02 | 4 | Pairing completes, then remediation | Blk rule | Pair | pairing completes; post-pairing stage | stage never pre-pairing | — | Med | M |
| T-REQ-03 | 4 | Cancelled pairing | Mon | Cancel the dialog | no event | none | none | Low | M |
| T-CLS-01..10 | 5 | Categories | per device | Pair each | categories + evidence | stored | category column | Low | A+M |
| T-ALW-01 | 6 | Approved device | Mon require_approval | Policy | allow, ≤ 15 | — | Allow | Low | A+M |
| T-ALW-02 | 6 | Approved vendor | Device ID device | Policy | allow by vendor; no-ID device unmatched | — | rule shown | Low | A+M |
| T-ALW-03 | 6 | Approved product | Device ID device | Policy | exact product only | — | — | Low | A+M |
| T-ALW-04 | 6 | Approved category | Mon | Policy | audio allowed, others unapproved | — | — | Low | A+M |
| T-ALW-05 | 6 | Unlisted, approval mode | Mon | Policy | alert, 30 | incident info/warning | Alert | Low | A+M |
| T-ALW-06 | 6 | Conflicting rules | admin | Save | — | 400 / constraint | form error | Low | A |
| T-ALW-07 | 6 | Policy change/sync | Mon | Edit | new hash, `policy_applied` | new hash | updated decision | Low | A+M |
| T-ALW-08 | 6 | Device allow over category block | Blk | Policy | speaker allowed | — | — | Med | A+M |
| T-BLK-01 | 7 | Blocked device, monitor | Mon | Policy | would_block, no action | incident logged | "would block" | Low | A+M |
| T-BLK-02 | 7 | Blocked vendor | Device ID device | Policy | block | — | — | Low | A+M |
| T-BLK-03 | 7 | Blocked category | Mon | Policy | block 45 | — | — | Low | A+M |
| T-BLK-04 | 7 | Block beats allow | Mon | Policy | block | — | — | Low | A |
| T-BLK-05 | 7 | Unknown → block | Blk | Policy | no-address device never remediated | unsupported | Not remediated | Med | A+M |
| T-BLK-06 | 7 | Protected categories unblockable | admin | Save | — | refused | locked in form | Low | A |
| T-BLK-07 | 7 | **Protected keyboard explicit rule** | Blk, spare keyboard | Pair/apply | `protected_input`, still works | warning incident | "input device" | **High** | A+M |
| T-BLK-08 | 7 | Protected via approval mode | Blk, spare mouse | Apply | `protected_input` | — | — | **High** | A+M |
| T-ENF-A | 8 | Allowed, no remediation | Blk | Pair | not_requested | — | Allow | Med | A+M |
| T-ENF-B1 | 8 | Disable after pairing | Blk, LocalSystem | Pair the speaker | remediated_confirmed, node disabled | incident blocked/warning | Remediated (verified) | **High** | A+M |
| T-ENF-B2 | 8 | Agent restart while disabled | after B1 | Restart service | no re-disable, reconciled | — | — | Med | A+M |
| T-ENF-B3 | 8 | LE disable | Blk, BLE | Pair | as B1 for `BTHLE` | — | — | **High** | M |
| T-ENF-C1 | 8 | Remove pairing | Blk remove_pairing | Pair | paired + removed, both confirmed | incident from paired only | device unpaired | **High** | A+M |
| T-ENF-C2 | 8 | Re-pair under rule (R7) | after C1 | Pair again | removed again, risk +5 | — | risk higher | **High** | A+M |
| T-ENF-D1 | 8 | Failed remediation | service not LocalSystem | Pair | failed → backoff after 3 | critical incident | "may still work" | **High** (service config change) | A+M |
| T-ENF-E1 | 8 | Reconnect while disabled | after B1 | Power-cycle | no remediation repeat | — | — | Med | M |
| T-ENF-F1 | 8 | Restore by rule change | after B1 | Remove the rule | restored | row | Re-enabled | Med | A+M |
| T-ENF-F2 | 8 | Restore by policy off (R3) | after B1 | Unassign the policy | node enabled, **no event** | none | stale state | Med | M |
| T-ENF-F3 | 8 | Mode switch while disabled | after B1 | disable→remove | document | — | — | **High** | M [unverified] |
| T-ENF-F4 | 8 | Agent stopped while disabled | after B1 | Stop the service | node stays disabled | — | — | **High** | M |
| T-LOG-01..08 | 9 | Event types/decisions end to end | as referenced | as referenced | events queued | rows, incidents | listed | per source test | A+M |
| T-LOG-09 | 9 | Duplicate prevention | outage/restart | — | same event_id re-sent | stored once | one row | Low | A+M |
| T-LOG-10 | 9 | Network interruption | firewall rule | Pair/unpair | buffered, then flushed | rows arrive once | appear late | Med | M |
| T-LOG-11 | 9 | Expired token / rejected batch (R2) | **non-prod only** | Revoke token | retry forever, queued | 401 | nothing new | Med | M |
| T-LOG-12 | 9 | Auth required | — | Unauthenticated POST | — | 401 | — | Low | A (+M optional) |
| T-LOG-13..16 | 9 | Association, timestamps, filters, late events | — | Inspect | — | correct | correct | Low | A+M |
| T-RISK-01..14 | 10 | Factors, bands, threshold | as listed | as listed | score/band | sum check passes | severity filter | Low | A+M |
| T-EDGE-01 | edge | Agent restart mid-scan | Mon | Restart the service during pair/unpair | reconciled; no lost or duplicate device | — | — | Low | A+M |
| T-EDGE-02 | edge | Reboot | Mon/Blk | Reboot | reconciled; disabled nodes stay disabled; no duplicate remediation | — | — | Med | M |
| T-EDGE-03 | edge | **Bluetooth adapter off/on (R1)** | Mon (then Blk) | Settings → Bluetooth Off, wait 60 s, On | **Predicted: all devices `removed`, then `paired`** [unverified] | rows | churn | Med | M |
| T-EDGE-04 | edge | Adapter driver restart | Mon | Device Manager → disable/enable the **adapter**, only for this observation test | as T-EDGE-03 | — | — | Med–High | M |
| T-EDGE-05 | edge | Policy update during remediation | Blk | Edit the policy right after pairing | final state matches the final policy | — | — | Med | M |
| T-EDGE-06 | edge | Queue persistence across restart | outage | Restart the agent with queued events | events survive, flushed later | stored once | — | Low | A+M |

---

## 4. Manual execution order

Run in this order, so that destructive steps come last and each phase leaves the machine clean:

1. **Phase 0, read-only:** global preconditions; T-REQ-01; T-DISC-01/02/03/09; T-ID-01..04, 06, 07; T-CLS on already-paired devices.
2. **Phase 1, monitoring, no enforcement:** T-DISC-04..08; T-PAIR-*; T-CLS-*; T-ALW-*; T-BLK-01..06; T-RISK-*; T-LOG-01..06, 09, 12..16.
3. **Phase 2, resilience:** T-LOG-10; T-EDGE-01, 02, 06; T-EDGE-03/04 (adapter, observation only); T-LOG-11 (non-prod only).
4. **Phase 3, protected input, enforcement on:** T-BLK-07, T-BLK-08.
5. **Phase 4, remediation:** T-ENF-A, B1–B3, E1, F1, F2, F3, F4, C1, C2, D1, with a full restore after each test.
6. **Phase 5, cleanup:** delete the test policies, verify all devices are enabled, re-pair anything removed, then compare with the baseline from §1.

---

## 5. Safety and rollback (every live enforcement test)

1. **Backup state:**
   - `Get-PnpDevice` baseline (global precondition 5);
   - a screenshot of the paired list;
   - the restore point / image;
   - the agent service's log-on account (`LocalSystem`);
   - the current policy list for the test group (export or screenshot).
2. **Device identification check before each test:**
   - confirm the target's `DEV_<addr>` matches the spare device;
   - confirm the policy rule's key matches it (admin view);
   - confirm the wired keyboard and mouse work.
3. **Policy:** exactly the config listed for the test, targeted at the test group/device only. Wait for the agent's `[POLICY]` line with the new hash.
4. **Expected behaviour:** as listed per test. If anything other than the target device changes state, stop immediately.
5. **Verification:** `Get-PnpDevice -InstanceId '<id>'` (Status, Problem), the Settings paired list, the dashboard event, the incident.
6. **Device restore:**
   - Disabled node: remove the rule (agent `restored`), or Device Manager → Enable, or elevated `Enable-PnpDevice -InstanceId '<id>' -Confirm:$false`.
   - Removed pairing: delete the rule first, then pair again manually.
7. **If Bluetooth stops working:**
   1. Stop the agent service.
   2. Re-enable any disabled `BTHENUM\DEV_*` / `BTHLE\DEV_*` nodes.
   3. Restart the "Bluetooth Support Service" (`bthserv`).
   4. Toggle Bluetooth in Settings.
   5. Remove the device and re-pair it.
   6. If still broken, roll back the restore point / image.

   Never disable the adapter as a workaround.
8. **Restore the policies:**
   - delete or disable the test policies;
   - confirm the agent log shows Bluetooth monitoring stopped or the policy re-applied;
   - confirm with `Get-PnpDevice` that no node the agent disabled remains disabled (R3 / F4).
9. **Evidence to collect** (attach to the results template):
   - agent log excerpts (`[BT]`, `[POLICY]`);
   - `Get-PnpDevice` before/after;
   - screenshots of Settings, Device Manager and the dashboard row + details;
   - API responses (`GET /api/bluetooth-device-events?endpoint_id=…`);
   - incident and alert rows;
   - wall-clock times of every action.

**Never run enforcement against:**
- the primary keyboard, mouse or headset;
- any device needed to control or recover the machine;
- production workstations;
- the Bluetooth adapter.

---

## 6. Automated coverage (verified today)

Commands run while preparing this plan:

- **Agent:** `dotnet test EndpointDlp.Agent.Tests --filter "FullyQualifiedName~Bluetooth"` → **32 passed, 0 failed**. That is 25 test methods across `BluetoothClassificationTests`, `BluetoothPolicyTests` and `BluetoothMonitorTests`; some are theories with several cases.
- **Server:** `node --test test/bluetoothSecurity.test.js test/bluetoothConfigForm.test.js` → **19 passed, 0 failed**, on PGlite with every migration.
- The full agent suite last passed **1485/1485** earlier today (2026-12-11).

| Area | Unit (fake `IBluetoothDeviceSource`) | Integration (route + PostgreSQL) | Needs hardware | Needs hosted write |
|---|---|---|---|---|
| Address normalization, key = manager's key | yes | yes (same vector) | T-ID-01 sanity only | no |
| Classification (CoD, services, multi-category, determinism, unknown) | yes | — | yes: what real devices expose | no |
| Name redaction, manufacturer only from Device ID | yes | yes (addresses refused) | T-ID-06 | no |
| Discovery / pairing / removal / reappearance / duplicates | yes | — | **yes**: real notifications, timing | for end-to-end only |
| Connection changes (Classic) | yes | — | **yes** (30 s rescan, LE gap) | — |
| Enumeration failure ≠ removal | yes | — | adapter-off behaviour **not covered** (R1) | — |
| Restart reconciliation | yes | — | yes | — |
| Rules, precedence, protected categories | yes | yes (config validation, constraints) | confirmation only | policy writes |
| Disable / remove / failure / unverified / backoff / restore | yes (fake) | claims validated | **yes: never executed on real nodes** | yes |
| Protected input never remediated | yes | yes (claim shape) | **yes** | yes |
| Monitor-only would_block | yes | yes | confirmation | yes |
| Risk arithmetic, bands, alerts, repeat violations | yes | yes (sum and band enforced) | no | — |
| Encrypted queue / inventory | yes | — | file presence | — |
| Upload retry, outage, token expiry | **no** | auth tested | **yes** | yes |
| Idempotent ingest, inventory trigger, incidents | — | yes | — | yes (on hosted) |
| Policy delivery + hash change | — | yes | yes (agent sync) | yes |
| Dashboard filters, redaction by role | form round-trip only | API redaction tested | browser check | read-only |

What only fakes can verify: the remediation **state machine**, i.e. backoff timing, unverified outcomes and restore failure, which can't be forced on real hardware safely.

What only hardware can verify:
- which nodes Windows creates;
- real CoD and service data;
- whether `CM_Disable_DevNode` on the device node actually stops audio/HID;
- `BluetoothRemoveDevice` behaviour;
- notification timing;
- adapter-off behaviour;
- LE address stability.

---

## 7. Hosted integration checklist

**Source-verified** (this document): the schema, routes and triggers listed in §0.

**Hosted-verified:** nothing yet. This plan was prepared without hosted access. A project record says 0040 was applied to hosted on 2026-10-13, while `docs/bluetooth-security.md` still says "0040 not applied". This is **unverified** until the read-only checks below are run.

Read-only checks, to be run by someone with hosted access (SQL editor with a read-only role, or a dashboard account):

| # | Check | How (read-only) | Expected |
|---|---|---|---|
| H1 | Tables and columns | `select column_name from information_schema.columns where table_name in ('bluetooth_device_events','bluetooth_devices') order by table_name, ordinal_position;` | All columns of 0040 |
| H2 | Policy column | `select column_name from information_schema.columns where table_name='policies' and column_name='bluetooth_config';` | 1 row |
| H3 | Constraints | `select conname from pg_constraint where conname like 'bluetooth%' or conname in ('policies_type_check','incidents_source_check','policies_bluetooth_config_shape');` and `select pg_get_constraintdef(oid) from pg_constraint where conname='policies_type_check';` | Bluetooth types present, plus every later type (0043 network, 0056 screenshot) |
| H4 | Triggers | `select tgname from pg_trigger where tgrelid in ('public.bluetooth_device_events'::regclass);` | Track + incidentize triggers |
| H5 | RLS | `select tablename, policyname, roles, cmd from pg_policies where tablename like 'bluetooth%';` | select for `authenticated` only |
| H6 | Anon access | `select has_table_privilege('anon','public.bluetooth_device_events','select');` | false |
| H7 | Routes deployed | Signed in as `read_only`: `GET /api/bluetooth-devices`, `GET /api/bluetooth-device-events` | 200, short keys |
| H8 | Role-based access | As `read_only`/`auditor`, try to open the policy editor | No editing; writes 403 |
| H9 | Policy retrieval | As the test endpoint's agent (log): the `[POLICY] monitor_bluetooth_devices = …` line | Matches the console |
| H10 | Existing data | `select count(*) from bluetooth_device_events;` / `bluetooth_devices` | Record only |

Hosted **write** requirements, not to be executed without explicit approval:
- **W1:** creating, editing and deleting Bluetooth test policies on hosted (modules 6–8).
- **W2:** real agent events inserted into `bluetooth_device_events` / `bluetooth_devices`, and the incidents and alerts they create (every live test with a policy).
- **W3:** token revocation for T-LOG-11. **Do not run it on hosted.**

Recommendation: run the live plan against a non-production manager. On hosted, run only a short smoke subset (T-DISC-01, T-PAIR-01/02, T-ENF-B1 + F1) with a dedicated test endpoint and group, after approving W1/W2. Agree up front whether the resulting test rows and incidents are kept, or marked (e.g. resolved as "false positive"). This plan does not delete hosted data.

---

## 8. Known Windows limitations

- **No pairing-request interception** by a service. Detection happens after pairing completes; "block" is post-pairing remediation.
- **No pre-pairing block.** A blocked device is paired for a short time, roughly ≤ 2 s plus remediation time, before it is disabled or unpaired.
- **LE connection state is unavailable** through the Win32 APIs used, so there are no LE connect/disconnect events.
- **Classic connection changes are not notified**; the 30 s rescan catches them.
- **Remediation requires LocalSystem/administrator.**
- **`disable_device` disables the device node.** Whether every profile (audio, HID, OBEX) stops on every stack is [unverified] on hardware.
- **`remove_pairing` is irreversible by the agent.**
- **Vendor/product rules need a Device ID.** Many devices expose none.
- **Nearby unpaired devices are not discovered** (no inquiry scan, by design).

## 9. Outstanding issues and gaps

| # | Issue | Type |
|---|---|---|
| G1 | Pairing-request detection (module 4) unsupported | Platform limitation |
| G2 | Pre-pairing block (module 8) unsupported; post-pairing only | Platform limitation |
| G3 | Nearby unpaired discovery not implemented | Optional enhancement (privacy and radio cost) |
| G4 | Adapter off may report all devices removed (R1) | Possible defect, [unverified] |
| G5 | A rejected or unauthorised upload blocks the Bluetooth queue (R2) | Robustness gap, [code] |
| G6 | Restore on policy removal emits no events (R3) | Visibility gap, [code] |
| G7 | No LE connect/disconnect events; Classic changes up to 30 s late (R4) | Limitation |
| G8 | Remediation never executed on real hardware | **Verification gap: the purpose of this plan** |
| G9 | Hosted schema/route state unverified in this session | Verification gap |
