# Bluetooth Device Security

Inventory of paired Bluetooth devices (Classic and Low Energy),
identification, evidence-based classification, allow/block rules, a
transparent risk score, device events, and **post-pairing remediation** on
Windows endpoints. No kernel driver, no new dependency: the agent uses the
Win32 Bluetooth API and the SetupAPI / CfgMgr32 device tree it already uses
for USB security.

## What Windows allows, and what this module therefore does

| Capability | Status | Why |
|---|---|---|
| Pairing-request interception (refuse before pairing) | **Not supported** | WinRT `DeviceInformationCustomPairing.PairingRequested` fires only for pairings the calling app starts itself. Win32 `BluetoothRegisterForAuthenticationEx` (Classic only) makes the registering process the authentication handler for every pairing on the machine; from the agent's Session-0 service that would take over (and break) the user's own pairing UI. Neither can safely observe or reject other pairings, so no pairing-request events exist. |
| Pairing-state change detection | Implemented | Snapshot diff of the paired-device set. |
| Post-pairing policy evaluation | Implemented | Every newly paired device (and every policy change) is evaluated. |
| Post-pairing remediation | Implemented (not live-verified) | Disable the device's node (reversible) or remove the pairing; verified before it counts. |
| Connection monitoring | Classic only | The Bluetooth API reports `fConnected` for Classic devices; LE connection state is not exposed to Win32 and is reported as `unknown`. |
| Restricting one service/profile (e.g. file transfer only) | Not implemented | No supported, verifiable per-profile switch for a service; a file-transfer *category* rule remediates the whole device. |
| Disabling the Bluetooth radio | Never | The radio (a USB/PCI device) is not a Bluetooth device here, and USB security already protects it. |

Every label in the console and every event says "after pairing"; nothing is
described as pre-pairing prevention.

## Architecture and data flow

```
Windows device tree (SetupAPI / CfgMgr32)      Bluetooth API cache (BluetoothAPIs.dll,
  BTHENUM\DEV_<addr> (Classic)                   BluetoothFindFirstDevice, fIssueInquiry = FALSE:
  BTHLE\DEV_<addr>   (LE)                        no radio scan)
  service nodes BTHENUM\{uuid}… / BTHLEDEVICE\{uuid}…   -> Class of Device, connected, authenticated
        \_______________________ merged by address _______________________/
                                   |
        WindowsBluetoothDeviceSource.Snapshot()  (IBluetoothDeviceSource)
                                   |
   BluetoothClassifier -> BluetoothPolicyEvaluator -> BluetoothRiskScorer
                                   |
   BluetoothDeviceMonitor: CM_Register_Notification (Classic + LE device interfaces) -> debounced
   rescan; periodic rescan every 30 s (Classic connection changes are not notified); snapshot diff
   against the encrypted saved inventory; post-pairing remediation; events
                                   |
   encrypted queue bluetooth-events-queue.jsonl -> POST /api/agents/bluetooth-events
   -> bluetooth_device_events (unique event_id) -> triggers: bluetooth_devices inventory, incidents
   (source "bluetooth") + alerts -> console: Policies, Bluetooth Devices, Incidents
```

Policies arrive through the existing policy pipeline (`GET /api/agents/policy`,
resolved hash, local cache, offline enforcement of the last policy); the
agent logs the effective settings and the resolved hash it applied.

## Identification and privacy

| Field | Source | Notes |
|---|---|---|
| device key | `bt-` + SHA-256("bt-device:" + address), 24 hex | stable while the device keeps its address. Some phones / BLE devices use resolvable private addresses and can show up as a new device after re-pairing. Without an address: a hash of the device-node id (`identity_status: instance_only`) -- such devices are never remediated |
| address | never stored or sent | only `address_suffix` = last two bytes (`…:EE:FF`) |
| name | device node / Bluetooth API | sanitized; an address embedded in a name is replaced by `[address]` |
| transport | device node kind | `classic`, `le`, `unknown` |
| manufacturer | Device ID profile vendor id in the service nodes' hardware ids (`VID&0001004C` = Bluetooth SIG 0x004C, `0002` = USB-IF) | otherwise `unknown` -- never inferred from the name. `LOCALMFG` in those ids is the PC's own radio and is ignored |
| Class of Device | Bluetooth API (Classic) | raw 24-bit value, hex |
| services | service / GATT nodes Windows created | 128-bit UUIDs |
| paired / connected | device node presence / Bluetooth API flags | `yes`/`no`/`unknown` |
| first / last seen, last changed | the agent's encrypted inventory (`bluetooth-devices.json`) | survives restarts |

The manager refuses any event field holding an address (formatted or 12 hex
digits) or a device path, and the table enforces the same. Pairing keys, link
keys and PINs are never read. Full device keys -- reversible by brute force,
since an address is only 48 bits -- are returned by the console API only to
`admin` / `super_admin` (who write rules); other roles see a shortened key.

## Classification (deterministic, multi-category)

Evidence, each recorded as a capability (`category` + `evidence`):

* **Class of Device** (Classic): major class -> computer, phone, network,
  audio, peripheral (keyboard / mouse / combo / other input), imaging,
  wearable, toy (peripheral), health; service bits -> file transfer (object
  transfer), phone (telephony), network (networking).
* **Installed services / GATT services** (16-bit SIG UUIDs): Serial Port
  (1101) -> serial; DUN / PAN (1103, 1115-1117) -> network; OBEX object push /
  file transfer / sync (1104-1106) -> file_transfer; headset, A2DP, AVRCP,
  hands-free (1108, 1112, 110A-110F, 111E) -> audio; hands-free gateway, PBAP,
  MAP (111F, 112F, 1132) -> phone; HID (1124) and HID-over-GATT (1812) ->
  input; heart rate / glucose / blood pressure (180D, 1808, 1810) -> health;
  LE Audio (184E, 1850) -> audio.

A precise keyboard / mouse replaces a generic "input". No evidence ->
`unknown`, which is not treated as trusted (see unknown handling below).
Categories: audio, keyboard, mouse, input, phone, file_transfer, serial,
network, computer, imaging, wearable, health, peripheral, unknown.
**Protected (never remediated): keyboard, mouse, input.**

## Policy

| Policy type | Effect |
|---|---|
| `monitor_bluetooth_devices` | inventory, events, decisions (block decisions reported as `would_block`), risk; never acts |
| `block_bluetooth_devices` | the same, plus post-pairing remediation of devices the decision blocks |

`bluetooth_config` (both types, all keys optional; block policy keys win):

| Key | Meaning | Default |
|---|---|---|
| `allowed_devices` / `blocked_devices` | `address=AA:BB:CC:DD:EE:FF` (stored as the device key), `bt-<24 hex>`, `vendor:sig:vvvv`, `vendor:usb:vvvv[:pppp]` -- exact matches only | none |
| `allowed_categories` / `blocked_categories` | categories; keyboard, mouse, input can't be blocked | none |
| `unknown_device_action` | `allow` / `alert` / `block` for a device with no address or no category | `alert` |
| `require_approval` | devices must match an allow rule or allowed category | `false` |
| `unapproved_device_action` | `alert` / `block` | `alert` |
| `remediation` | `disable_device` (reversible) / `remove_pairing` -- block type only | `disable_device` |
| `alert_min_risk` | 0-100 | 50 |
| `apply_to_paired_devices` | apply a change to already-paired devices | `true` |

Missing fields never mean "block": an empty policy monitors and allows,
alerting only on unknown devices. A device in both allow and block lists, or a
category both allowed and blocked, is refused by the console and the API.

**Precedence** (first match wins):

1. block device rule -> block
2. allow device rule -> allow (an approved device is exempt from category blocks)
3. any of the device's categories blocked -> block
4. any of its categories allowed -> allow
5. unknown device (no address or no category) -> `unknown_device_action`
6. `require_approval` and not allowed -> `unapproved_device_action`
7. allow

Missing identifiers never match a rule: a device-key rule needs the
device's key, a vendor rule a Device ID from the same source.

## Post-pairing remediation

Under `block_bluetooth_devices`, for a block decision:

* **input devices** (keyboard, mouse, input): `protected_input` -- never
  remediated, even by an explicit device rule; an incident is raised;
* **no address**: `remediation_unsupported` -- an unstable identity is never acted on;
* `disable_device`: `CM_Disable_DevNode` on the device's own node
  (`BTHENUM\DEV_…` / `BTHLE\DEV_…`), confirmed by reading the node's status
  back; recorded in the encrypted inventory and re-enabled when the policy
  stops blocking it (or blocking is turned off, including across restarts).
  A node someone else disabled is left alone;
* `remove_pairing`: `BluetoothRemoveDevice`, confirmed by re-reading the paired
  set; the user must pair again once allowed (it can't be undone by the agent).
  If the device pairs again it is remediated again;
* outcomes: `remediated_confirmed`, `already_remediated`,
  `remediation_unverified`, `remediation_failed` (e.g. access denied),
  `remediation_unsupported`, `protected_input`, `backoff` (after 3 failed
  attempts, retried once an hour -- not every poll), `restored`,
  `restore_failed`. Needs the agent service (LocalSystem).

## Risk score

0-100, deterministic, a policy / exposure heuristic -- **not a probability of
compromise**. Each piece of evidence counts once and the factors always add
up to the score (a cap or clamp is itself a negative factor):

| Factor | Points |
|---|---|
| matches a block device rule | 60 |
| a blocked category | 45 |
| not approved (`require_approval`) | 30; +10 if it is an input device |
| no address | 15 |
| no category | 10 |
| file-transfer capable (unless file_transfer is the blocked category already counted) | 10 |
| network or serial capable | 5 |
| block decided but not (verifiably) remediated | 15 |
| earlier block decisions for this device | 5 each, max 15 |
| explicitly allowed device | capped at 15 |

Bands: low < 25, medium < 50, high < 75, critical >= 75. An event alerts on a
block or alert decision, a remediation problem, or risk >= `alert_min_risk`.
Incidents (source `bluetooth`) are created for alerting `discovered`,
`paired` and `policy_applied` events: remediation failed -> critical;
remediated / unverified / unsupported / backoff / protected / restore failed
-> warning; otherwise by band (critical -> critical, high -> warning, else
info). Connection changes, detail updates and removals are logged only.

## Events

`discovered` (in the inventory when monitoring first ran), `paired` (new, or
`seen_before` = reappeared), `removed`, `connected`, `disconnected`,
`metadata_updated`, `policy_applied`; `reconciled` marks changes found when
the agent started (it happened while the agent wasn't running). Each event
carries the device (identity status, address suffix, transport, name,
manufacturer, Device ID, Class of Device, categories with evidence, services,
paired / connected, protected, first / last seen), previous state where
relevant, decision / reason / rule / would_block, policy source / hash / id,
`enforcement_stage` (`none` or `post_pairing_remediation`), remediation
action and status, risk score / band / factors, and the alert flag.
Duplicates (re-sent batches) are ignored by `event_id`; an enumeration
failure never produces removals; events stay queued (encrypted, bounded at
20,000) while the manager is unreachable. Retention follows the other event
tables (no automatic pruning).

## Deployment

1. Apply, in order, after the Print and USB migrations:
   `0038_print_security.sql`, `0039_usb_security.sql`,
   `0040_bluetooth_security.sql` (SQL Editor, or `supabase db push` on a
   linked project). Verify: `select bluetooth_config from policies limit 0;`,
   `select event_id from bluetooth_device_events limit 0;`,
   `select count(*) from bluetooth_devices;`. 0040 is additive and idempotent;
   to back it out, disable the two policy types in the console (the tables can
   stay).
2. Deploy the manager and console, then the agent (`agent\install.ps1`, elevated).
3. Older agents keep working; they never send Bluetooth events.

## Tests

* Agent: `dotnet test EndpointDlp.Agent.Tests --filter "FullyQualifiedName~Bluetooth"`
  (fake source with Windows-shaped records: address normalization, Classic /
  LE, classification from Class of Device and services, missing identity,
  name redaction, discovery / pairing / removal / reappearance, connection
  changes, duplicate notifications, enumeration failure, restart
  reconciliation, rules and precedence, protected input, disable / remove /
  failure / unverified / backoff / restore, monitoring-only, risk arithmetic,
  bands and alerts, encrypted queue and inventory).
* Server: `node --test test/bluetoothSecurity.test.js test/bluetoothConfigForm.test.js`
  (PGlite with every migration: config and event validation, forged claims,
  risk arithmetic, address privacy, agent authentication, idempotent ingest,
  inventory, incidents, policy delivery, form round-trip).

## Safe live testing

Use a **spare, non-essential** Bluetooth device (a cheap speaker or an old
phone) -- never your keyboard, mouse or hearing aid -- and the installed agent
(remediation needs LocalSystem).

1. Create `monitor_bluetooth_devices`. Check Bluetooth Devices: existing paired
   devices appear as "In existing inventory" with their categories.
2. Pair the spare device: a `paired` event, its categories and risk.
   Connect / disconnect it (Classic): `connected` / `disconnected` events.
3. Remove it in Windows Settings: a `removed` event.
4. Create `block_bluetooth_devices` with
   `blocked_devices: ["address=<spare device address>"]` and the default
   `disable_device`; pair it again: `remediated_confirmed` and the device shows
   as disabled in Device Manager. Remove the rule: `restored`.
5. Optionally repeat with `remediation: remove_pairing`: the device disappears
   from the paired list and a `removed` event follows.

## Verification status

| Area | Unit-tested | Integration (route + PostgreSQL) | Live |
|---|---|---|---|
| Discovery and identification | yes (fake source) | stored + validated | read-only on this machine: the one paired Classic device (headphones) found from both sources, Class of Device 0x240418, three A2DP/AVRCP services, paired yes, connected no, manufacturer unknown (no Device ID); radio present and not listed as a device; notifications registered |
| Classification | yes | -- | the real device classified as audio from Class of Device and services |
| Pairing / removal / connection detection | yes | -- | **not live-verified** (no spare device was paired or removed) |
| Pairing-request monitoring | -- | -- | not supported (see above) |
| Rules, precedence, risk | yes | risk arithmetic enforced | real device under `require_approval`: alert, risk 30 (medium) |
| Post-pairing remediation (disable / remove / restore) | yes (fake source) | claims enforced | **not live-verified** (needs elevation and a spare device) |
| Events, idempotency, inventory, incidents | yes | 18 agent-generated events (incl. the real device) ingested once via the real route | -- |
| Console | form <-> API round-trip | -- | browser (headless Edge, local Supabase stack with 0040 applied incrementally): remediation options only on the block type; protected categories locked; invalid rule and live conflict messages, save refused on conflict; impact summary and confirmation say "after pairing"; save -> agent `/policy` with a new hash; the address stored only as its key; reload shows the stored values; inventory with the real device's evidence, filters, events, error + retry; no address or device path on the page; `read_only` sees short keys, gets 403 on writes, no policy editing |
| Hosted Supabase | -- | -- | 0040 not applied (nor 0038 / 0039) |
