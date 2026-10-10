# USB Device Security

USB device inventory, identification, per-device and per-class policy,
per-device enforcement and device lifecycle events, for Windows endpoints.
No kernel driver: everything uses documented user-mode Windows APIs
(SetupAPI, CfgMgr32) from the agent service.

## Policy controls

| Policy type | What it does |
|---|---|
| `monitor_usb_devices` | Inventories every USB device and logs its lifecycle (present at start, connected, removed, details changed, policy decisions). Never disables anything; a block decision is reported as **would block**. |
| `block_usb_devices` | Disables matching devices or interfaces. Essential devices are never disabled (see "Protection"). |
| `block_usb_storage` (legacy, unchanged) | Disables the Windows USBSTOR driver (`HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR\Start = 4`) plus already-connected USBSTOR devices. Every USBSTOR-backed drive is blocked before it mounts; **UASP drives (UASPStor) are not** -- device events say `legacy_not_covered` for them. Existing deployments keep exactly this behavior. |

Monitoring runs whenever any of the three applies; enforcement is a separate
switch. When both new policies apply, `block_usb_devices`' settings win key by
key, then `monitor_usb_devices'`.

### `usb_config` (on `monitor_usb_devices` / `block_usb_devices`)

| Key | Meaning | Default |
|---|---|---|
| `allowed_devices` / `blocked_devices` | Device rules (<= 500 each), see below | none |
| `allowed_classes` / `blocked_classes` | USB classes, see below; `hid`, `hub`, `wireless_controller` can't be blocked | none |
| `unknown_device_action` | `allow` / `alert` / `block` for a device with no vendor/product id or no USB class | `alert` |
| `apply_to_connected_devices` | Apply a policy change to devices already plugged in | `true` |

**Device rules** (lowercase hex):

| Rule | Matches |
|---|---|
| `0781` | every product of vendor 0781 (the widest rule; no wildcards) |
| `0781:5581` | that vendor:product, every unit |
| `0781:5581:sn-<32 hex>` | one unit by serial hash. Enter `0781:5581:serial=<serial>`; the manager stores only the hash (`sha256("usb-serial:VID:PID:SERIAL")`, first 32 hex, the same function the agent uses) |
| `dev-<24 hex>` | one device by its device key (from the USB Devices page) |

Missing metadata never matches: a vendor:product rule needs both ids, a
serial rule needs a serial the device itself reports. So a device can't
slip past a vendor/product block rule because it has no serial, and it
can't be exempted by an allow rule it has no ids for.

## Policy precedence

Per function (each interface of a composite device; the device itself
otherwise), first match wins:

1. a **block device rule** -> block
2. an **allow device rule** -> allow (an approved device is exempt from class blocks)
3. a **blocked class** -> block
4. an **allowed class** -> allow
5. legacy `block_usb_storage` and USBSTOR-backed storage -> block (by the driver switch)
6. **unknown device** (no vendor/product id, or no class) -> `unknown_device_action`
7. default -> allow

The device's decision is its most severe function decision. Block device
rules beat allow device rules; device allow rules beat class blocks; class
blocks beat class allows. Unknown devices are never silently "safe": by
default they're allowed **with an alert**.

## Device identification and reliability

All metadata comes from Windows' device records (`metadata_source:
windows_device_record`); USB descriptors are **not read**
(`descriptor_access: not_attempted`): no device is opened for I/O and no
USB request is sent.

| Field | Source | Reliability |
|---|---|---|
| vendor / product / revision | hardware ids `USB\VID_xxxx&PID_yyyy&REV_zzzz` | as reported by the device; never inferred from names. Missing -> `metadata_status: unavailable` (e.g. "Device Descriptor Request Failed") |
| serial | last segment of the device instance id | Windows uses the device's serial there only when the device reports one; a generated id (contains `&`) is reported as `serial_status: not_reported`. Serials are not guaranteed unique -- some vendors reuse one. Sent as hash + last 4 characters only |
| device key | `dev-` + hash of the instance path | stable per device (per port for devices without a serial). The instance path never leaves the endpoint |
| class / subclass / protocol | compatible ids `USB\Class_xx&SubClass_yy&Prot_zz` | per interface for composite devices (`usbccgp`) |
| storage driver | function driver of the storage node | `usbstor` (bulk-only) vs `uaspstor` (USB Attached SCSI) |
| parent | the device tree | the hub's device key |
| names, manufacturer, service, setup class | device / driver strings | sanitized (printable only) and length-limited |

**Classes:** `mass_storage` (08), `hid` (03), `communication` (02 CDC, 0A
CDC data), `hub` (09), `audio` (01), `video` (0E), `image` (06 -- cameras and
many phones' photo/MTP mode), `printer` (07), `smart_card` (0B),
`wireless_controller` (E0, Bluetooth radios), `vendor_specific` (FF -- e.g.
many phones' own drivers), `other`, `unknown`; a composite device is
`composite` with per-interface classes. Phones vary: depending on mode a
phone shows up as image/PTP, vendor-specific (MTP with a vendor driver),
communication (tethering, RNDIS/CDC) or mass storage -- no single class or
driver identifies "a phone".

## Protection (essential devices)

Never disabled, whatever the rules say (the decision is still reported, with
`enforcement_status: protected_essential`, and an incident is raised):

* HID / input devices (keyboards, mice, touch screens, any HID interface or input child),
* hubs (root and external -- a hub hosts unrelated devices; there is no "disable the hub" option),
* Bluetooth radios (they host wireless keyboards and mice),
* the device that holds the Windows system disk (disk number of `%SystemDrive%` matched to the disk's device; if that check fails, storage enforcement is refused as `unsupported`),
* a parent node that also carries an essential interface.

A composite device is enforced **interface by interface**: a storage-class
block disables only the storage interface of a phone or of a keyboard with a
built-in drive; the whole device node is disabled only when every interface
is blocked and none is essential. Policy validation refuses `hid`, `hub` and
`wireless_controller` in `blocked_classes`.

## Enforcement

* **Method:** `CM_Disable_DevNode` on the planned device / interface node
  (what Device Manager's "Disable device" does), confirmed by reading the
  node's status back (`CM_PROB_DISABLED`). Needs the agent service
  (LocalSystem / administrator).
* **States:** `not_requested`, `disabled_confirmed`, `already_disabled`,
  `disable_unconfirmed` (call succeeded, status not "disabled" -- e.g. a
  restart is pending), `disable_failed` (e.g. "the device is in use"),
  `protected_essential`, `unsupported`, `legacy_driver_disabled`,
  `legacy_not_covered`, `restored`, `restore_failed`. The manager refuses
  claims that don't fit the decision, policy or device (e.g. "disabled" for a
  keyboard as a whole, or under monitoring only).
* **Reconciliation:** the agent keeps the list of nodes **it** disabled
  (encrypted, `%ProgramData%\EndpointDLP\usb-disabled-devices.json`). When a
  policy stops blocking a device, or on restart with no blocking policy, it
  re-enables exactly those -- never a device someone disabled by hand. A
  device that comes back is re-evaluated on arrival.
* **USBSTOR vs UASPStor:** per-device disabling applies to both (it disables
  the USB device / interface node, not a driver). The legacy driver switch
  covers USBSTOR only.
* **Already-connected devices:** a policy change is applied to them right
  away unless `apply_to_connected_devices` is off. Disabling a drive in use
  can be refused by Windows (reported) or interrupt a running copy.

## Mount prevention -- what is and isn't prevented

These are different controls:

| Control | Provided | When |
|---|---|---|
| Prevent enumeration / driver load | legacy `block_usb_storage` (USBSTOR driver off) | USBSTOR drives, before any volume exists (`pre_enumeration_driver_block`) |
| Disable a device / interface | `block_usb_devices` | after the device arrives: the agent reacts to the arrival notification, so **a volume may be mounted and readable for a moment** (`disabled_after_arrival_volume_may_have_mounted_briefly`); disabling removes the volume |
| Prevent volume mounting | not provided | needs a filter driver or Windows' device-installation policies |
| Deny access to a mounted volume | not provided | (Windows' Removable Storage Access policy is machine-wide, not per device) |

## Charging

Disabling a device stops its function driver (data access). It does **not**
switch off USB port power, and the agent never uses a hub- or controller-wide
action. Whether a device keeps charging depends on the device and the port:
a disabled device may drop to suspend current, and many phones still charge
on a powered port, but this is not guaranteed and is not verified per device.
Events report `charging_status: data_disabled_port_power_unchanged_charging_not_guaranteed`
(or `storage_driver_disabled_device_powered_charging_not_guaranteed` for the
legacy switch). There is no "charge-only" mode that Windows can guarantee from
user mode.

## Detection, rescans and events

* **Notifications:** `CM_Register_Notification` for the USB-device and disk
  interface classes (works in a service, no window). A notification only
  triggers a debounced rescan (750 ms); a rescan also runs every 60 s to
  recover from missed notifications.
* **Diffing:** each rescan compares the device set with the previous one.
  Duplicate notifications produce no event; a device removed and inserted
  again gets a new `connection_id` (a reconnect, not a duplicate); devices
  present when monitoring starts are `discovered`. Event ids are
  deterministic (re-queued events keep their id; the manager ingests each
  once).
* **Volumes vs devices:** file-activity monitoring still polls removable
  drive letters (`RemovableDriveDetector`) for file events; device events
  come only from the device tree, so a removable volume is never reported as a
  USB device without the device record behind it.
* **Pipeline:** encrypted queue `%ProgramData%\EndpointDLP\usb-events-queue.jsonl`
  (bounded to 20,000) -> `POST /api/agents/usb-events` -> `usb_device_events`
  (unique `event_id`) -> trigger-maintained `usb_devices` inventory (newest
  event wins, so late batches don't roll it back) and incidents.
* **Incidents (source `usb`):** disabled (warning), disable failed (critical),
  unconfirmed (warning), protected essential / unsupported / restore failed
  (warning), UASP storage not covered by the legacy policy (warning),
  would block under monitoring (info), unknown device alert (info). Removals,
  detail changes and plain allowed devices are logged only.

## Privacy

* The Windows instance path (which embeds the serial) never leaves the
  endpoint; `device_key` is a hash of it. Serials are sent as a hash plus the
  last 4 characters. The manager refuses any event field containing an
  instance path, a non-hash serial, or a longer suffix; the table enforces
  the same.
* Policy rules store serial hashes only (a typed serial is hashed by the API).
* `GET /api/usb-devices` and `/api/usb-device-events` return serial hashes
  only to `admin` / `super_admin` (who need them for rules); other roles see
  the suffix. Agent logs carry device keys and classes, not serials.

## Console

* **Policies -> USB device security**: device rules (block / allow), class
  checkboxes (protected classes shown disabled), unknown-device action,
  "apply to connected devices". Saving a blocking policy lists what it will
  disable and asks for confirmation. The legacy `block_usb_storage` form
  explains that it does not cover UASP drives.
* **USB Devices**: inventory (connected now / not connected) and events,
  filters (endpoint, class, decision, enforcement, connected / event type),
  details (identification, functions with class codes and drivers, storage
  driver, protection reasons, rule, enforcement, drive access, charging).

## Deployment

1. Apply `manager/supabase/migrations/0039_usb_security.sql` (after 0038) to
   the Supabase project -- SQL Editor, or `supabase db push` on a linked
   project. Verify: `select usb_config from policies limit 0;`,
   `select event_id from usb_device_events limit 0;`,
   `select count(*) from usb_devices;`.
2. Deploy the manager and console, then the agent (`agent\install.ps1`,
   elevated). Disabling devices needs the service identity (LocalSystem).
3. Older agents keep working (they never send USB events; `block_usb_storage`
   is unchanged).

## Tests and safe live testing

* Agent: `dotnet test EndpointDlp.Agent.Tests --filter "FullyQualifiedName~Usb"` --
  fake device trees shaped like Windows' (USBSTOR and UASP drives, keyboard,
  hub, composite modem, keyboard with storage, descriptor failure): discovery
  at start, arrival/removal, duplicate notifications, reconnects, missing
  metadata, vendor/product/serial/device-key rules, class semantics,
  composite/interface enforcement, precedence, unknown devices, per-device
  enforcement (confirmed / failed / unconfirmed), policy changes for
  connected devices, re-enabling only agent-disabled devices across a restart,
  legacy compatibility, essential-device protection, mount/charging status,
  encrypted queueing, privacy of events.
* Server: `node --test test/usbSecurity.test.js test/usbConfigForm.test.js` --
  PGlite with every migration: config and event validation, enforcement-claim
  consistency, identifier privacy, idempotent ingest, inventory, incidents,
  policy delivery, form round-trip.
* **Live testing:** use a spare, non-essential USB flash drive only (never a
  keyboard, mouse, hub or the system disk). With `monitor_usb_devices`, plug it
  in and check USB Devices (connected, vendor/product, class, storage driver)
  and unplug it (not connected). Then create `block_usb_devices` with
  `blocked_devices: ["<vvvv:pppp of that drive>"]`, plug it in, and check
  `disabled_confirmed` and that the drive letter disappears; remove the policy
  and check `restored`. Run the agent as the installed service (disabling
  needs LocalSystem).

## Verification status

| Area | Unit-tested | Integration (route + PostgreSQL) | Live |
|---|---|---|---|
| Discovery, arrival/removal, dedup, reconnect, rescans | yes (fake tree) | -- | enumeration of this machine's real device tree (26 nodes, 5 USB devices); notification subscription registered |
| Vendor / product / serial / class / composite / hub / HID / storage driver | yes | stored + validated | real composite HID touch screen, composite audio+HID headset, Bluetooth radio, vendor-specific fingerprint reader, root hub classified correctly; no storage device was attached |
| Policy evaluation and precedence | yes | -- | vendor block rule on the real headset under monitoring: would block, nothing disabled |
| Enforcement planning (interfaces, protection) | yes | claims enforced | planning on the real headset targets its audio interface only, keeps HID; nothing was disabled |
| Per-device disable / confirm / restore | yes (fake source) | claims enforced | **not live-verified** (needs an elevated / installed agent and a spare drive) |
| USBSTOR vs UASP | yes | yes | not live-verified (no drive attached) |
| Events, idempotency, inventory, incidents | yes | yes; 28 agent-generated events (incl. 5 from the real device tree) ingested once via the real route | -- |
| Console settings / USB Devices | form <-> API round-trip | -- | browser (headless Edge, local Supabase stack with 0039 applied incrementally by the Supabase CLI): protected classes not selectable, invalid rule message, confirmation listing what will be disabled, save -> agent `/policy` (new hash) -> reload shows the serial as its hash; legacy notice; inventory, filters, details, events, error state; `read_only` sees suffixes but not serial hashes and cannot create policies |
| Hosted Supabase | -- | -- | **0039 not applied** (nor 0038); checked read-only through the REST API |
