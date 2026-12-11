# Bluetooth Security — Hardware and Environment Requirements

For the real-device test plan in `BLUETOOTH_REAL_DEVICE_TEST_PLAN.md`. The implementation is the one at commit `32d8c58`;
no Bluetooth source changed between that commit and `9b3f4a2`, the HEAD when this was written.

## 1. Test machine

| Item | Requirement | Why (from the code) |
|---|---|---|
| Machine | **Dedicated, disposable, physical** Windows 10 (19041+) or Windows 11 PC/laptop. Not a production workstation and not the developer's machine. | Remediation calls `CM_Disable_DevNode` / `BluetoothRemoveDevice` on real device nodes and pairings. |
| Bluetooth radio | A built-in radio, or a USB Bluetooth adapter with a Windows in-box (Microsoft) driver stack. | `WindowsBluetoothDeviceSource` reads `BTHENUM\` / `BTHLE\` device nodes and the Win32 Bluetooth API (`BluetoothFindFirstRadio`, `BluetoothFindFirstDevice`). Vendor stacks that don't create `BTHENUM` / `BTHLE` nodes are not supported by the code. |
| Control input | A **wired USB keyboard and a wired USB mouse**, always connected. | Bluetooth input devices are needed as *test subjects* (protected-input tests). They must never be the way the tester controls the machine. |
| Account | A local administrator account for installing the agent and running Device Manager / PowerShell checks. | The agent service must run as **LocalSystem** for remediation (`CONFIGRET 0x33` / Win32 5 → "access denied" otherwise). |
| Agent | The agent installed as the Windows service (`agent\install.ps1`, elevated) from commit `9b3f4a2` or later. | Remediation outcomes depend on the service identity, so it can't be validated with `dotnet run` as a normal user. |
| Network | Internet access to the manager under test. | Event upload, policy retrieval. |
| Restore point | A Windows System Restore point, or a VM/disk image of the machine, taken before enforcement tests. | Recovery if the Bluetooth stack ends up unusable. |
| Second adapter (optional) | A second USB Bluetooth adapter. | Only for the adapter-swap and adapter-restart edge tests. |

### Virtual machines

Do not assume a VM can run these tests.

- **Hyper-V** has no Bluetooth passthrough. Plain Hyper-V USB passthrough isn't available for client VMs either. A VM therefore has no radio, and `RadioPresent()` returns false.
- **VMware Workstation / VirtualBox** can pass a USB Bluetooth dongle through to the guest. The guest then loads its own Bluetooth stack, and device nodes *may* appear. **This is unverified for this code.**

A VM is acceptable only for:

- installation and policy-delivery checks;
- the "no radio" behaviour (T-DISC-10).

All pairing, classification and remediation tests require a physical machine, or a VM whose passed-through dongle has first been proven to produce `BTHENUM\DEV_…` nodes. Prove this with:

```
Get-PnpDevice -PresentOnly | Where-Object InstanceId -like 'BTH*'
```

## 2. Bluetooth test devices

| Device | Mandatory? | Used for | Notes |
|---|---|---|---|
| **Spare Classic audio device** (cheap speaker or headset) | **Mandatory** | Discovery, identification, classification (`audio` from Class of Device major 4 and A2DP/AVRCP/HFP services), connect/disconnect, allow/block, **all remediation tests** | Must be disposable: it will be disabled and unpaired repeatedly. |
| **Spare BLE device** (a BLE-only peripheral: heart-rate strap, BLE tag or sensor, BLE-only mouse) | **Mandatory** for LE coverage | LE discovery via `BTHLE\DEV_…`, GATT-based classification (e.g. `180d` → `health`, `1812` → `input`), LE remediation | Many "BLE" gadgets are dual-mode. Confirm the node is `BTHLE\DEV_…` in Device Manager. |
| **Spare Bluetooth keyboard or mouse** | **Mandatory** | Protected-input tests (`keyboard`, `mouse`, `input` are never remediated) | Must be a *spare*. The wired keyboard/mouse remain the control devices. |
| Test phone (factory-reset or non-personal) | Optional | `phone`, `file_transfer` (OBEX 1105/1106), `network` (PAN/NAP) categories and the file-transfer and network risk factors | Never use a personal phone with real data. It will be unpaired and may be disabled. |
| Device exposing a Device ID (vendor/product) | Optional, but needed for vendor/product rules | `vendor:sig:vvvv[:pppp]` / `vendor:usb:vvvv[:pppp]` rules, the manufacturer field | Many cheap devices expose no Device ID; then `manufacturer` is `unknown` and vendor rules can't match (by design). Check the hardware IDs of the device's service nodes for `VID&0001xxxx_PID&yyyy` or `VID&0002…` before relying on it. |
| Second, different Classic audio device | Optional | Conflicting-rule and category tests with two devices at once | |

The categories the code can assign are exactly these 14:

`audio, keyboard, mouse, input, phone, file_transfer, serial, network, computer, imaging, wearable, health, peripheral, unknown`

Realistically, `computer`, `imaging`, `wearable`, `serial` and `peripheral` are optional: only test them if suitable spare hardware is available. Their logic is covered by unit tests with Class-of-Device fixtures.

## 3. Manager environment

| Item | Requirement |
|---|---|
| Manager | Preferably a **non-production** manager and Supabase project (local stack or staging) with migrations up to at least `0040_bluetooth_security.sql`. |
| Hosted production | Real-device tests send real events and need policies to be created. **Both are hosted writes.** They require explicit approval, a dedicated test endpoint and a test group used only for these policies, and an agreed cleanup rule. See the hosted checklist in the test plan. |
| Accounts | One `admin` (MFA) account for policy changes, plus one `read_only` and one `auditor` account for the visibility and redaction tests. |

## 4. What is mandatory

To run the core of the plan (modules 1–3, 5–10 with remediation), all of these are mandatory:

- a physical test PC with a supported radio;
- a wired keyboard and mouse;
- an admin account;
- the agent installed as a service;
- a spare Classic audio device;
- a spare BLE device;
- a spare BT keyboard or mouse;
- a non-production manager, or approved hosted writes.

Everything else is optional and only extends category or vendor coverage.

## 5. Things that must never be used as test subjects

- The developer's primary keyboard, mouse, headset, hearing aid or phone.
- Any device needed to control or recover the test machine.
- Any production workstation.
- The Bluetooth **adapter** itself. Never disable the radio to "simulate" blocking. The adapter-restart test (T-EDGE-03) toggles the radio deliberately, and only to observe agent behaviour.
