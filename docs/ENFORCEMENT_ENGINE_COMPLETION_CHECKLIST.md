# Enforcement Engine — Completion Checklist

| # | Item (Section 20) | Status | Evidence / remaining |
|---|---|---|---|
| 1 | Block | Done (centralized) | USB, Bluetooth, Print through the engine; browser / clipboard / screenshot recorded as module outcomes |
| 2 | Allow | Done | `AllowAdapter` |
| 3 | Warn user | Done (code), not live-verified | `UserNotificationService` + helper dialog; real dialog not shown on the workstation |
| 4 | Quarantine | Done (code), unit-tested with real APIs | Live run through the installed agent pending |
| 5 | Kill process | Done (code), unit-tested with real APIs | Live run through the installed agent pending |
| 6 | Disable device | Done (shared adapter) | USB per-device disable live verification still pending (pre-existing) |
| 7 | Block upload | Done (recorded) | Extension executes |
| 8 | Block clipboard | Done (recorded) | Helper executes |
| 9 | Block print | Done (centralized) | |
| 10 | Block USB | Done (centralized per device) | Legacy driver-wide `block_usb_storage` not migrated |
| 11 | Block Bluetooth | Done, **post-pairing only** | Platform limitation, documented |
| 12 | Remote command | Done | 6 enforcement commands, integrity / expiry / replay / confirmation |
| 13 | Command queue | Done | 0061 schema |
| 14 | Command acknowledgement | Done | Guarded lifecycle + structured result |
| 15 | Result logging | Done | `enforcement_results` + console |
| — | Endpoint isolation | **Not implemented** | Design only (`ENDPOINT_ISOLATION_DESIGN.md`) |

## Before deployment

- [ ] Apply `0061_enforcement_engine.sql` to hosted Supabase (0059 / 0060
      are also not on hosted yet — apply in order).
- [x] Renumber the `feature/ueba-event-risk` migrations (0059 / 0060 collided;
      merged as 0062 / 0063, to be applied after 0061).
- [ ] Deploy the manager server and the console.
- [ ] Ship the agent build; existing agents keep working (old command flow is
      unchanged; they simply do not execute the new command types and report
      them as unknown/failed).
- [ ] Optional: set `KeepSessionHelperForNotifications=true` where user
      notifications must always be deliverable.

## Live verification still required (VM, not the workstation)

- [ ] Quarantine + restore of a test file via a remote command.
- [ ] Kill of a test process via a remote command (and refusal of a
      protected one).
- [ ] Notification dialog in an unlocked session; locked-session refusal.
- [ ] USB disable / enable via a remote command with a spare drive.
- [ ] Results visible in the Enforcement Center.

## Known gaps (not changed)

- `collect_logs` reports success without uploading logs.
- Legacy `block_file_copy` is reactive deletion, not prevention.
- Webcam privacy enforcement (`WebcamPrivacy/`) is outside the agent service.
- Per-module UIs still show their own enforcement columns; the Enforcement
  Center is the cross-module view.
