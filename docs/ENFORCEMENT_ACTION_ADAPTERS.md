# Enforcement Action Adapters

Each adapter declares a descriptor and handles one or more (action, target
type) pairs. The engine refuses to register two adapters for the same pair.

| Adapter | Actions → target | Reversible | Verification | Main result codes | Limitations |
|---|---|---|---|---|---|
| `allow` (`AllowAdapter`) | allow → any registered type | n/a | n/a (attempted = false) | `allowed` | Records the decision only |
| `usb-device-node` (`DeviceNodeAdapter`) | disable_device / enable_device → usb_device_node | Yes | Status read-back | `disabled_confirmed`, `disable_unconfirmed`, `disable_failed`, `enabled_confirmed` | Requires LocalSystem; composite/essential devices refused by the classifier |
| `bluetooth-device-node` (`DeviceNodeAdapter`) | disable_device / enable_device → bluetooth_device_node | Yes | Status read-back | as above | **Post-pairing only**: Windows exposes no supported user-mode hook to refuse a pairing before it happens |
| `bluetooth-pairing` (`BluetoothPairingAdapter`) | remove_pairing → bluetooth_device | No (user can pair again) | Re-enumeration | `pairing_removed`, `pairing_removal_unconfirmed` | Post-pairing only |
| `print-job` (`PrintJobAdapter`) | block → print_job | No | Job deletion confirmed by the spooler | `job_deleted` (verified), unverified success, `partially_succeeded` (deleted after some pages printed), `job_left_queue`, `delete_failed` | The job may already have printed (reported, not hidden) |
| `file-quarantine` (`FileQuarantineAdapter`) | quarantine_file → file; restore_quarantined_file → quarantine_item | Yes (restore) | Hash of copy + original absent | see `FILE_QUARANTINE.md` | Local NTFS paths only; 512 MB max |
| `process-termination` (`ProcessEnforcementAdapter`) | kill_process → process | No | Handle signalled within 5 s | see `PROCESS_ENFORCEMENT.md` | Full image path required; protected processes refused |
| `user-notification` (`UserNotificationAdapter`) | warn_user / notify_user → user_session | n/a | Helper confirms a visible window | see `USER_NOTIFICATION_SERVICE.md` | Needs an interactive unlocked session and the helper |
| module-reported (extension / helper) | block, warn_user → browser_upload, clipboard_paste, screenshot_* | n/a | As reported by the executor | `upload_withheld`, `upload_not_prevented`, `paste_suppressed`, `paste_not_intercepted`, `shortcut_suppressed`, `clipboard_image_cleared` | Recorded, not executed, by the engine |

## Honesty rules shared by all adapters

- A success that the adapter could not read back is `succeeded` with
  `verified = false` — the console shows it as "unverified".
- Something that was not attempted is never `succeeded` except `allow`.
- Unsupported combinations return `unsupported`, never success.
- Failure codes are stable lowercase identifiers (`^[a-z0-9_]{1,64}$`);
  human text goes in `explanation` / `failure_reason`, never file content.
