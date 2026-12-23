# Webcam policy guide

Policy type **`monitor_webcam`**, shown in the console as "Webcam security". It is an ordinary policy in the existing
Policy Engine: same form, targets, precedence (device over group over all), exclusions, versions, rollback, content hash,
acknowledgement and audit log.

**Off unless you create and enable one.** With no policy, or a disabled one, the agent starts no webcam process and
opens no camera.

**Log-only.** `log_only` is the only mode that the form, the manager and the database accept. If an agent is ever sent
another mode, it turns the module off instead of guessing.

## Settings (`webcam_config`)

| Setting | Range | Default | Effect |
|---|---|---|---|
| `mode` | `log_only` | `log_only` | Records and alerts only |
| `camera_id` | 0-15 | 0 | Which camera, by number |
| `capture_fps` | 2-5 | 2 | Frames read per second (log only; blackout mode always reads 10 per second) |
| `detection_interval_seconds` | 1-10 | 1 | Time between checks. Higher uses less CPU and reacts later |
| `confidence_threshold` | 0.1-0.95 | the model's own (pretrained 0.30, fine-tuned 0.25) | Higher means fewer false alarms and more missed phones |
| `throttle_seconds` | 10-3600 | 60 | Repeats are summarised once per period |
| `monitored_users` | up to 200 | everyone | Only these users |
| `excluded_users` | up to 200 | nobody | Never these users. Wins over `monitored_users` |
| `raise_incidents` | true / false | true | Off: events are stored, with no incident or alert |
| `incident_severity` | info, warning, critical | warning | Severity of the alert |
| `incident_window_minutes` | 1-1440 | 15 | One incident per endpoint, session and class in this time |

User names match with or without the domain, in any case. When an exclusion list is set and the user is not known,
nobody is monitored.

The last three settings are applied by the manager's database from the stored policy. An agent cannot change them.

## Who is monitored

Only the person at the computer: the active, unlocked console session with a known user. Not monitored: a locked
computer, the sign-in screen, remote desktop sessions, disconnected sessions, service accounts.

## Suggested start

1. Tell the people concerned and settle the legal basis for camera-based monitoring. Windows shows the camera light or icon.
2. Create the policy for **one test device**, with `raise_incidents` off.
3. Follow `WEBCAM_HARDWARE_VALIDATION.md` and count false alarms.
4. Adjust the threshold, turn incidents on, then widen the target.

## Older versions

| Combination | Result |
|---|---|
| New agent, manager without 0067 | No such policy arrives; the module stays off |
| Older agent, new manager | It ignores the unknown policy type. The console shows "Nothing reported yet" |
| New manager code, database without 0067 | Other policies work; saving a webcam policy fails. Apply the migration first |

Adding the setting did not change the version or content hash of any existing policy.

## Reading the status

The state on the page is **the last one the agent reported**. An endpoint that is offline may have changed since, so
the page shows online/offline next to it and counts only online endpoints as "Monitoring now".
