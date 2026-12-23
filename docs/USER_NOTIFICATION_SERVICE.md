# User Notification Service

Shows a warning or notice to the signed-in user. The agent service runs in
session 0 and **never** shows UI there; the message is delivered to the
per-session helper (same exe, started in the user's session) over the
existing named-pipe protocol.

## Flow

```
UserNotificationAdapter (warn_user / notify_user → user_session)
  → UserNotificationService (dedupe, rate limit, target sessions)
    → HelperNotificationTargets → SessionHelperSupervisor.RunningHelpers
      → SessionHelperConnection.NotifyAsync  ── UserNotification ──▶ helper
                                             ◀── UserNotificationResult ──
        helper: WindowsDialogNotificationPresenter (MessageBoxW, STA thread)
```

## Protocol messages (`SessionHelperProtocol.cs`)

- `UserNotification(NotificationId, Title ≤120, Message ≤600, Severity)` —
  service → helper; plain text, `\n` allowed.
- `UserNotificationResult(NotificationId, Displayed, FailureReason)` —
  helper → service; id ≤64 characters of `[A-Za-z0-9-]`.

## Outcomes

| Outcome | Code | Engine status |
|---|---|---|
| Displayed (a visible window was found within 3 s) | `displayed` | succeeded, verified |
| Same dedupe key within 10 min | `duplicate_suppressed` | cancelled |
| More than 6 per minute | `rate_limited` | cancelled |
| No interactive session / helper not running | `no_interactive_session` | failed, not attempted |
| Session locked | `session_locked` | failed, not attempted |
| No reply in 8 s | `no_reply` | failed |
| Helper could not show it (`busy` >3 open, `window_not_shown`, `display_failed`) | `delivery_failed` | failed |

A failed delivery releases its dedupe key so a retry can be shown.

## Helper availability

The helper is normally started only when a helper policy needs it. Set
`AgentOptions.KeepSessionHelperForNotifications = true` to keep it running
so notifications can always be delivered. Default false (no behaviour
change).

## Testing note

Automated tests use fake presenters/targets. A real dialog was **not**
displayed during development (it would cover the workstation's screen); live
verification belongs to the VM test plan.
