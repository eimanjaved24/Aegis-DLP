# Risk engine: status against the assignment
Evidence so far: automated tests on synthetic data (PGlite with the repo
migrations), and a live run where the Windows agent's file events were scored,
attributed to the user and shown in the console. Nothing here has been validated
beyond that.

| Component | Implemented | Remaining |
|---|---|---|
| UEBA behaviour score | Existing, unchanged | None |
| Event risk (formula v2) | Bluetooth, print, file, USB, browser upload; stored, immutable, idempotent | PII, clipboard, phishing, screenshot, network, application, session sources; data sensitivity from PII findings; retention |
| Source/severity weights, thresholds | Versioned settings (`event`, `user`, `device`, `session`), validated, admin-only API | Settings screen, impact preview, environment threshold migration |
| Composite user risk | On-request calculation and API with caps, decay, dedup | Incident input, stored history, behaviour-overlap tuning |
| Device risk | On-request calculation and API | Criticality, ownership confidence, incidents, history |
| Session risk | On-request API for events linked to a session | Lock/idle/after-hours signals, sources without a session id, history |
| SOC ranking | Top users, devices and events with source and period filters | Sessions ranking, escalation filters, risk increase/decrease |
| Escalation (migration 0064) | High/critical users and devices open one escalation each; raise, lower, recover, acknowledge, resolve, audit events; admin-only API | A screen for it, notifications, automatic evaluation schedule, session escalation, hysteresis against flapping |
| Central event engine | Not found in the repository | Adapter once it exists |

Known limits: default weights and thresholds are uncalibrated; scores are
calculated on request and not stored; ranking reads at most 5000 recent
events; events scored before migrations 0060 and 0063 lack user or session.
