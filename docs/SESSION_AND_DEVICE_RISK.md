# Device risk (formula v1)
`GET /api/ueba/risk/devices/:endpointId` (same roles and MFA as other UEBA routes).

Uses the device's event scores from the last 7 days with the event aggregation
in `COMPOSITE_USER_RISK.md`. No significant event gives `insufficient_data`,
never zero. Calculated on request.

Not included: device criticality, incidents, sessions, network anomalies,
ownership confidence, history, escalation, configurable settings.

# Session risk
Not implemented.

## Session risk (formula v1, replaces "Not implemented" above)
Migration `0065_session_risk_attribution.sql`.
`GET /api/ueba/risk/sessions/:endpointId/:sessionKey` (same roles and MFA).
A session's score uses the event scores with the same endpoint and Windows session
id, within the session's start and end, aggregated as in device risk. Session
thresholds are the `session` group in the risk settings. Events scored before
0065, and events from sources that carry no session id, are not included, so an
empty session means "no session-linked evidence", not "safe". Lock, idle and
after-hours activity do not raise the score. A session without a user is still
scored and flagged `user_attributed: false`.

## Device criticality and ownership (device formula v2)
An administrator records a device's importance, owner and department in the score
explanation, or with `PUT /api/ueba/risk/devices/:endpointId/context` (admin and
super_admin, MFA). The values are stored in `endpoint_asset_context` (migration 0077),
which the central engine also reads. Changes are written to the audit log; that needs
migration `0088_audit_device_context.sql`.

- Criticality multiplies the device score: high x1.1, critical x1.2 by default, at most
  100. The defaults stay within the largest source weight (1.2) so context cannot replace
  evidence. Low, medium and unset leave the score unchanged, and a device without evidence
  stays `insufficient_data`. The unmultiplied score is shown as `base_score`.
- The multiplier applies to device pages, ranking, escalation, automatic enforcement,
  history and preview. Marking a device can therefore open an escalation or, if automatic
  enforcement is on, reach its threshold sooner. User and session risk are not affected.
- Ownership confidence is high, medium, low or unknown, with a reason. It is shown and
  never changes the score: an unknown owner does not make activity more or less risky.
  The owner is free text, so only an account name can be matched to the main user.
