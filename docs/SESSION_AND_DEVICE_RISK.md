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
