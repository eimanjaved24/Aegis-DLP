# Device risk (formula v1)
`GET /api/ueba/risk/devices/:endpointId` (same roles and MFA as other UEBA routes).

Uses the device's event scores from the last 7 days with the event aggregation
in `COMPOSITE_USER_RISK.md`. No significant event gives `insufficient_data`,
never zero. Calculated on request.

Not included: device criticality, incidents, sessions, network anomalies,
ownership confidence, history, escalation, configurable settings.

# Session risk
Not implemented.
