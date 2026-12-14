# Event risk scoring (formula v1)
`manager/server/src/lib/ueba/risk/eventRisk.js`

score = clamp(base x source weight x sensitivity x confidence + bonuses, 0, 100)

- base: severity points, or the source's own score (Bluetooth `risk_score`)
- bonuses: policy violation, critical device, threat intel (+10 each)
- no severity and no source score: `insufficient_data`
- informational events stay below Medium
- defaults and permitted ranges are in the code; they are uncalibrated

## Status and gaps
Done: pure scoring, config validation/hash, batch dedup, Bluetooth row adapter.
Not wired into ingest, database or API. No history, admin settings, adapters for
other sources, composite/session/device risk, escalation, or dashboard.
Events carry endpoint_id but no user id, so user attribution needs a join
against the session data (migration 0058) that does not exist yet.
No central event engine was found in this snapshot.
