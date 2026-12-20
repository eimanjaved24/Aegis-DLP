# Unified risk engine: architecture
Code: `manager/server/src/lib/ueba/risk/`. Status per component: `RISK_ENGINE_GAP_ANALYSIS.md`.

## Four scores, kept separate
| Score | Meaning | Source |
|---|---|---|
| Event severity | How serious the event type is | Rules in `eventRiskAdapters.js` |
| Event risk (0-100) | Severity x source weight x sensitivity x confidence | `eventRisk.js`, stored in `event_risk_scores` |
| Behaviour risk | Deviation from the user's own baseline | Existing UEBA (`riskScore.js`), unchanged |
| Composite user / device / session risk | Aggregated event risk, plus behaviour for users | `compositeRisk.js`, calculated on request |

```
agent event -> ingest route -> event risk (stored, immutable, per config hash)
event risk rows -> user / device / session aggregation (decay, dedup, caps)
behaviour anomalies -> existing behaviour score -> beside the composite user score
```

## Avoiding double counting
A repeated delivery of one event is one event (latest formula version). Events of
one activity (print job, USB connection) count once. Events inside an incident count
through the incident only. Behaviour anomalies come from the same events, so the
behaviour and event parts are combined as `top + 0.25 x others x (1 - top/100)`
instead of added; the overlap is damped, not removed.

## Configuration and versions
Defaults live in code; overrides are versioned in `risk_settings_versions`
(append-only). Formula versions: event v2, composite v1, device v1, session v1.
Scores record the config hash they used.

## Integration contract for a central event engine
No central engine exists in this repository. Today the adapters read stored rows
(`file_events`, `print_events`, `usb_device_events`, `browser_upload_events`,
`bluetooth_device_events`). A central engine should supply, per event:
`id`, `source` (one of the twelve in `SOURCES`), `occurredAt`, `deviceId`, optional
`userId`, `severity` or `sourceScore`, `sensitivity`, `confidence`,
`policyViolation`, `criticalDevice`, `threatIntel`, `groupKey`,
`windowsSessionId`, and `incidentIds`. `canonicalAdapter.js` maps this shape to the risk engine input and rejects
what it cannot trust; it is tested but nothing feeds it yet. Missing fields lower certainty or give
`insufficient_data`; they are never read as "no risk". Incident input is
supported by `computeCompositeRisk` but nothing feeds it yet.

## Deployment sequence
1. Apply migrations in order: `0062` event scores, `0063` attribution,
   `0064` settings, `0065` session link, `0066` escalations (`0052` to `0055` must already be applied).
2. Deploy the server, then the frontend.
3. Only events received after each migration carry its new fields.

## Rollback
Revert the server and frontend commits first, then drop what was added:
`drop table public.risk_settings_versions cascade;` and
`drop table public.event_risk_scores cascade;` (plus their trigger functions).
The behaviour score tables are untouched, so UEBA keeps working.
