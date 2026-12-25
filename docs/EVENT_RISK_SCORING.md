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

## Update: persistence and Bluetooth ingest (supersedes "not wired" above)
- Migration `0062_event_risk_scores.sql`: immutable rows, one per event and config hash.
- `POST /api/agents/bluetooth-events` now scores what it ingests. A scoring
  failure is logged and does not reject events. There is no retry or backfill yet.
- No retention pruning yet. Apply 0062 before deploying this code, or scoring
  logs an error for each batch.
- Rollback: revert the route change, then drop the table and its trigger function.

## Update: print, file, USB and browser upload ingest
Severity rules are in `eventRiskAdapters.js`. Confidence is unknown (x0.7) except
for browser uploads. File rows have no sensitivity link to PII findings yet.
A print job can produce several events; later aggregation must group by `job_key`.
Not scored: screen text, application and session activity (see "Remaining sources" below for the rules of the others).

## Formula v2: enforcement-aware rules (supersedes the print and USB rules above)
| Event | Severity, confidence | Score |
|---|---|---|
| Print blocked, sensitive / other | high / medium, confirmed | 65 / 40 |
| Print attempted (block failed), sensitive / other | critical / high, confirmed | 85 / 65 |
| Print allowed, but would have been blocked (monitoring only) | medium | 28 |
| USB block enforced | medium, confirmed | 48 |
| USB block failed or unconfirmed | high, confirmed | 78 |

Rows scored under v1 are kept. A redelivered event gets an extra v2 row, so
aggregation must use one row (latest version) per event.

## Attribution (migration 0063)
Scores store `user_id` (UEBA identity rules), `identity_source` and `group_key`
(print job or USB connection). Bluetooth is unattributed. Rows stored before
0063 stay without a user. Apply 0062 and 0063 before deploying this code.

## Remaining sources (proposed rules: review before relying on them)
| Source | Rule | Notes |
|---|---|---|
| PII, clipboard | The agent's own `risk_score`, weighted; numeric confidence 0.9+ high, 0.7+ medium, else low | PII rows have no user |
| Phishing | blocklist match: high; typosquat: medium | A visit is not a confirmed compromise |
| Screenshot | capture with classified sensitive content: high; capture: medium; shortcut or suspicion: low (medium if sensitive) | Session id kept; user not attributed |
| Network | the network module's `risk_score`, only when it is 25 or more and not a baseline snapshot | Unrecorded is not "safe" |
| Webcam (migration 0067) | phone or camera in view: medium; model score 0.8+ high, 0.5+ medium, else low confidence | Status events not scored; user only when the console user is known |
| Application, session activity | Not scored | They carry no security signal; they remain behaviour inputs |

## Default weights, revised 23 December 2026
Reviewed against the scores seen live. Judgement, not statistical calibration. Every value
can be changed in the risk settings.

| Setting | Was | Now | Reason |
|---|---|---|---|
| PII source weight | 1.1 | 0.8 | Finding data at rest is exposure, not movement. One finding could reach 99 (critical) |
| Clipboard source weight | 0.9 | 0.8 | The data has not left the device. One paste scored 81 (critical) live; now 72 (high), close to a blocked sensitive print (65) |
| Screenshot source weight | 0.9 | 1 | A capture handles data like a print does |
| Device importance | - | high 1.1, critical 1.2 | Moves a score by about one level at most; not above the largest source weight |
| All others | | unchanged | USB, browser upload, phishing 1.2 (data or credentials can leave); file, print, network, webcam 1; Bluetooth 0.9; application, session 0.7 (not scored) |

New weights apply to events scored after deployment. Stored scores keep the config hash and
factors they were calculated with, so old and new scores are mixed until the window passes.
The proposed source rules above are kept as they are.
