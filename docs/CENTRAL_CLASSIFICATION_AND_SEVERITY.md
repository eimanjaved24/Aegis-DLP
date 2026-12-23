# Central classification and severity (Phase 4)

Code: `manager/server/src/lib/central/classification.js` (pure rules, rules version 1).
Storage: `canonical_event_classifications` (migration 0078). Severity is also copied to
`canonical_security_events.severity` / `severity_basis` (`rules_v1`), the columns reserved in 0075.
Switch: `CENTRAL_CLASSIFICATION_ENABLED=true`. Runs after sync and enrichment; if enrichment is on,
an event waits for its snapshot so device criticality is known.

## What is stored per event
| Field | Values |
|---|---|
| `security_category` | `data_exfiltration`, `sensitive_data_exposure`, `phishing`, `network_threat`, `device_control`, `endpoint_activity`, `unclassified` |
| `threat_type` | e.g. `browser_upload`, `print_job`, `removable_media`, `phishing_url`, `pii_detected`, `session_activity` |
| `data_sensitivity` | `public`, `internal`, `confidential`, `restricted` (source-rated), `sensitive_unrated` (a finding, no rating), `none_reported` |
| `policy_violation` | `none`, `would_block`, `alert`, `blocked`, `control_failed` |
| `severity` | `informational`, `low`, `medium`, `high`, `critical` |
| `confidence`, `evidence_quality` | `high/medium/low`, `strong/moderate/limited` |
| `risk_contribution` | 0 to 100 |
| `explanation` | ordered steps: factor, severity, plain-language detail (no values) |

## How severity is decided
The highest applicable level wins. Each factor is written to `explanation`.
1. Source risk band (`low` adds nothing; `medium`/`high`/`critical` carried over). Score only: 30 medium, 60 high, 80 critical.
2. Policy outcome: control did not hold = high; blocked = medium; alert = medium; would-block = low.
3. Data sensitivity, only for data movement (clipboard, print, browser upload, sensitive screenshot): restricted high, confidential or unrated medium, internal low. For exposure at rest (PII, classified file, screen text): restricted medium, unrated medium, confidential low.
4. Source-specific: phishing blocklist high, a suspicious address (`ml_suspicious`) low, other phishing medium; network rule medium; browser upload low; removable storage connected low; phone or camera seen by the webcam medium; webcam unavailable or failing low.
5. Device criticality `high`/`critical` (administrator-entered, Phase 3): one step up, only from `low` to `high`.

Source results are never lowered. Unknown event types get no severity (informational, low confidence).

## What identity does
User identity does not change severity. An unconfirmed user at `medium` or above lowers `confidence` by one step and adds the
step `user_not_confirmed`.

## Four different things
| Thing | Scope | Owner |
|---|---|---|
| Event severity | one event | this engine (Phase 4) |
| Incident severity | a group of correlated events | Phase 5/6 |
| User risk | a person over time | UEBA |
| Device risk | a device over time | not built; UEBA user risk only |

## Avoiding double counting with UEBA
* Phase 4 does not feed UEBA and does not change the source rules or UEBA scores.
* `risk_contribution` is the event's own 0 to 100 level (source score, or a default per severity: 0/10/30/60/85). It is not additive.
  Do not sum it per user. Phase 7 defines what UEBA reads (canonical references, not this number).
* Source band, decision and indicators are used once, as inputs. They are not scored again.

## Limits
* Behavioural context (baselines, after-hours) is UEBA's and arrives in Phase 7. After-hours needs a per-site time zone that does not exist yet.
* Thresholds for score-only events are the engine's own and are stated in the explanation.
* Changing the rules: bump `RULES_VERSION`, then run `select canonical_classification_reset(<new version>)`.
* Tested with synthetic events only.
