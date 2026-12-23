# Central Security Engine: Gap Analysis and Source Integration Matrix

Last updated at the end of **Phase 2**. This document is deliberately blunt about what is not done.
"Normalizer" does not mean "integrated": a source is **Integrated** only when a test shows its real ingestion path
producing a canonical event. No source is integrated yet.

## Source integration matrix

| Source | Existing ingestion (`routes/agents.js`) | Normalizer | Persisted to canonical store (tested) | Reaches the pipeline from the live route | Correlation | Tests |
|---|---|---|---|---|---|---|
| File events | `POST /file-events` | Yes | Yes, from a stored row | Yes (cursor sync) | No (Phase 5) | unit + DB integration, route-to-store test |
| File classifications | `POST /file-classifications` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| PII scan events | `POST /pii-scan-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Clipboard | `POST /clipboard-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Screen text | `POST /screen-text-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Print | `POST /print-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| USB | `POST /usb-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Bluetooth | `POST /bluetooth-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Browser upload | `POST /browser-upload-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Browser/e-mail phishing | `POST /phishing-url-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Screenshot | `POST /screenshot-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| Network | `POST /network-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |
| User activity (session + app) | `POST /user-activity-events` | Yes | Yes | Yes (cursor sync) | No | unit + DB, route-to-store test |

"Persisted ... from a stored row" means: the row was created in the real migrated schema using the manager's own
`toXRow` builders (so the real CHECK constraints applied) or a direct insert where the table is simple, read back
with `select *`, normalised and stored. It is **not** the same as posting to the live Express route.

## What exists today that the plan must respect (verified in the repository)
* **Incident creation is in Postgres `AFTER INSERT` triggers** (security definer) for print, browser upload, PII,
  phishing (URL and e-mail), clipboard, screen text, USB, Bluetooth, network and screenshot. **File events and user
  activity have no incident trigger.**
* **UEBA reads 9 tables** (file, print, browser upload, PII, phishing URL, clipboard, screen text, user activity,
  USB). Bluetooth, screenshot and `network_events` are not in UEBA's source list (network has a separate
  `lib/network/networkUeba.js` path that was not traced here).
* `incidents.status` is `open / investigating / resolved / false_positive`; `alerts.severity` is
  `info / warning / critical`; `incidents` has no severity column.

## Known limitations of the Phase 1 model
1. **Browser uploads usually have no path**, so they match other sources on content hash only (needs the agent to
   have hashed the file; `hash_status` may be `skipped/failed`).
2. **`file_events.user_name` is an inference** (console user at the time). Correlation rules that need a confirmed
   person must say so explicitly; the model records it as `inferred / low`.
3. **USB has no file identity.** A copy onto a stick is visible as a `file_events` row with `location_type = usb`,
   not as a USB event; linking the two is by device + time (Phase 5).
4. **Network events carry no file identity**, only addresses/ports/process/domain: correlation with an upload can
   only be by destination host/IP, process and time.
5. `phishing_url_events` receipt time exists from migration 0075; older rows were backfilled from `occurred_at`.
6. The confidence values per attribution basis are an initial, untuned model.
7. Validation-stage rejections inside `ingestSourceRows` (an event the normalizer produced but the validator
   refused) are covered at validator level and by the DB CHECKs, not by a service-level test: no input can make the
   normalizer emit an event its own validator rejects, which is what the fuzz test asserts.
8. Hosted Supabase was not touched. Behaviour there is unverified.

## Hosted drift to resolve before any deployment
Earlier project notes (carried over from the previous snapshot review, not re-verified in this phase) record that the hosted project lacks migrations 0054, 0055, 0057 and 0058 and
carries separate UEBA risk/alert/escalation tables. 0074 must not be applied there until that is reconciled.

## Remaining work by phase
| Phase | Status |
|---|---|
| 1 Canonical foundation | **Done and tested** |
| 2 Feed the engine from every source (cursor sync, shadow mode, per-source reconciliation counts) | **Implemented and tested locally**, not deployed |
| 3 Enrichment (device/user context, criticality, reputation) | Not started. Needs a decision on where owner/department/criticality live; they are not in the schema today |
| 4 Unified classification and severity | Not started |
| 5 Correlation engine and the eight rules | Not started |
| 6 Central incident decisions and notification dedupe | Not started |
| 7 UEBA integration | Not started |
| 8 SOC dashboard | Not started |
| 9 Hardening, performance, retention | Not started |

## Phase 2 limitations
* The sync is opt-in (`CENTRAL_SYNC_ENABLED`) and 0074/0075 are not applied to hosted Supabase.
* Events arrive up to one interval (default 30 s) after ingestion, not instantly.
* A source row updated after it was stored (enforcement status, a create later turned into a move) keeps its first-seen values in the canonical event.
* A row committed more than 24 hours behind the cursor would be missed; `canonical_sync_status()` shows it as missing.
* Not scheduled yet: canonical retention (`canonical_events_prune`). No dashboard or API for status (Phase 8).
* Tests use synthetic data on PGlite. No real Windows agent or hosted Supabase validation.

## Phase 3 limitations
* Implemented and tested locally (synthetic data); not deployed.
* No screen or API to edit asset context (Phase 8). Fill it with SQL.
* No IP reputation or threat intelligence source exists.
* A snapshot is not redone when context arrives or changes later. Events stored before 0076 get the context current at enrichment time.
* Events older than 30 days are not enriched.

## Phase 4 limitations
* Implemented and tested locally (synthetic data); not deployed.
* No incident, user or device severity yet (Phases 5 to 7). Behavioural context is Phase 7.
* Score-only thresholds are the engine's own. Source files that state their own thresholds are not read.
* Events are classified once per rules version; changing rules needs `canonical_classification_reset`.
* No screen to read the explanation yet (Phase 8). Query `canonical_event_classifications`.

## Phase 5 limitations
* Implemented and tested locally (synthetic data); not deployed. Real USB, browser-upload and Windows evidence has not been run through it.
* Creates groups only. Incident decisions, alert and notification de-duplication are Phase 6.
* Rules 1 and 3 of the assignment are one rule (`sensitive_file_to_usb`).
* The after-hours rule is off until working hours and a time-zone offset are configured.
* File events record writes, not reads. Rules compare events of one device only.
* Strong needs a confirmed identity, so file-only groups stop at moderate.
* No screen for groups yet (Phase 8). Use the SQL in `CROSS_SOURCE_CORRELATION_DESIGN.md`.
* `canonical_events_prune` (0074) is replaced by 0078 so it keeps events that support a group.

## Phase 6 limitations
* Implemented and tested locally (synthetic data); not deployed. Delivery through the real notifier and Alert Center is untested.
* Correlated incidents sit beside the source incidents; they are not linked or merged with them.
* The `correlation` source is now known to `routes/incidents.js` and the frontend labels (follow-up fix, guarded by `incidentSourcesDrift.test.js`).
* Alerts are off by default. Turning them on sends one more notification per correlated incident to channels subscribed to `incident_created`.
* Incident severity is the engine's own; no incident severity is written back to UEBA (Phase 7).
* Phase 5 groups strong on user and time alone were corrected to moderate (rules v2).

## Phase 7 limitations
* Implemented and tested locally (synthetic data); not deployed or run on a Supabase project.
* UEBA does not use the context. Four sources (network, Bluetooth, screenshot, file classification) have no UEBA events to link to.
* No device risk exists. Identity confidence is shown, not used for scoring.
* If UEBA should one day use correlated incidents as an input, that is a separate, versioned change to its risk model.

## Phase 8 limitations
* Implemented; the API is tested against a migrated database. The screens build, pass lint, and were rendered with a test renderer using real
  function output, but have not been opened in a browser.
* The frontend has no automated test setup; only the shared display helpers and the label coverage are tested.
* No auto-refresh, export or free-text search. The tab is under "More" in the side menu.
* Not yet run against a Supabase project.
