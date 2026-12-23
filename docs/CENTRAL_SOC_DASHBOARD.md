# Security Intelligence screen and API (Phase 8)

Read-only. Nothing here changes an event, a group, an incident or any setting.

## Where it is
* Console tab **Security Intelligence** (admin, auditor, super_admin; the same roles as UEBA). With no group assigned it appears under **More**.
* API `GET /api/central/*` in `manager/server/src/routes/central.js`. `read_only` gets 403, a missing token 401, and admin roles need MFA
  (aal2), the same rules as the rest of the console. Data comes from functions only the service role can run (migration 0082).

## Screens
| Screen | Shows |
|---|---|
| Overview | events in 24 h, open correlated incidents, rows waiting, failures, open correlations, events stuck for 2 minutes, share with no user named, delay (typical and slow); a table of every source (received, stored, rejected, waiting, last success, status); attribution counts and which sources have no user; correlation and incident activity; the link to UEBA |
| Event timeline | all sources newest first; filters for dates, source, severity, identity confidence and user; click an event for its severity reasons, what the engine added (and what was not available), related patterns and the original record reference |
| Correlated incidents | list with severity, confidence, status, sources; detail with how severity was decided, device and users (with UEBA risk level as UEBA stored it), each pattern's rule, score and the reasons for every point, **confirmed versus inferred** facts, what the rule cannot know, the evidence timeline (step, time, source, user and identity confidence, what linked it, late flag, original record), and the decision history |
| Processing failures | sources reporting an error, rows the engine refused (ids and reasons only), skipped decisions |

## API
| Request | Returns |
|---|---|
| `GET /api/central/overview` | health document |
| `GET /api/central/timeline?from&to&endpoint_id&user_id&source_module&min_severity&attribution&limit&cursor` | `{ data, next_cursor }`; default last 24 h, window at most 30 days, limit 1 to 200 |
| `GET /api/central/events/:id` | event, classification reasons, enrichment snapshot, groups, incident ids, UEBA reference |
| `GET /api/central/incidents?status&min_severity&limit&cursor` | `{ data, next_cursor }` |
| `GET /api/central/incidents/:id` | full incident document; 404 if it is not a correlated incident |
| `GET /api/central/failures?limit` | rejections, stage errors |

Bad input is a 400 with a plain message. A database error is a generic 500 that leaks nothing.

## Rules the screens follow
* Identity is always shown with its confidence (confirmed, inferred, device-level, unresolved) and a hover hint. It is never shown as certain
  when it is not, and it does not affect severity.
* Links are described as leads for investigation, not proof.
* Every event shows the table and row of its original record, which stays in the source page.
* No raw file paths or contents are shown: canonical events carry hashes, and the failures list shows row ids and reasons only.

## Wiring (five one-line edits, done by `apply-phase8-wiring.ps1`)
`App.jsx`: import, tab entry, render line. `server/src/index.js`: require and `app.use('/api', centralRouter)`.
All other files are new; no existing page, stylesheet or `lib/api.js` is edited, so changes in the policy and endpoints pages are untouched.

## Limits
* Not tried in a real browser. The screens build, pass lint, and were rendered with a test renderer using real function output, but nobody has clicked them.
* No automatic refresh, export, free-text search or saved filters.
* Overview counts cover 24 hours; the timeline window is limited to 30 days.
* The tab sits in the "More" group of the side menu until `ConsoleShell` groups are edited.
* Correlated incidents are not yet visible on the Incidents page under a link to this screen.
