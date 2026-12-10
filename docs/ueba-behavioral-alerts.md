# UEBA behavioural alerts

UEBA completion, Phase 3. Item 14 of the UEBA-Lite spec. Design context:
[`UEBA_COMPLETION_MASTER_PLAN.md`](UEBA_COMPLETION_MASTER_PLAN.md) §10. Builds
on the user risk score of Phase 2 ([`ueba-risk-scoring.md`](ueba-risk-scoring.md)).

Phase 3 turns qualifying, already-stored UEBA conditions into persistent,
explainable, **person-level** alerts that admins and auditors review. It does
not create incidents and does not put identifying detail into the general
alerts table.

| Piece | Where |
|---|---|
| Configuration | `manager/server/src/lib/ueba/alerts/alertConfig.js` |
| Rules (pure) | `manager/server/src/lib/ueba/alerts/alertRules.js` `evaluateAlertCandidates` |
| Storage and lifecycle | `manager/server/src/lib/ueba/alerts/alertStore.js` |
| One-user orchestration | `manager/server/src/lib/ueba/alerts/index.js` `evaluateUserAlerts` |
| Schema | `manager/supabase/migrations/0053_ueba_behavioural_alerts.sql` |
| Notification rule type | `manager/server/src/routes/notificationSettings.js` (`VALID_ALERT_TYPES`) |

**Status.** Phase 3 provides the engine, the storage and the lifecycle
functions only. Nothing calls `evaluateUserAlerts` on a schedule yet: the job
that runs `scoreUser` and then `evaluateUserAlerts` is Phase 5. The API routes
for listing and triaging alerts are also Phase 5 (§14), and the console view
is Phase 6. Migration 0053 has **not** been applied to the hosted Supabase
project. Nothing here is operational in production.

> **Phase 5 update (2026-12-09).** This engine is now run by the opt-in risk job
> (`UEBA_RISK_JOB_ENABLED`, off by default) in the order score → alerts → escalation, and
> read through the `/api/ueba/...` routes; see [`ueba-risk-pipeline.md`](ueba-risk-pipeline.md).
> Nothing in this engine was changed.

## Why a dedicated table

* `incidents.endpoint_id` is `NOT NULL`. A behavioural alert concerns a
  person across devices, so it is not forced into the incident model, and no
  incident is created for it.
* `public.alerts` is readable by every signed-in role, `read_only` included.
  The notifier sends its `type`, `severity` and `message` verbatim to email
  and webhook channels. UEBA detail (who, which behaviour, which score) must
  stay behind the UEBA read rule.

So the case lives in `ueba_behavioral_alerts`. `public.alerts` only receives a
thin **non-identifying** notification row (the "bridge"), so the Alert Center
bell, realtime and `lib/notifier.js` keep working unchanged.

## Alert rules

All rules use Phase 2's own artefacts; there is no second scoring system:

* **state**: the user's `ueba_user_risk_state` row (current score, band,
  `level_since`);
* **evidence**: `ueba_risk_inputs` at `state.as_of`, the evidence the score
  was computed from. That includes the flagged anomaly rows in the risk
  window, and the persistent episodes that **count** at `as_of` under
  Phase 2's three rules (persistent by then, not closed, own window not
  expired).

| Trigger | Condition | Default severity | Dedupe key |
|---|---|---|---|
| `persistent_anomaly` | an episode in the evidence (see above) | high | `persistent:<episode id>` (once per episode, ever) |
| `extreme_anomaly` | an ANOMALOUS row with `absolute_score ≥ extremeFactor × threshold_anomalous` (inclusive) | medium | `extreme:<anomaly result id>` (once per row, ever) |
| `risk_threshold` | the state is `scored` and its level is ≥ `riskMinLevel` (high or critical) | the level itself | `risk:<level>:<level_since>:<user>` (once per entry into the level) |

`risk_escalation` (master plan §10.2) is added by Phase 4 (migration 0054);
see [`ueba-risk-escalation.md`](ueba-risk-escalation.md).

| Setting | Env variable | Default |
|---|---|---|
| Extreme factor | `UEBA_ALERT_EXTREME_FACTOR` | 2 (1–100) |
| persistent_anomaly severity | `UEBA_ALERT_PERSISTENT_SEVERITY` | high |
| extreme_anomaly severity | `UEBA_ALERT_EXTREME_SEVERITY` | medium |
| Lowest risk level that alerts | `UEBA_ALERT_RISK_MIN_LEVEL` | high (`high` or `critical`) |

Invalid values throw when the configuration is loaded. A configuration passed
in code goes through the same `resolveAlertConfig`: a partial object is
completed with the defaults, and an unknown setting throws. No cooldowns or
time windows exist; deduplication is key-based only (below).

**The database verifies every candidate.** The server proposes a candidate
naming its evidence. `ueba_alert_upsert` re-reads the evidence and derives
the activity, the evidence time, the dedupe key and the risk context from the
stored rows, never from the caller. It refuses (`evidence_not_found`):

* evidence belonging to another user;
* an episode that never became persistent;
* a row that is not ANOMALOUS or is below its own anomalous threshold;
* a `risk_threshold` for a level the user's current state is not at.

### Explanation and evidence

* `title` and `summary` carry codes and numbers only, e.g. `Extreme anomaly:
  clipboard_activity` / "One clipboard_activity observation scored 2.5x its
  anomalous threshold (alert factor 2)." They never contain the person's id
  or any event content.
* Every condition is stored once in `ueba_behavioral_alert_occurrences`. Each
  row holds the evidence references (`persistence_id`, `anomaly_result_id`,
  `risk_score_id`) and a `details` object of numbers and codes (≤ 4 KB), for
  example the score, threshold, ratio and factor of an extreme anomaly, or
  the score, level, `level_since`, `scoring_version` and `config_hash` of a
  risk alert.
* **Risk context at creation.** Every alert copies the user's risk state at
  the moment it was created: `risk_score_id`, `risk_status`, `risk_score`,
  `risk_level`, `risk_as_of`, `scoring_version` and `config_hash`. A later
  re-score or configuration change does not rewrite it.

## Deduplication, grouping and idempotency

1. **Occurrences are unique by dedupe key, forever.** A condition already
   recorded is a no-op (`duplicate`), whatever happened to its alert since,
   including after it was resolved. Re-running an evaluation writes nothing.
2. **Grouping while open.** Alerts are grouped by user + trigger + activity
   (`''` for `risk_threshold`). While an alert of the group is open or
   acknowledged, a **new** condition is added to it as another occurrence:
   * `occurrence_count + 1`, and `first_seen_at` / `last_seen_at` widened;
   * severity becomes the maximum and never drops;
   * it does not open a second alert.

   A partial unique index enforces one open alert per group. Once the alert
   is resolved or dismissed, the next new condition opens a new alert.
3. **Concurrency.** `ueba_alert_upsert` runs in one transaction under a
   per-user advisory lock, as `ueba_risk_store` (0052) and
   `ueba_evaluate_persistence` (0048) do. The unique key and index back it
   up. Concurrent evaluations of the same user create each alert exactly once
   (tested).

## Notification bridge

`ueba_alert_upsert` writes one `public.alerts` row in the same transaction:

* when an alert is **created**: `UEBA: new <severity>-severity behavioral
  alert -- review it in the UEBA console`;
* when a grouped condition **raises** an open alert's severity: `UEBA: a
  behavioral alert was raised to <severity> severity -- review it in the UEBA
  console`.

Grouping without a severity rise, and duplicates, write nothing. The row has
`type = 'ueba_behavioral_alert'` and `incident_id = null`. Its severity maps
low → info, medium → warning, and high or critical → critical. It names no
person, behaviour, score or alert id. The UEBA alert keeps a link to its
latest bridge row (`notification_alert_id`).

The existing notifier sends these rows to every enabled channel with a
`notification_rules` row for `ueba_behavioral_alert`. Admins can create such a
rule through `POST /api/notification-rules`, which now accepts that type. The
Notifications page's type picker (`NotificationsPage.jsx`) does not list it
yet (Phase 6).

## Lifecycle

```
open ──acknowledge──▶ acknowledged
open | acknowledged ──resolve(resolution)──▶ resolved
open | acknowledged ──dismiss──▶ dismissed
resolved | dismissed ──reopen──▶ open     (refused while another alert of the group is open)
```

* `resolve` requires a resolution: `true_positive`, `benign` or
  `false_positive`. `dismiss` records none. Both take an optional note
  (1–2000 characters).
* `reopen` clears the acknowledgement and resolution fields; the audit log
  keeps the history.
* Repeating a change into the state the alert is already in is a no-op (no
  write, no audit row), so a retried request is harmless. Other moves return
  `invalid_transition` without writing.
* A CHECK constraint keeps status, timestamps, actors and resolution
  consistent.

**Audit.** `ueba_alert_transition` writes the `audit_logs` row in the **same
transaction** as the change. The four actions are `ueba.alert_acknowledge`,
`ueba.alert_resolve`, `ueba.alert_dismiss` and `ueba.alert_reopen`, with
`target_type = 'ueba_behavioral_alert'` and `target_id` = the alert id:

* `old_value` / `new_value` hold status, severity, resolution and the note,
  but not the subject's id;
* `actor_id` and `ip_address` come from the caller, and `actor_email` is read
  from `profiles`.

The server must pass the **verified** caller (`req.user.id`, `getClientIp(req)`),
never a value from the request body.

## Access control

| Who | Can |
|---|---|
| `admin`, `super_admin` (MFA, aal2) | read alerts and occurrences; change status (through the server) |
| `auditor` | read alerts and occurrences; cannot change status |
| `read_only` | nothing in the UEBA tables; sees only the non-identifying bridge row in the Alert Center |
| `anon`, `public` | nothing |
| service role (server) | the only writer, through the two functions |

* Row level security is on for both tables, with one SELECT policy each:
  `current_user_role() in ('admin','auditor','super_admin') and
  session_meets_role_requirements()` (the MFA mandate for admins). This is
  the same rule as the other UEBA tables (0050, 0052). A test checks it as a
  signed-in session: `read_only` sees 0 rows, `auditor` sees the row, an
  admin at aal1 sees 0 and at aal2 sees the row.
* `authenticated` cannot insert, update, delete or truncate.
* The functions `ueba_alert_upsert`, `ueba_alert_transition` and their
  helpers `ueba_alert_notify` and `ueba_alert_severity_rank`:
  * are executable by `service_role` only;
  * run with the caller's rights, with no security definer;
  * pin `search_path = public, pg_temp`.
* **Defence in depth.** `ueba_alert_transition` refuses any actor whose
  `profiles.role` is not `admin` or `super_admin` (`actor_not_permitted`).
  The MFA check for the triage action itself belongs to the Phase 5 route
  (`requireRole(['admin','super_admin'])`), because the service role carries
  no user session.
* Single tenant: one Supabase project is one organisation, with no tenant
  column.

## Schema (migration 0053)

`public.ueba_behavioral_alerts`:

| Column | Meaning |
|---|---|
| `user_id` | canonical account (`DOMAIN\user`), 1–128 |
| `trigger_type`, `activity_type` | trigger and grouping activity (`''` for `risk_threshold`) |
| `severity`, `status` | low…critical; open / acknowledged / resolved / dismissed |
| `title` (≤ 200), `summary` (≤ 1000) | codes and numbers only |
| `dedupe_key` (unique) | the condition that opened the alert |
| `first_seen_at`, `last_seen_at`, `occurrence_count` | evidence times and count |
| `risk_score_id`, `risk_status`, `risk_score`, `risk_level`, `risk_as_of`, `scoring_version`, `config_hash` | risk context at creation |
| `persistence_id` | first episode (`persistent_anomaly`) |
| `notification_alert_id` | latest bridge row in `public.alerts` |
| `acknowledged_at/by`, `resolved_at/by`, `resolution`, `resolution_note` | triage |
| `created_at`, `updated_at` | times |

Constraints:
* `ueba_behavioral_alerts_lifecycle_check`: status, timestamps and
  resolution agree;
* `_actor_check`: no actor without a time;
* `_activity_check`: user-level triggers have no activity, behaviour-level
  triggers always have one;
* `_risk_context_check`;
* `_seen_order_check`;
* enumerations and lengths.

Indexes:
* unique `dedupe_key`;
* partial unique `(user_id, trigger_type, activity_type) where status in
  ('open','acknowledged')`;
* `(status, severity, last_seen_at desc)`;
* `(user_id, created_at desc)`.

Foreign keys to evidence, scores, the bridge row and profiles are all
`on delete set null`, so cleaning up history never deletes an alert.

`public.ueba_behavioral_alert_occurrences`: `dedupe_key` (primary key),
`alert_id` (cascade), `trigger_type`, `severity`, `evidence_at`,
`persistence_id` / `anomaly_result_id` / `risk_score_id` (set null),
`details` (≤ 4 KB object), and `effect` (`created`, `severity_raised` or
`grouped`), plus `created_at`. Indexed `(alert_id, evidence_at desc)`.

**Allowed-value restatements.** Each list was read from the live definition,
by applying every migration and querying `pg_constraint`, and is restated in
full plus the new values only:

| Constraint | Previous (source) | Added |
|---|---|---|
| `alerts_type_check` | 5 values (0019) | `ueba_behavioral_alert` |
| `notification_rules_alert_type_check` | 3 values (0017) | `ueba_behavioral_alert` |
| `audit_logs_action_check` | 14 values (0046) | `ueba.alert_acknowledge`, `ueba.alert_resolve`, `ueba.alert_dismiss`, `ueba.alert_reopen` |

`notification_rules` still does not accept `uninstall_token_generated` and
`tamper_attempt`, which it has never accepted (master plan R12). Changing that
is a separate behaviour change, deliberately left out. Tests insert every
previous value and every new one, and compare the live lists exactly. The
incident constraints are unchanged.

**Rollback.** Drop the four functions and the two tables, restate the three
constraints from 0019, 0017 and 0046, and remove the
`'ueba_behavioral_alert'` entry from `VALID_ALERT_TYPES`. First delete any
`alerts`, `notification_rules` and `audit_logs` rows that use the new values,
or the restated constraints will refuse them. This is the only data-dependent
step.

## Using it

```js
const { scoreUser, evaluateUserAlerts, transitionBehavioralAlert, loadAlertConfigFromEnv } = require('./lib/ueba');
const config = loadAlertConfigFromEnv();                         // throws on invalid env
await scoreUser(supabase, userId, {});                           // Phase 2
const r = await evaluateUserAlerts(supabase, userId, { config }); // Phase 3
// r: { ok, evaluated, as_of, candidates, created, grouped, severity_raised,
//      duplicate, notified, failed, failures, alert_ids }
//    | { ok: true, evaluated: false, reason: 'no_risk_state' }
//    | { ok: false, stage: 'state'|'inputs', reason, error }

// Phase 5 route, after requireRole(['admin','super_admin']):
await transitionBehavioralAlert(supabase, alertId, {
  action: 'resolve', resolution: 'true_positive', note,
  actor: { id: req.user.id, ip: getClientIp(req) },
});
// -> { ok: true, changed, alert } | { ok: false, reason: 'not_found' | 'invalid_transition'
//    | 'group_already_open' | 'actor_not_permitted' | 'invalid_request' | 'db_error' }
```

Neither function throws for data or database conditions; both throw
`TypeError` for programmer errors, before any database access. Callers log
codes and counts only, never user ids.

## Limitations and open decisions

* **Not scheduled; no API or UI yet.** These are Phases 5 and 6. Until the
  job exists, alerts are only as current as the last call to
  `evaluateUserAlerts`.
* **Inactive users** keep their last risk state (Phase 2 limitation N5), so a
  `risk_threshold` alert can be raised from a stale state if an evaluation
  is run for an inactive user. Each alert records `risk_as_of`.
* **Late evaluation can miss a persistent episode.** Only episodes that still
  count at the state's `as_of` are considered. One that became persistent and
  expired between two evaluations raises no `persistent_anomaly` alert, but
  its anomalies still counted in the risk score while it was active.
* **Extreme anomalies** are considered only within the risk window (14 days)
  and within the evidence-row cap (`maxEvidenceRows`, newest first).
* **No severity rise notification from grouped duplicates.** Only a NEW
  condition that raises severity notifies again.
* **Notifications page.** The type picker does not offer
  `ueba_behavioral_alert` yet (Phase 6); the API accepts it.
* **Restate pattern.** Re-running 0017, 0019 or 0046 by hand after rows
  with the new values exist would fail. Migrations run once in order, so this
  only matters for manual repair.
* **Incident creation** from a behavioural alert remains an owner decision
  (master plan R4). It is not implemented.

## Tests

| File | Covers |
|---|---|
| `test/uebaAlertConfig.test.js` | defaults, validation (each invalid value throws), boundaries, environment |
| `test/uebaAlertRules.test.js` | each trigger qualifying and not; inclusive extreme factor; risk minimum level; duplicates within input; no identity in titles, summaries or details; seeded property test (order independence, extreme rule exact) |
| `test/uebaAlertSchema.test.js` | 0053 idempotency (also with rows present); every previous and new allowed value; live lists exact; incident constraints unchanged; lifecycle, activity and risk-context constraints; one open alert per group; indexes; RLS (read_only none, auditor reads, admin needs aal2, no signed-in writes); function grants, no security definer, pinned `search_path` |
| `test/uebaAlertStore.test.js` | end to end on PGlite with the real persistence function and Phase 2 `scoreUser`: creation per trigger with risk context; non-identifying bridge rows and severity mapping; no incident created; expired episode raises nothing; rerun, concurrent and resolved-then-rerun idempotency; grouping, separate groups, new alert after closure, severity rise and no lowering; database verification of evidence; programmer errors before database access; failures reported; full lifecycle with audit rows; actor refusal; reopen refused while the group is open |
| `test/uebaAlertNotificationRoute.test.js` | `POST /api/notification-rules`: every previous type plus `ueba_behavioral_alert` accepted, others still rejected, admin + MFA guard unchanged |
| `test/uebaIntegration.test.js` (changed) | 0053 added to the pinned UEBA migration list and the hosted-upgrade simulation |
| `test/helpers/uebaPersistenceDb.js` (changed) | the supabase-js test stand-in now passes the SQLSTATE `code` on rpc errors, as supabase-js does |
