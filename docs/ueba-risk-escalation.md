# UEBA behavioural risk escalation

UEBA completion, Phase 4. Item 15 of the UEBA-Lite spec. Design context:
[`UEBA_COMPLETION_MASTER_PLAN.md`](UEBA_COMPLETION_MASTER_PLAN.md) §11. Builds
on the user risk score of Phase 2 ([`ueba-risk-scoring.md`](ueba-risk-scoring.md))
and the behavioural alerts of Phase 3 ([`ueba-behavioral-alerts.md`](ueba-behavioral-alerts.md)).

Phase 4 records, in an append-only and verified history, when a person's
behavioural risk needs a higher level of attention. Where it is needed, it
raises a `risk_escalation` behavioural alert through the Phase 3 alert
machinery. There is no second scoring engine. Nothing in Phase 2's formula
was changed. Escalation does not create incidents.

| Piece | Where |
|---|---|
| Policy | `manager/server/src/lib/ueba/escalation/escalationPolicy.js` |
| Rules (pure) | `manager/server/src/lib/ueba/escalation/escalationRules.js` `evaluateEscalationCandidates` |
| Storage | `manager/server/src/lib/ueba/escalation/escalationStore.js` |
| One-user orchestration | `manager/server/src/lib/ueba/escalation/index.js` `evaluateUserEscalations` |
| Schema | `manager/supabase/migrations/0054_ueba_risk_escalation.sql` |

**Status.** Phase 4 provides the engine, the storage and the alert link
only. Nothing calls `evaluateUserEscalations` on a schedule yet. The job is
Phase 5, and it runs `scoreUser`, then `evaluateUserAlerts`, then
`evaluateUserEscalations`. The escalation read API is also Phase 5
(`GET /ueba/escalations`), and the console view is Phase 6. Migration 0054
has **not** been applied to the hosted Supabase project. Nothing here is
operational in production.

> **Phase 5 update (2026-12-09).** This engine is now run by the opt-in risk job
> (`UEBA_RISK_JOB_ENABLED`, off by default) in the order score → alerts → escalation, and
> read through the `/api/ueba/...` routes; see [`ueba-risk-pipeline.md`](ueba-risk-pipeline.md).
> Nothing in this engine was changed.

## What escalation is

Escalation is attached to the **person** and records a **transition**
between two of that person's stored risk snapshots:

* **to**: a `ueba_user_risk_scores` row. Normally this is the user's current
  snapshot; a back-fill names an older one with `scoreId`.
* **from**: the user's latest snapshot under the **same `config_hash`** with
  an earlier `as_of`, or none (a first score).

The master plan names the `{previous, current}` pair returned by
`ueba_risk_store` as the input. That pair exists only during the call. If a
run stopped between storing a score and escalating, the transition would be
lost. Instead, escalation is derived from stored history, and the database
function finds the predecessor itself. So the result is the same however
often, and however late, it is evaluated.

The escalation levels are the Phase 2 risk bands: low < medium < high <
critical. A transition is an escalation when the policy below says so. A fall
in level is recorded as a de-escalation, which is history only.

## Triggers and policy

| Trigger | Condition | Escalation key |
|---|---|---|
| `level_increase` | `to` is scored, rank(to) > rank(from) and to ≥ `minEscalationLevel`. A first score, or a `from` with insufficient data, counts as rank 0 *(owner decision)* | `level:<to_level>:<to snapshot id>` |
| `score_jump` | `to.score − from.score ≥ jumpPoints` **and** `to.as_of − from.as_of ≤ jumpDays` (both inclusive), against the previous snapshot only *(owner decision)* | `jump:<from id>:<to id>` |
| `sustained_critical` | `to` is the user's **current** snapshot, critical, and `to.as_of − level_since ≥ sustainedDays` (inclusive, **evidence time**) | `sustained:<level_since>:<user>`, so once per critical period |
| `de_escalation` | both scored and rank(to) < rank(from) | `deesc:<to_level>:<to snapshot id>` |

A transition into `insufficient_data` is neither an escalation nor a
de-escalation: it has no level.

The policy comes from master plan §11 with its defaults. It is set through
the environment as one JSON object, `UEBA_RISK_ESCALATION_POLICY`, which may
contain any subset of the settings:

| Setting | Meaning | Default | Allowed |
|---|---|---|---|
| `minEscalationLevel` | lowest level a `level_increase` escalates at | `medium` | `medium`, `high`, `critical` |
| `jumpPoints` | minimum rise for `score_jump` | 20 | integer 1–100 |
| `jumpDays` | the previous snapshot may be at most this much older | 3 | > 0 and ≤ 90 days |
| `sustainedDays` | days of evidence at critical for `sustained_critical` | 3 | > 0 and ≤ 90 days |
| `cooldownHours` | per user per trigger, see below | 24 | 0 (off) to 720 |

* **Invalid input:** invalid JSON, an unknown setting or a value out of
  range throws when the policy is loaded. It is never silently replaced by a
  default.
* **Limits:** the upper limits are sanity bounds. 90 days is the longest risk
  window, and 720 h is 30 days.
* **Recorded on every row:** the policy version (1), its hash (sha256 of the
  version and every setting) and the settings themselves. The database
  function checks the same bounds.
* **Changing the policy:** a change applies to escalations evaluated from
  then on and never rewrites recorded rows.

## What happens to the alert

The database decides this per escalation, under the per-user lock, and stores
the result in `alert_effect`:

| `alert_effect` | When | Alert and notification |
|---|---|---|
| `none` | `de_escalation` | none. The open escalation alert is left exactly as it is, for an analyst to resolve |
| `covered` | a `level_increase` or `score_jump` whose transition **enters** a level Phase 3's `risk_threshold` rule already alerts on (≥ `riskMinLevel`, default high) *(owner decision)* | none from escalation. `alert_id` links the `risk_threshold` alert if it exists when the escalation is recorded |
| `suppressed` | an alerting escalation (`created` / `grouped` / `severity_raised`) of the same user and trigger lies within `cooldownHours` of this one, measured between the snapshots' `as_of` (evidence time) *(owner decision)* | none. The row is still recorded |
| `created` / `grouped` / `severity_raised` | otherwise | the `ueba_alert_upsert` outcome for the user's `risk_escalation` alert |

**Why `covered`.** The owner decided on one notification per event. A medium →
high rise already raises a Phase 3 `risk_threshold` alert. A second
`risk_escalation` alert for the same transition would duplicate it, including
a `score_jump` that is the same level entry. What still alerts:

* rises into `medium` (below Phase 3's minimum);
* score jumps that do not enter a Phase 3 level;
* `sustained_critical`.

**The risk_escalation alert** is a Phase 3 behavioural alert and has every
Phase 3 property:

* **Grouping:** one open (or acknowledged) alert per user, with activity `''`.
  Further escalations group into it as occurrences, and its severity only
  rises.
* **Severity:** the escalation's `to_level`, or critical for
  `sustained_critical` *(owner decision)*. A `score_jump` that ends in low is
  a low alert.
* **Deduplication:** the occurrence key is `escalation:<escalation id>`, so
  each escalation is counted once.
* **Notification:** a non-identifying bridge row in `public.alerts` (type
  `ueba_behavioral_alert`) is written when the alert is created and when its
  severity rises. It is written in the same transaction, and grouping without
  a rise writes nothing.
* **Lifecycle:** acknowledge, resolve, dismiss and reopen through
  `ueba_alert_transition`, with an audit row and an admin/super_admin actor.
  After a resolve or dismiss, the next alerting escalation opens a new alert.
  A reopen is refused while another escalation alert of the user is open.

**Multiple qualifying triggers at once.** A transition can raise several
triggers, for example `level_increase`, `score_jump` and `sustained_critical`.
Each is recorded separately, in a fixed order. The alerting ones go into the
single open escalation alert: one notification on creation, and another only
if a later one raises the severity.

**No lowering.** An escalation never lowers an alert's severity. A
de-escalation never changes an alert. History rows are never rewritten.

## Duplicates and concurrency

1. **Unique keys:** `escalation_key` is UNIQUE. Re-evaluating the same
   transition returns `duplicate` and writes nothing, whatever the wall clock
   says.
2. **One transaction per escalation:** `ueba_escalation_record` takes the
   same per-user advisory lock as `ueba_alert_upsert` and
   `ueba_alert_transition`. Inside that lock it:
   * re-reads both snapshots and derives the predecessor itself;
   * re-checks the condition against the stored values and the stated
     policy;
   * writes the history row and the alert in the same transaction.

   Concurrent evaluations record each escalation once (tested).
3. **Stale candidates:** the server sends the predecessor it evaluated
   against. If another snapshot was stored in between, the candidate is
   stale and refused (`not_qualifying`). The next evaluation sees the new
   history.
4. **Rollback:** any failure rolls back the whole escalation, including the
   history row, the alert, the occurrence and the notification. A retry is
   always safe (tested by making the notification insert fail).

## Stale scores

Every time used for escalation is **evidence time**, the snapshots' `as_of`.
Wall-clock time is used only to stamp `created_at`.

* **No new evidence:** a user who stops being observed keeps the same
  current snapshot (the Phase 2 limitation for inactive users).
  Re-evaluating them only produces duplicates.
* **Sustained critical:** such a user never accumulates "sustained critical"
  days, because `as_of` does not move.
* **Cooldown:** the cooldown is measured between `as_of` values, so it does
  not depend on when the job runs.

The decay of an inactive user's score is Phase 5. Once it exists, a decayed
snapshot is an ordinary new snapshot, and a fall in level is recorded as a
de-escalation.

## Audit trail

* **Escalations:** `ueba_risk_escalations` is the audit trail of automated
  decisions. It is append-only: a trigger refuses DELETE and every UPDATE
  except two:
  * finalising the alert link of a row inserted `pending` in the same
    transaction;
  * clearing a reference when the referenced score or alert is deleted.

  A deferred constraint trigger makes it impossible to commit a row still
  `pending`.
* **What each row records:** what was decided and why: the trigger, both
  snapshots (ids and copied values), the delta, the start of the critical
  period, the scoring version and configuration hash, the policy, a summary
  of codes and numbers, the alert effect and the alert. `source` is
  `'system'`. There is no manual escalation in this phase.
* **Operator actions:** acknowledge, resolve, dismiss and reopen on the
  resulting alert are written to `audit_logs` by `ueba_alert_transition`
  (Phase 3). They record the actor, their email from `profiles`, the IP
  address and the old and new values. No new audit action was needed.
* **TRUNCATE:** not a client privilege. It stays available to the database
  owner for maintenance, for example a future retention policy (Phase 8).

## Access control

| Who | Can |
|---|---|
| `admin`, `super_admin` (MFA, aal2) | read escalations; triage the resulting alert (through the server) |
| `auditor` | read escalations and alerts; cannot change anything |
| `read_only` | nothing in the UEBA tables; sees only the non-identifying bridge row |
| `anon`, `public` | nothing |
| service role (server) | the only writer, through `ueba_escalation_record` |

* **Row level security:** on for `ueba_risk_escalations`, with one SELECT
  policy: `current_user_role() in ('admin','auditor','super_admin') and
  session_meets_role_requirements()`. This is the same rule as every other
  UEBA table. It is tested as a signed-in session:
  * `read_only` sees nothing;
  * `auditor` reads;
  * `admin` and `super_admin` read nothing at aal1 and read at aal2.
* **Write privileges:** `authenticated` cannot insert, update, delete or
  truncate, and cannot execute the functions.
* **Functions:** `ueba_escalation_record` and `ueba_alert_upsert`:
  * are executable by `service_role` only;
  * run with the caller's rights (no security definer);
  * pin `search_path = public, pg_temp`.

  The two trigger functions are not executable by any client role.
* **Single tenant:** no tenant column.

## Schema (migration 0054)

`public.ueba_risk_escalations`:

| Column | Meaning |
|---|---|
| `user_id`, `trigger_type`, `escalation_key` (unique), `severity` | the decision (severity null for de-escalation) |
| `from_score_id`, `from_status`, `from_level`, `from_score`, `from_as_of` | the predecessor (all null for a first score) |
| `to_score_id`, `to_status`, `to_level`, `to_score`, `to_as_of` | the snapshot escalated on |
| `delta`, `level_since` | score change; start of the critical period |
| `scoring_version`, `config_hash` | how the scores were calculated |
| `policy_version`, `policy_hash`, `policy`, `risk_alert_min_level` | the policy and Phase 3 coverage the decision was made under |
| `summary` (≤ 1000), `details` (≤ 4 KB) | codes and numbers only |
| `alert_id`, `alert_effect` | the alert outcome (above) |
| `source` (`system`), `created_at` | who and when |

**Constraints:**
* trigger, effect and severity agree (de-escalation ⇔ `none` ⇔ no
  severity);
* the shape of each trigger;
* `from_as_of < to_as_of`;
* `delta` = `to_score − from_score`;
* a scored `to` has a score and a level;
* enumerations and lengths.

**Indexes:** unique key; `(user_id, created_at desc)`; `(created_at desc)`;
`(user_id, trigger_type, to_as_of)` for the cooldown.

**Foreign keys:** to the snapshots and the alert, all `on delete set null`.

**Phase 3 objects changed additively:**

* the trigger lists of `ueba_behavioral_alerts` and
  `ueba_behavioral_alert_occurrences`. Each was read from its live definition
  (3 values) and restated in full, with only `risk_escalation` added;
* `ueba_behavioral_alerts_activity_check`: `risk_escalation` is a user-level
  trigger, like `risk_threshold`;
* `ueba_behavioral_alert_occurrences.escalation_id`: new nullable foreign key
  to the escalation;
* `ueba_alert_upsert`: redefined with **one new branch** for
  `risk_escalation`. The other branches are unchanged; a diff against 0053
  shows only the new declarations, the branch, and the occurrence's
  `escalation_id` / `risk_score_id`.
  * The branch accepts only an escalation that is still `pending`, meaning
    one being recorded in the same transaction. A committed escalation never
    is, so the branch cannot be called directly to fabricate an escalation
    alert (tested).

**Values not changed:** no value was added to `alerts`, `notification_rules`
or `audit_logs`, and tests compare their live lists with 0053's exactly.
Incident tables are not touched.

**Rollback:**
1. Drop `ueba_escalation_record` and the two trigger functions.
2. Re-run 0053's definition of `ueba_alert_upsert`.
3. Drop `ueba_behavioral_alert_occurrences.escalation_id` and the
   `ueba_risk_escalations` table.
4. Restate the two trigger checks and the activity check from 0053.

Rows with `trigger_type = 'risk_escalation'` must be deleted first, or the
restated checks refuse them. This is the only data-dependent step.

## Using it

```js
const { scoreUser, evaluateUserAlerts, evaluateUserEscalations,
        loadAlertConfigFromEnv, loadEscalationPolicyFromEnv } = require('./lib/ueba');
const alertConfig = loadAlertConfigFromEnv();        // throws on invalid env
const policy = loadEscalationPolicyFromEnv();        // throws on invalid env
await scoreUser(supabase, userId, {});                                  // Phase 2
await evaluateUserAlerts(supabase, userId, { config: alertConfig });    // Phase 3 (first, so `covered` can link)
const r = await evaluateUserEscalations(supabase, userId, { policy, alertConfig }); // Phase 4
// r: { ok, evaluated, to_score_id, as_of, candidates, recorded, duplicate,
//      created, grouped, severity_raised, covered, suppressed, none,
//      notified, failed, failures, escalation_ids, alert_ids }
//    | { ok: true, evaluated: false, reason: 'no_risk_state' | 'score_not_found' }
//    | { ok: false, stage: 'state' | 'snapshot', reason, error }
```

* **Shared configuration:** pass the **same** `alertConfig` that Phase 3
  uses. Its `riskMinLevel` decides what is `covered`.
* **Back-fill:** pass `scoreId` once per stored snapshot, oldest first.
* **Errors:** nothing throws for data or database conditions. Programmer
  errors (an invalid policy or config, a bad `scoreId`) throw `TypeError`
  before any database access. Callers log codes and counts only, never user
  ids.

## Limitations

* **Not scheduled; no API or UI yet** (Phases 5 and 6). Escalations are only
  as current as the last call to `evaluateUserEscalations`.
* **One transition per call.** Each call evaluates one snapshot against its
  predecessor. If several snapshots were stored without escalating in
  between, intermediate transitions are evaluated only by calling once per
  snapshot (`scoreId`), which the Phase 5 back-fill does.
* **Configuration change.** History is compared only within one
  `config_hash`, so the first snapshot under a new risk configuration has no
  predecessor and counts as a first score. Run one risk configuration at a
  time (as the Phase 2 doc already says).
* **The `covered` link is best effort.** `alert_id` is set only if the
  `risk_threshold` alert already exists when the escalation is recorded, so
  run Phase 3 first. Without it the escalation is still recorded as
  `covered`.
* **Cooldown is order dependent in a back-fill.** It looks for alerting
  escalations within `cooldownHours` on **either** side in evidence time, so
  no two escalation alerts of one trigger are closer than the cooldown.
  Which of two close escalations alerts depends on which is evaluated first.
* **Re-derived snapshots.** If late evidence re-derives a snapshot in place
  (Phase 2 `revision`), escalations already recorded for it keep the values
  they were decided on. A changed level is a new key and is evaluated
  normally.
* **Policy hash.** The hash is computed by the server. The database checks
  its format and the bounds of every setting, but does not recompute it.
* **Incident creation** from UEBA alerts or escalations remains deferred
  (master plan R4).

## Tests

| File | Covers |
|---|---|
| `test/uebaEscalationPolicy.test.js` | defaults from §11, every invalid value throws, valid boundaries, hash stability, database record, environment JSON |
| `test/uebaEscalationRules.test.js` | each trigger qualifying and not; band, jump, days and sustained boundaries (inclusive, ±1 ms); first score; from/to insufficient data; stale state; simultaneous triggers in fixed order; determinism; no identity in text; programmer errors |
| `test/uebaEscalationSchema.test.js` | 0054 order and idempotency (with rows); trigger lists exact with every previous value; activity rule; shared lists unchanged; constraints; append-only guard (no update, no delete, link not movable, FK clearing allowed, pending not committable); indexes; RLS as a signed-in session (read_only, auditor, admin and super_admin at aal1 and aal2); no client writes or function execution; no security definer; pinned `search_path` |
| `test/uebaEscalationStore.test.js` | end to end with the real `ueba_risk_store`, Phase 3 alerts and lifecycle: first escalation with full context; reruns and wall-clock independence; concurrency; `covered` with and without a link; severity rise; simultaneous triggers (one notification); score-jump boundaries; cooldown (inside, exactly 24 h, off, per trigger); sustained critical once per period; stale state; de-escalation leaves the alert untouched; acknowledge/resolve/dismiss/reopen with audit; refused actors; history never rewritten; database verification; stale candidate; direct fabrication refused; rollback; malformed policy; back-fill with `scoreId`; configuration change; no incidents; listing |
| `test/uebaAlertSchema.test.js` (changed) | 0053 is still checked to follow 0052 directly, no longer to be the last file; the "unknown trigger is refused" check uses an unknown value instead of `risk_escalation`, which 0054 now allows |
| `test/uebaIntegration.test.js` (changed) | 0054 added to the pinned UEBA migration list and the hosted-upgrade simulation |
| `test/helpers/uebaEscalationFixtures.js` (new) | hand-built snapshots stored through the real `ueba_risk_store` |
