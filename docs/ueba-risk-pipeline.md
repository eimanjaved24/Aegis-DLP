# UEBA risk pipeline: orchestration and API

UEBA completion, Phase 5. This connects the three existing engines into one
scheduled backend workflow and exposes them through the manager API. Design
context: [`UEBA_COMPLETION_MASTER_PLAN.md`](UEBA_COMPLETION_MASTER_PLAN.md)
§14–§15. The engines are unchanged:

* [`ueba-risk-scoring.md`](ueba-risk-scoring.md) (Phase 2);
* [`ueba-behavioral-alerts.md`](ueba-behavioral-alerts.md) (Phase 3);
* [`ueba-risk-escalation.md`](ueba-risk-escalation.md) (Phase 4).

| Piece | Where |
|---|---|
| One-user orchestration | `manager/server/src/lib/ueba/pipeline/userPipeline.js` `runUserRiskPipeline` |
| Back-fill | `manager/server/src/lib/ueba/pipeline/backfill.js` `backfillUserRisk`, CLI `manager/server/scripts/ueba-risk-backfill.js` |
| Job bookkeeping | `manager/server/src/lib/ueba/pipeline/progress.js` |
| Scheduled job | `manager/server/src/lib/ueba/risk/scheduler.js` `startUebaRiskJob` (started from `src/index.js`) |
| API read model | `manager/server/src/lib/ueba/api/readModel.js` |
| Routes | `manager/server/src/routes/uebaRisk.js`, `manager/server/src/routes/uebaAlerts.js` |
| Schema | `manager/supabase/migrations/0055_ueba_risk_pipeline.sql` |

**Status:** the job is off by default (`UEBA_RISK_JOB_ENABLED=false`).
Migrations 0052–0055 have **not** been applied to the hosted Supabase project,
which was not accessed. No dashboard exists yet (Phase 6).

## Execution order

For one user, `runUserRiskPipeline` runs these stages in a fixed order. Each
stage runs only if the one before it succeeded.

| # | Stage | Engine | Notes |
|---|---|---|---|
| 0 | recover | Phase 3, then Phase 4 | Only if the current snapshot was never carried through every stage (see below) |
| 1 | score | Phase 2 `scoreUser` | Latest observation, or `asOf` in a back-fill. Stores the snapshot with its `as_of`, `config_hash` and `scoring_version` |
| 2 | alerts | Phase 3 `evaluateUserAlerts` | Only when the stored snapshot **is** the user's current state |
| 3 | escalation | Phase 4 `evaluateUserEscalations` with `scoreId` = the snapshot just stored | Exactly the snapshot scored, even if another writer has moved the state since |

Alerts run before escalation. That way an escalation which a Phase 3
`risk_threshold` alert already covers can link to that alert
(`alert_effect = covered`, `alert_id` set). A test runs the reverse order and
shows that the link is then lost.

Stage 2 is skipped for an older snapshot because Phase 3 evaluates the user's
**current** state by design, and Phase 2 never moves the state backwards. A
historical snapshot therefore cannot be alert-evaluated without changing
Phase 3, so the pipeline reports `alerts: { skipped: 'historical_snapshot' }`
instead of forcing it.

## Retry, recovery and concurrency

**Idempotency.** Every engine write is keyed and serialised per user in the
database:

* `ueba_risk_store`: `(user, as_of, config_hash)` plus the evidence hash;
* alert occurrences: their dedupe keys;
* `ueba_escalation_record`: escalation keys, the cooldown, and refusal of a
  stale candidate.

So repeating any stage after any failure writes nothing twice: no duplicate
score, alert, occurrence, escalation or notification. Tests cover reruns,
four concurrent pipelines for one user, and two job instances at once.

**Partial failure.** A failing stage returns
`{ ok: false, stage, reason }` and later stages do not run:

* a failed alert stage means no escalation without its alerts;
* a failed escalation rolls back entirely, including its alert and
  notification (Phase 4).

The job does not advance that user's progress, so the user is retried on the
next run.

**Interrupted runs (migration 0055).** The original schema cannot detect a run
that stopped after storing a score but before escalating. The state row
already looks current, and once a newer day is scored that transition would
never be evaluated.

`ueba_risk_pipeline_progress` therefore records, per user, the snapshot and
revision the pipeline last carried through **all** stages. Before scoring, the
pipeline checks that record. If the current snapshot (or its revision) was not
completed, stage 0 first evaluates alerts and escalation for **that**
snapshot, and only then scores the new one. A test interrupts day 4, adds
day 5, and gets exactly the history of an uninterrupted run.

**Concurrency.**

* **Two job instances:** the database lease (0051, job `ueba_risk_scoring`)
  lets only one job run anywhere. A held lease is a logged skip.
* **The same user in this process:** runs are queued one after another. The
  job and the back-fill share the queue, and different users never wait for
  each other.
* **Across processes:** the engines' per-user advisory locks apply. There is
  no global lock.

**Isolation.** One user's failure, or an exception thrown for one user, is
counted under its `stage:reason` code. The other users are still processed.

## The scheduled job

The job follows the conventions of the daily detection job: opt-in, `unref`
timers, bounded batches, lease renewal between batches, back-off (×2 up to ×8)
while whole runs fail, and graceful stop on SIGTERM/SIGINT (wired in
`src/index.js` next to the detection job). It is a **separate** job, as
master plan §15 proposed, so the verified detection job's timing and failure
semantics are unchanged.

**One run:**

1. Take the lease.
2. Call `ueba_risk_pipeline_candidates`, which returns the next batch of
   users that need a run.
3. Run the pipeline for each user.
4. Mark each completed user's progress with the evidence watermark.
5. Renew the lease, take the next batch, and release the lease at the end.

**A user is a candidate when any of these holds:**

* the user has no progress row yet;
* an anomaly result was **created**, or an episode **updated**, after the
  user's watermark;
* the current state points at a snapshot or revision that was not completed;
* the current state was scored under another risk configuration than the
  active one, so a configuration change re-scores every user once.

**The watermark** is database time. It is read before evaluation and lowered
by 300 s, so rows whose transaction began before the scan but committed after
it are not missed. Re-processing inside that margin is idempotent; a test
checks it changes nothing. The scan walks users in `user_id` order with a
loose index scan, at most 2000 users per call, and is resumable.

| Variable | Default | Source |
|---|---|---|
| `UEBA_RISK_JOB_ENABLED` | `false` | master plan §15 |
| `UEBA_RISK_INTERVAL_SECONDS` | 3600 (60–86400) | master plan §15 |
| `UEBA_RISK_USER_BATCH` | 25 (1–500) | named in §15; default as the detection job |
| `UEBA_RISK_INITIAL_DELAY_SECONDS` | 45 (0–3600) | as the detection job |
| `UEBA_RISK_MAX_BATCHES` | 4 (1–100) | as the detection job |
| `UEBA_RISK_LOCK_TTL_SECONDS` | 900 (60–86400) | as the detection job |
| `UEBA_RISK_STOP_TIMEOUT_SECONDS` | 30 (1–600) | as the detection job |

**Engine settings.** The job also reads every engine setting:

* `UEBA_RISK_*` scoring settings (Phase 2);
* `UEBA_ALERT_*` (Phase 3);
* `UEBA_RISK_ESCALATION_POLICY` (Phase 4).

Any invalid value, or an invalid job setting, keeps the job from starting. It
logs `not_started` with the reason and never crashes the manager.

**Warnings at start** (the job still starts):

* `detection_job_disabled`: no new anomaly results are produced, so scores
  never change;
* `persistence_sweeper_disabled`: scores are unaffected, but episode status
  changes only when the activity is observed again.

**Logs** are JSON lines (`[ueba-risk-job] {...}`) with codes and counts only,
never user ids. A test checks this.

**No decay pass.** Master plan §15 mentioned re-scoring non-low users "so
decay is applied". Per the owner's Phase 5 brief, no decay policy was
invented: an inactive user keeps their last score and `as_of`, as Phase 2
documents. A test checks that a later run neither changes the state nor
records anything.

## Back-fill

```
node scripts/ueba-risk-backfill.js --user 'acme\alice' --from 2026-11-01T00:00:00Z [--to ...] [--json]
node scripts/ueba-risk-backfill.js --all --from 2026-11-01T00:00:00Z --to 2026-12-01T00:00:00Z
```

**Order.** For each user, the back-fill lists the distinct observation
instants in the range (the end of each scored local day, i.e. exactly the
`as_of` values a daily run uses). It works through them **oldest first**, and
runs the whole pipeline for one instant before moving to the next:

1. score at that `as_of`;
2. alerts, if that snapshot became current;
3. escalation for that snapshot.

So every escalation compares against the snapshot immediately before it, and
the alerts exist before that instant's escalation looks for them. Scoring
everything first and escalating afterwards would break both.

* **Unscored history:** a test checks that back-filling it gives exactly the
  history of daily runs.
* **History older than the current state:** it gets snapshots and Phase 4
  evaluation, but no alert evaluation (see "Execution order"). The state never
  moves back.

**Failures and reruns.**

* **Failure:** it stops at the first failing instant of a user (reported as
  `stopped_at`) and goes on with the next user.
* **Rerun:** a rerun resumes and produces the clean result. It repeats
  nothing.
* **Paging:** it pages through more than 100 instants on its own. The range
  is at most 366 days.

**Lease and limits.**

* It takes the job's lease, so it never runs alongside the job or another
  back-fill. If the lease is held it exits with code 2.
* It never asks for an instant in the future.
* Output carries counts and codes only.

**Notifications.** Alerts raised while back-filling notify like any other
alert, through the Phase 3 bridge.

## API

All routes are under `/api`. Every route requires a Supabase bearer token
(`requireAuth`) and the caller's role from `profiles` (`requireRole`), which
also enforces the **MFA mandate**: `admin` and `super_admin` need an `aal2`
session for every route, read or write.

| Method & path | Purpose | Roles |
|---|---|---|
| `GET /ueba/risk/overview?trend_days=` | users per level, scored / insufficient / stale-configuration counts, open alerts by severity, active episodes, daily high+critical trend (≤ 90 days) | admin, auditor, super_admin |
| `GET /ueba/risk/users?level=&min_score=&limit=&cursor=` | leaderboard, score desc then `user_id` | same |
| `GET /ueba/risk/users/:userId` | current state + latest snapshot with its explanation (`components`) | same |
| `GET /ueba/risk/users/:userId/history?from=&to=&limit=&cursor=` | snapshots, newest first (default 30 days, ≤ 366) | same |
| `GET /ueba/risk/config` | effective scoring config + hash, alert config, escalation policy + hash | same |
| `GET /ueba/anomalies?user_id=&level=&family=&from=&to=&limit=&cursor=` | SUSPICIOUS / ANOMALOUS rows (default 7 days, ≤ 90) | same |
| `GET /ueba/persistent-anomalies?status=&user_id=&limit=&cursor=` | episodes, newest first | same |
| `GET /ueba/escalations?user_id=&trigger=&from=&to=&limit=&cursor=` | escalation history by `created_at` (the evaluation time; default 30 days, ≤ 366) | same |
| `GET /ueba/users/:userId/summary` | state + snapshot, open alerts, active episodes, newest 20 escalations, baseline module status | same |
| `GET /ueba/alerts?status=&severity=&trigger=&user_id=&limit=&cursor=` | behavioural alerts, newest first | same |
| `GET /ueba/alerts/:id` | alert + occurrences (evidence references, ≤ 100) | same |
| `POST /ueba/alerts/:id/acknowledge` | open → acknowledged | admin, super_admin |
| `POST /ueba/alerts/:id/resolve` `{ resolution, note? }` | → resolved (`true_positive`, `benign`, `false_positive`) | admin, super_admin |
| `POST /ueba/alerts/:id/dismiss` `{ note? }` | → dismissed | admin, super_admin |
| `POST /ueba/alerts/:id/reopen` `{ note? }` | → open | admin, super_admin |

**Who gets what.**

* `read_only`, and accounts without a profile, get **403** on every route.
* `auditor` reads everything and gets 403 on every change.
* There is no `analyst` role.

**Lists.** Every list responds `{ data, limit, next_cursor }`:

* `limit` is 1–500, default 100;
* `next_cursor` is an opaque keyset token: pass it back as `cursor`, and it
  is `null` on the last page;
* the order is stable: `(time desc, id desc)`, or `(score desc, user_id)`
  for the leaderboard;
* the cursor carries the database timestamp **verbatim** (microseconds).
  Through a JS `Date` it would be truncated to milliseconds, and rows inside
  the same millisecond would be skipped. A test reproduces exactly that
  failure.

**Validation.** All of these are validated:

* user ids, canonicalised as stored (`ACME\Alice` → `acme\alice`, at most 128
  characters);
* uuids;
* enumerations (comma-separated or repeated);
* ISO times, windows, limits and cursors;
* the body of a change: only the fields that action accepts.

Invalid input is a 400 with a message, never a stack trace. A missing user or
alert is a 404. An invalid engine configuration in the environment is a 500
`internal error`.

**Triage.** Alert changes go through the Phase 3 function
`ueba_alert_transition`:

* the actor is the verified caller (`req.user.id`, `getClientIp(req)`),
  never a value from the request body, and a body naming an actor is a 400;
* it writes the `audit_logs` row in the same transaction as the change, so
  the route does **not** also call `logAuditAction` (that would log every
  change twice);
* a repeated change is a no-op (`changed: false`, no audit row);
* `invalid_transition` and `group_already_open` are 409, `not_found` is 404,
  and `actor_not_permitted` is 403.

**Not exposed.**

* The anomaly row's `source_event_id` (a pointer to raw activity).
* The pipeline progress table.
* Raw events. Those stay behind the existing `/ueba/events` routes.

**Not implemented.** The optional `POST /ueba/risk/users/:userId/rescore`
(master plan §14) is deferred. Auditing it needs a new `audit_logs` action,
which means restating `audit_logs_action_check` (risk R3), and that is an
owner decision. The job and the back-fill cover re-scoring.

## Security and privacy

* **Single tenant:** no tenant column. Access is role-based, as for every
  other table.
* **Database access:** the API reads through service-role functions only. The
  role and MFA check is in `requireRole`, the same rule the RLS policies of
  0047–0054 apply to direct reads.
* **Logs:** route error logs carry a tag and a message. The job and back-fill
  logs carry codes and counts only.
* **Notifications:** unchanged. The only rows in `public.alerts` are Phase 3's
  non-identifying bridge rows; this phase writes none itself.
* **Incidents:** no endpoint incident is created. R4 remains deferred, and
  tests assert `incidents` stays empty.

## Migration 0055

0055 is additive and idempotent: re-applying it is tested, also with rows
present. Nothing from 0001–0054 is changed. A test compares every
constraint, policy, function definition, table grant, function grant and RLS
flag with and without 0055.

**Progress table.** `public.ueba_risk_pipeline_progress` has one row per user:

* `outcome` (`completed` / `no_evidence`), `score_id` (set null on delete),
  `score_revision`, `config_hash`;
* `checked_at` (the watermark, never moved back), `completed_at`,
  `updated_at`;
* a shape check: `completed` ⇔ a score, a revision and a config hash.

RLS is on with **no policy**, and every client grant is revoked
(service-only, like `ueba_job_locks`).

**Functions.**

| Kind | Functions |
|---|---|
| Job | `ueba_risk_pipeline_candidates`, `ueba_risk_pipeline_mark` (verifies the score belongs to the user, P0002 otherwise), `ueba_risk_pipeline_users`, `ueba_risk_backfill_instants` |
| Read | `ueba_api_risk_users`, `ueba_api_risk_history`, `ueba_api_anomalies`, `ueba_api_persistent_anomalies`, `ueba_api_alerts`, `ueba_api_escalations` (each returns a jsonb array, bounded, keyset), `ueba_api_risk_overview` |

Every function:

* runs with the caller's rights (no security definer);
* pins `search_path = public, pg_temp`;
* is executable by `service_role` only;
* raises 22023 for an invalid argument.

**Indexes (additive):** `ueba_anomaly_results (user_id, created_at)`,
`ueba_persistent_anomalies (user_id, updated_at)` and
`ueba_behavioral_alerts (created_at desc, id desc)`.

No CHECK constraint is restated, and no allowed value is added anywhere.

**Rollback:** drop the 11 functions, the table and the three indexes. No other
object depends on them.

## Tests

| File | Covers |
|---|---|
| `test/uebaRiskPipeline.test.js` | stage order and the covered link (and its loss in reverse order); no evidence; insufficient data; programmer errors before database access; reruns; concurrency; per-stage failures; interruption + recovery reproducing an uninterrupted history; no decay for inactive users; configuration change; back-fill = daily history, rerun, historical (no alerts, state not moved back), stop + resume, paging, no future instant |
| `test/uebaRiskJob.test.js` | settings and defaults; disabled; invalid settings and engine configs refused; start warnings; no user ids in logs; candidate selection and progress; watermark (new rows, episode updates, overlap); interrupted-run recovery; configuration change; per-user failure isolation; bounded batches; lease held; two instances; no self-overlap; database down; candidate scan failing; graceful stop; back-fill CLI (arguments, `--all`, lease, failing user) |
| `test/uebaPipelineSchema.test.js` | 0055 order and idempotency; nothing existing changed; indexes; service-only progress table; function security; candidate rules; scan paging; argument validation; mark; users and instants; keyset pagination with ties and microsecond-apart rows; filters; leaderboard ties; history; anomaly family filter; overview counts and UTC trend |
| `test/uebaRiskRoutes.test.js` | 401 / 403 per route and role; MFA for admin and super_admin; auditor read-only; overview, leaderboard paging over HTTP, state, history, config, invalid config 500; anomalies, episodes, escalations, summary; 400s; 404s; lifecycle with exactly one audit row per change, the verified actor and no subject id; body cannot name an actor; no incident |
| `test/uebaIntegration.test.js` (changed) | 0055 added to the pinned UEBA migration list and the hosted-upgrade simulation |

## Known limitations and deferred decisions

* **Hosted.** Not applied and not checked. Hosted needs 0048–0055 in order
  (Phase 8).
* **Configuration change and notifications.** The job re-scores every user
  under a new risk configuration. Phase 4 then treats each first snapshot
  under the new hash as a first score (documented Phase 4 behaviour), so
  users at medium or above get `level_increase` escalations. High and above
  are `covered`; medium raises `risk_escalation` alerts and notifications. Run
  one configuration at a time and expect this on a switch.
* **No decay pass** (see above). Owner decision if inactive users should
  decay; it would be a new Phase 2 policy.
* **Historical snapshots get no alert evaluation** (Phase 3 evaluates only
  the current state). Back-fill before the job first scores a user, or accept
  that history only gets Phase 4 evaluation.
* **Gaps between job runs.** The job scores each user's **latest** instant,
  as §15 specified. If it was off for several days while detection ran, the
  skipped days get no snapshot until a back-fill is run for that range.
* **The candidate scan** visits every distinct user of
  `ueba_anomaly_results`, at most 2000 per call and `user_batch × max_batches`
  candidates per run. It is fine for one organisation; a very large user base
  may need a change-log table later.
* **`rescore` endpoint** deferred (audit action, see API).
* **R4 incident integration:** deferred, nothing created.
* **Phase 6 dashboard:** not started.
