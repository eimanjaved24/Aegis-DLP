# UEBA daily pipeline — Round 3: scheduled processing and reliability

Runs the Round 2 pipeline (`runDailyDetection`) periodically inside the manager,
safely. No risk scoring, alerts or escalation.

Code: `manager/server/src/lib/ueba/detection/scheduler.js`, `lock.js`
Migration: `manager/supabase/migrations/0051_ueba_job_lock.sql` (not applied to hosted Supabase by this change)
Tests: `manager/server/test/uebaDetectionJob.test.js` (30 tests, real migrated schema)

## Required settings

OFF by default. To enable, all of these must hold:

| Prerequisite | Why |
|---|---|
| migrations 0049, 0050, 0051 applied | observation functions, access rules, job lock |
| `UEBA_SYNC_ENABLED=true` | events must reach `ueba_events` |
| ready baselines (`UEBA_BASELINE_REFRESH_ENABLED=true`) | nothing to score without them |
| `UEBA_PERSISTENCE_WINDOW_SECONDS=604800` | see below; the job refuses to start otherwise |
| `UEBA_DETECTION_JOB_ENABLED=true` | the switch |

Optional: `UEBA_DETECTION_INTERVAL_SECONDS` (3600), `UEBA_DETECTION_INITIAL_DELAY_SECONDS` (45),
`UEBA_DETECTION_USER_BATCH` (25), `UEBA_DETECTION_MAX_BATCHES` (4),
`UEBA_DETECTION_LOCK_TTL_SECONDS` (900), `UEBA_DETECTION_STOP_TIMEOUT_SECONDS` (30).
Malformed values never crash the manager: the job is not started and the reason is logged.

The job does **not** start the persistence sweeper. It logs a note when
`UEBA_PERSISTENCE_SWEEPER_ENABLED` is off (open episodes then do not expire or
recover between detections). Enable it separately.

## Why 24 hours cannot work, and what is validated

Daily observations produce one result per metric per day. To persist, `k`
anomalies must fall inside the window, so the window must exceed `(k - 1)` days.
The default (86400 s, 3 anomalies) can never be reached by daily data: two
anomalous days are 24 h apart and never fit together with a third.
At startup the job checks the default rules and every per-activity override
(`UEBA_PERSISTENCE_ACTIVITY_RULES`); if any cannot persist daily anomalies it does
not start and names the setting. A seven-day window (604800) passes with the
default of 3 anomalies. Set the same variable for the sweeper (it reads the same
environment).

## What one run does

1. Takes the database lease (`ueba_job_locks`). Held by another worker: logged skip, not a failure.
2. Runs up to `UEBA_DETECTION_MAX_BATCHES` batches of `UEBA_DETECTION_USER_BATCH` users,
   resuming from a cursor, renewing the lease between batches. A lost lease stops the run.
3. Only if every ready user was reached, runs the baseline refresh, **skipping users that
   still have unscored days** (failed or truncated). This stops a refresh from swallowing a
   day that was not scored yet. While the job is enabled the baseline refresh has no timer of
   its own (`startUebaBaselineRefresh({ drivenByDetectionJob })`); if the job refuses to start,
   the normal baseline timer runs as before.
4. Releases the lease. A crashed worker's lease simply expires (`UEBA_DETECTION_LOCK_TTL_SECONDS`).

## Reliability

* **Overlap:** an in-process guard plus the database lease, so two workers or an overlapping restart never run together.
* **Retryable failures:** a user's database failure stops that user at that day and is retried next run. Whole-run failures (lock or user list unreadable) back the next run off x2 up to x8.
* **Missed runs:** the job keeps no state. The pipeline resumes from stored results, so one run after any gap scores every missed day once, oldest first.
* **Shutdown:** `SIGTERM`/`SIGINT` (registered only when the job runs) stop new runs, finish or interrupt between users, release the lease, then exit; `stop()` gives up after the stop timeout.
* **Logs:** one JSON line per run (`[ueba-detection-job]`), counts and codes only, no user ids.

## Known limits

* Hosted Supabase still needs migrations 0049–0051 applied by you; nothing here does it.
* A user whose detection keeps failing is never refreshed until it recovers (their baseline stays valid).
* Round 4 must verify the whole path and document telemetry gaps before anything is called production-ready.

## Run the tests

```
cd manager/server
node --test test/uebaDetectionJob.test.js
node --test test/ueba*.test.js
```