# UEBA daily pipeline — Round 2: daily detection

Connects the Round 1 daily observations to the existing detection stack.
No scheduler, risk score or alert is part of this round.

```
ueba_events -> getDailyObservations (R1) -> validation -> scoreBaselineObservation
            -> analyzeBehavior -> detectAnomaly -> processAnomaly -> anomaly result -> persistence episode
```

Code: `manager/server/src/lib/ueba/detection/dailyDetection.js`
Tests: `manager/server/test/uebaDailyDetection.test.js` (29 tests, real migrated schema)

## Entry points

| Function | Use |
|---|---|
| `runDailyDetection(client, options)` | one bounded batch of users with a `ready` baseline |
| `processUserDays(client, userId, options)` | one user, every eligible unscored day |

Options: `now`, `batchSize` (default 25, max 500), `afterUserId` (resume cursor),
`userIds` (explicit users), `observationConfig`, `anomalyConfig`,
`persistenceConfig`, `statisticalConfig`, `logger`.
Anomaly and persistence rules default to the same `UEBA_*` environment the
sweeper reads; thresholds are never copied into this module.

Result: totals (`metrics_scored`, `metrics_already_scored`, `metrics_skipped`,
`metrics_failed`, `levels`, `unclassified`, `skipped_reasons`,
`failure_reasons`, `persistence_repaired`, `persistence_unreachable_metrics`),
a per-user report, `next_cursor` and `more`.
`ok` is false when any user failed or the user list could not be read.

## What is scored

* Only users whose baseline status is `ready` (discovery); explicit `userIds`
  that are not ready are reported as skipped, never scored.
* Only days that start at/after the baseline window end and ended at least
  `UEBA_OBSERVATION_SETTLE_SECONDS` ago, oldest first.
* Per metric, before scoring: baseline mean >= 0, standard deviation present and
  >= 0, `sample_count` a positive integer, metric identity, valid window,
  observed value finite and >= 0, observation window equal to the day's window,
  window start's local date equal to the day, window not inside the baseline.
  A failure skips that metric with a reason code; it is never stored as an
  anomaly.
* Not scoreable (Round 1 reasons): `no_evidence` (a zero without proof the
  device was observed), `not_applicable`, `inconsistent_evidence`.

## Idempotency

1. The anomaly store is unique per (user, detection activity, day end) and keeps
   the first classification.
2. The pipeline reads the day's stored rows first and skips them
   (`metrics_already_scored`), so a rerun costs one read per day.
3. Persistence is re-derived from stored rows by the database, never incremented.
4. Resume point: the newest stored result after the baseline window marks the
   last day reached; that day is checked again, everything after it is new.
5. Late events never rewrite a stored day.

## Unclassifiable results

`INSUFFICIENT_DATA`, `ZERO_VARIANCE`, `INVALID_INPUT` are stored by
`processAnomaly` and reported as `unclassified`. They can never count toward
persistence. A baseline with standard deviation 0 yields `ZERO_VARIANCE` for
every observed value, including a large spike (existing detector behaviour,
unchanged here).

## Failures

* Nothing throws for data or database conditions; only bad options throw `TypeError`.
* A database error stops that user at the failing day (never scores past a gap),
  is reported `retryable`, and the next run resumes there.
* `sync_incomplete` (sync error, behind, never ran) is retryable and scores nothing.
* A stored anomaly whose persistence evaluation failed is repaired on the next
  run (`persistence_repaired`).
* Logs contain codes and counts only, never user ids or values.

## Known limits (for Rounds 3 and 4)

* **Order matters.** The baseline refresh rebuilds with `to = now`, so
  yesterday falls inside the new baseline and is never scored. Round 3 must run
  detection before the refresh in the same cycle (or refresh with a lag).
* **Persistence window.** The default 24 h window / 3 anomalies can never be
  reached by daily observations. The run reports
  `persistence_unreachable_metrics`; set `UEBA_PERSISTENCE_WINDOW_SECONDS=604800`
  (scorer and sweeper). Validation of this belongs to Round 3.
* **No ledger table.** A user with no scoreable metric on more than
  `UEBA_OBSERVATION_MAX_DAYS` consecutive eligible days is re-examined from the
  same first day each run. A progress table would remove this; not needed yet.
* Discovery lists users with a `ready` core baseline. A user with only a ready
  specialized module can be processed by passing `userIds`.
* No overlap lock, scheduler or retry backoff yet (Round 3).

## Run the tests

```
cd manager/server
node --test test/uebaDailyDetection.test.js
node --test test/ueba*.test.js
```