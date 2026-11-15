# UEBA daily pipeline — Round 4: verification and acceptance report

Scope: prove that real event data flows through

```
source telemetry -> ueba_events -> daily aggregation -> READY baseline
  -> detectionAdapter -> anomaly results -> persistent anomaly episode
```

**This is not a production-readiness claim.** See "What is NOT ready".

Test: `manager/server/test/uebaPipelineAcceptance.test.js` (12 tests). It starts from the
real source tables (`file_events`, `clipboard_events`, `screen_text_events`), runs the real
sync, baseline service, detection job and persistence functions on the real migrated schema
(PGlite, every migration). Only the supabase-js client shape is a stand-in. No hosted Supabase
is touched.

## Requirement -> evidence

| Round 4 requirement | Verified by |
|---|---|
| 1. Normal day, then repeated abnormal days | `a normal day, then repeated abnormal days...`: NORMAL, then ANOMALOUS x3, episode TRACKING -> PERSISTENT (3 qualifying). Stored `observed_value` = rows in `ueba_events` = rows in the source table for every scored day |
| 2. Duplicate delivery, late and out-of-order events | `re-running every stage...` (sync, job and scoring x3: identical state; unique key rejects a duplicate event); `events that arrive out of order and late...` (all 40 counted once); `an event that reaches the manager after its day was scored...` (stored result never rewritten) |
| 3. Missing telemetry is not zero | `a day with no events and no heartbeat...` (skipped, nothing stored); heartbeats present -> a real zero is scored; `events not yet synced hold the day back` (retried, not scored as quiet) |
| 4. Failure recovery, overlap, boundaries, incomplete days | fault-injection sweep (below); overlap in `uebaDetectionJob.test.js` (Round 3); `local-day edges and a 25 h day` (America/New_York, 1 Nov 2026) and `the day in progress is never scored` |
| 5. API/database errors neither crash nor lose state | fault-injection sweep: the N-th database call fails, as `{error}` and as a thrown network error, for every N. The run never rejects, a stuck lease always has an expiry, and after clean reruns the stored results, episodes and members equal an uninterrupted run |
| 6. Gaps, prerequisites, configuration, commands | this document |
| 7. Targeted regressions and the broadest suite | see "Test runs" |
| 8. No production claim | see "What is NOT ready" |

The sweep was checked for sensitivity: with the persistence-repair step disabled it fails
("after a failure at call 121 (error) the state differs"), then passes again with the
original code. Default sampling tries every 4th call (~1 min); `UEBA_FAULT_SWEEP=full`
tries every call (~2.5 min).

## Data prerequisites

* Migrations 0044–0051 applied to the target database (0049–0051 are not applied to any hosted project by this work).
* `UEBA_SYNC_ENABLED=true`; the sync cursor covers the day being scored (`sync_never_ran`, `sync_error`, `sync_behind`, `before_sync_coverage` all hold a day back).
* A `ready` baseline per user (enough days and events; see `docs/ueba-baselines.md`).
* Agent heartbeats flowing (`ueba_endpoint_liveness`); without them a quiet day is "no evidence", not zero. Evidence is never backfilled.
* The agent writes `user_name` on the event rows (events without it have no user and are not analysed per user).

## Configuration

| Variable | Needed value |
|---|---|
| `UEBA_DETECTION_JOB_ENABLED` | `true` (default false) |
| `UEBA_PERSISTENCE_WINDOW_SECONDS` | `604800`; the job refuses to start when daily anomalies cannot persist |
| `UEBA_PERSISTENCE_MIN_ANOMALIES` | default 3 (window must exceed `(n-1)` days) |
| `UEBA_BASELINE_REFRESH_ENABLED` | `true` if the job should refresh baselines (it runs the refresh itself, after detection) |
| `UEBA_PERSISTENCE_SWEEPER_ENABLED` | separate opt-in; the job never starts it |
| `UEBA_BASELINE_TZ` | local-day definition for baselines and observations |

Details: `docs/ueba-detection-job.md`, `server/.env.example`.

## Known telemetry gaps and limits (verified or read from code)

1. **Sources not ingested:** `usb_device_events`, `bluetooth_device_events`, `network_events` are not in the sync's source list, so USB, Bluetooth and network behaviour never reaches UEBA.
2. **No user on three sources:** `browser_upload_events`, `pii_scan_events`, `phishing_url_events` carry no `user_name`; their events have no user and cannot enter a per-user baseline.
3. **Sync can silently lose a skewed row** (test `KNOWN GAP`): a row stamped more than the 2-minute overlap behind the cursor, but delivered after the sync passed it, is never read and the coverage check cannot see it either.
4. **Late events are ignored by detection:** an event arriving after its day was scored stays in `ueba_events` (so later baselines include it) but never changes the stored result.
5. **Constant baselines are never classified** (`ZERO_VARIANCE`, existing detector behaviour): a user whose daily count never varied gets no alert for a large spike.
6. **Baseline drift:** with a daily refresh, a sustained abnormal pattern is absorbed (measured: ANOMALOUS, ANOMALOUS, then SUSPICIOUS from the fourth abnormal day).
7. **No dedupe of identical agent events** that arrive as separate source rows; only re-reads of the same row are idempotent.
8. **One timezone setting** (`UEBA_BASELINE_TZ`) defines the local day for everyone.
9. Heartbeat evidence exists only from deployment onward.
10. A user whose detection keeps failing is not refreshed until it recovers; a user with no scoreable metric for more than `UEBA_OBSERVATION_MAX_DAYS` days is re-read from the same first day each run (no progress table).

## What is NOT ready

* Migrations 0049–0051 are not applied to hosted Supabase; nothing here was run against it.
* The telemetry gaps above (1, 2, 3 in particular) are open.
* The detector gap (5) and drift (6) are unaddressed by design (thresholds were out of scope).
* No dashboard, API, risk score or alert consumes the results (owned by the other teammate).
* Multi-instance behaviour is verified with the real lock on one database, not on a hosted deployment.
* Real-volume performance is untested (tests use one or two users).

## Local test commands

```
cd manager/server
node --test test/uebaPipelineAcceptance.test.js     # acceptance, ~1.5 min
UEBA_FAULT_SWEEP=full node --test test/uebaPipelineAcceptance.test.js   # every failure point, ~4 min
node --test test/ueba*.test.js                       # every UEBA test
node --test test/*.test.js                           # whole server suite
```