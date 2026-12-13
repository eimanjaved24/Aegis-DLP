// UEBA daily pipeline, Round 3: the scheduled daily detection job.
//
// Runs the verified Round 2 pipeline (runDailyDetection) periodically, inside
// the manager process, with the same conventions as the other UEBA jobs
// (lib/uebaPersistenceSweeper.js, lib/ueba/baseline/scheduler.js): opt-in
// through an *_ENABLED variable, setTimeout/unref, console logging.
//
// Environment (all optional):
//   UEBA_DETECTION_JOB_ENABLED          true|false, default false
//   UEBA_DETECTION_INTERVAL_SECONDS     default 3600, min 60
//   UEBA_DETECTION_INITIAL_DELAY_SECONDS default 45, 0..3600
//   UEBA_DETECTION_USER_BATCH           users per batch, default 25 (1..500)
//   UEBA_DETECTION_MAX_BATCHES          batches per run, default 4 (1..100)
//   UEBA_DETECTION_LOCK_TTL_SECONDS     lease length, default 900 (60..86400)
//   UEBA_DETECTION_STOP_TIMEOUT_SECONDS wait for a run on shutdown, default 30
// plus every variable the pipeline already reads (UEBA_OBSERVATION_*,
// UEBA_ZSCORE_*, UEBA_PERSISTENCE_*) and UEBA_BASELINE_REFRESH_ENABLED.
// Invalid settings never crash the manager: the job is not started and why is
// logged.
//
// What one run does
//   1. takes the database lease (migration 0051), so only one worker anywhere
//      runs at a time; a held lease is a normal, logged skip;
//   2. runs bounded batches of users (resume cursor between batches), stopping
//      early when shutdown is requested; renews the lease between batches;
//   3. only if EVERY ready user was reached, runs the baseline refresh, and
//      skips users that still have unscored days (a failed or truncated user).
//      This is what keeps a refresh from swallowing a day that has not been
//      scored yet. The baseline refresh timer is not started separately while
//      this job drives it (see baseline/scheduler.js);
//   4. releases the lease.
//
// Recovery: nothing is kept in this process. Missed runs, restarts and
// failures are recovered by the next run, because the pipeline resumes from
// the stored results and never scores a (user, metric, day) twice.
//
// Not here: risk scoring, alerts, escalation. The persistence sweeper is NOT
// started by this job; it stays opt-in (UEBA_PERSISTENCE_SWEEPER_ENABLED).

'use strict';

const crypto = require('node:crypto');
const { runDailyDetection } = require('./dailyDetection');
const { acquireLock, renewLock, releaseLock } = require('./lock');
const { persistenceReachableDaily } = require('../detectionAdapter');
const { loadPersistenceConfigFromEnv, rulesFor } = require('../persistenceConfig');
const { loadAnomalyConfigFromEnv } = require('../anomalyConfig');

const JOB = 'ueba_daily_detection';
const DAY_SECONDS = 86400;

function intSetting(env, name, fallback, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new TypeError(`${name} must be an integer between ${min} and ${max}`);
  }
  return n;
}

function flag(env, name) {
  return ['true', '1'].includes(String(env[name] || '').trim().toLowerCase());
}

// Throws TypeError for a malformed value (the caller decides what that means).
function readDetectionJobSettings(env = process.env) {
  return {
    enabled: flag(env, 'UEBA_DETECTION_JOB_ENABLED'),
    intervalSeconds: intSetting(env, 'UEBA_DETECTION_INTERVAL_SECONDS', 3600, 60, 86400),
    initialDelaySeconds: intSetting(env, 'UEBA_DETECTION_INITIAL_DELAY_SECONDS', 45, 0, 3600),
    userBatch: intSetting(env, 'UEBA_DETECTION_USER_BATCH', 25, 1, 500),
    maxBatches: intSetting(env, 'UEBA_DETECTION_MAX_BATCHES', 4, 1, 100),
    lockTtlSeconds: intSetting(env, 'UEBA_DETECTION_LOCK_TTL_SECONDS', 900, 60, 86400),
    stopTimeoutSeconds: intSetting(env, 'UEBA_DETECTION_STOP_TIMEOUT_SECONDS', 30, 1, 600),
    refreshBaselines: flag(env, 'UEBA_BASELINE_REFRESH_ENABLED'),
  };
}

// One observation arrives per day. k anomalies fit in a window W only when
// W > (k - 1) days, so the 24 h / 3 anomalies default can never persist a
// daily anomaly; a seven-day window can. Checks the default rules and every
// per-activity override. -> { ok, problems: [{ scope, code, window_seconds, min_anomalies }] }
function validateDailyPersistence(persistenceConfig) {
  const problems = [];
  const check = (scope, rules) => {
    if (!persistenceReachableDaily(rules)) {
      problems.push({
        scope,
        code: 'persistence_window_too_short',
        window_seconds: rules.windowSeconds,
        min_anomalies: rules.minAnomalies,
        needed_seconds: (rules.minAnomalies - 1) * DAY_SECONDS + 1,
      });
    }
  };
  check('default', persistenceConfig.rules);
  for (const activity of Object.keys(persistenceConfig.activityRules || {})) {
    check(`activity:${activity}`, rulesFor(persistenceConfig, activity));
  }
  return { ok: problems.length === 0, problems };
}

// The library default persistence window (persistenceConfig.js, 86400 s)
// suits sub-daily observations, but the daily job can never satisfy it with
// the default 3 anomalies (one observation per day), so with no window set
// the job used to refuse to start and daily detection never ran out of the
// box. When UEBA_PERSISTENCE_WINDOW_SECONDS is NOT set, the daily job uses
// DAILY_PERSISTENCE_WINDOW_SECONDS (seven days: 3 anomalous days within 7).
// An explicitly configured window is never overridden -- a too-short one
// still stops the job, as before. Nothing else (thresholds, minAnomalies,
// the real-time detector, the sweeper) changes.
const DAILY_PERSISTENCE_WINDOW_SECONDS = 7 * DAY_SECONDS;

function withDailyPersistenceDefault(env) {
  const raw = env.UEBA_PERSISTENCE_WINDOW_SECONDS;
  if (raw !== undefined && String(raw).trim() !== '') return { env, defaulted: false };
  return { env: { ...env, UEBA_PERSISTENCE_WINDOW_SECONDS: String(DAILY_PERSISTENCE_WINDOW_SECONDS) }, defaulted: true };
}

function jsonLogger(sink = console) {
  return (level, event, fields = {}) => {
    const line = `[ueba-detection-job] ${JSON.stringify({ event, ...fields })}`;
    if (level === 'error') sink.error(line); else sink.log(line);
  };
}

// ---------------------------------------------------------------------
// The job
// ---------------------------------------------------------------------

// deps (all optional, for tests):
//   runner(client, options)     default runDailyDetection
//   refresh({ skipUserIds, now }) baseline refresh to run after a drained pass
//   now() -> Date, owner, log(level, event, fields), timers { setTimeout, clearTimeout }
function createDetectionJob(client, settings, config, deps = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const runner = deps.runner || runDailyDetection;
  const clock = deps.now || (() => new Date());
  const owner = deps.owner || `${process.pid}-${crypto.randomUUID()}`;
  const log = deps.log || jsonLogger();
  const timers = deps.timers || { setTimeout, clearTimeout };

  const state = {
    running: false,
    stopping: false,
    runs: 0,
    consecutiveFailures: 0,
    lastResult: null,
  };
  let timer = null;
  let inFlight = null;
  let started = false;

  async function cycle() {
    const startedAt = clock();
    const lock = await acquireLock(client, JOB, owner, settings.lockTtlSeconds);
    if (lock.error) {
      log('error', 'lock_unavailable', { reason: 'database_error' });
      return { status: 'failed', reason: 'lock_unavailable', cycle_failed: true };
    }
    if (!lock.acquired) {
      log('log', 'run_skipped', { reason: 'lock_held' });
      return { status: 'skipped', reason: 'lock_held' };
    }

    const summary = {
      status: 'completed', batches: 0, users_considered: 0, users_failed: 0, users_skipped: 0,
      metrics_scored: 0, metrics_already_scored: 0, unclassified: 0, persistence_unreachable_metrics: 0,
      drained: false, deferred_users: 0, baseline_refresh: 'not_run', lease_lost: false,
    };
    const deferred = new Set();
    let cycleFailed = false;
    try {
      let cursor;
      for (let b = 0; b < settings.maxBatches; b += 1) {
        if (state.stopping) { summary.status = 'interrupted'; break; }
        // eslint-disable-next-line no-await-in-loop
        const res = await runner(client, {
          now: clock(),
          batchSize: settings.userBatch,
          afterUserId: cursor,
          persistenceConfig: config.persistenceConfig,
          anomalyConfig: config.anomalyConfig,
          observationConfig: config.observationConfig,
          shouldStop: () => state.stopping,
          logger: null, // this job logs the aggregate, never per-user lines
        });
        summary.batches += 1;
        if (!res.started) {
          cycleFailed = true;
          summary.status = 'failed';
          summary.reason = res.reason || 'run_not_started';
          break;
        }
        summary.users_considered += res.users_considered;
        summary.users_failed += res.users_failed;
        summary.users_skipped += res.users_skipped;
        summary.metrics_scored += res.metrics_scored;
        summary.metrics_already_scored += res.metrics_already_scored;
        summary.unclassified += res.unclassified;
        summary.persistence_unreachable_metrics += res.persistence_unreachable_metrics;
        // A user with unscored days left must not have its baseline rebuilt yet.
        for (const u of res.users) if (u.status === 'failed' || u.truncated) deferred.add(u.user_id);
        if (res.interrupted) { summary.status = 'interrupted'; break; }
        if (!res.more) { summary.drained = true; break; }
        cursor = res.next_cursor;
        // eslint-disable-next-line no-await-in-loop
        const renewed = await renewLock(client, JOB, owner, settings.lockTtlSeconds);
        if (!renewed.renewed) {
          // Lost the lease (expired, or the database is unreachable): stop, do
          // not run alongside another worker.
          summary.lease_lost = true;
          summary.status = 'lease_lost';
          cycleFailed = Boolean(renewed.error);
          break;
        }
      }
      summary.deferred_users = deferred.size;

      if (summary.drained && !state.stopping && settings.refreshBaselines && deps.refresh) {
        try {
          await deps.refresh({ skipUserIds: deferred, now: clock() });
          summary.baseline_refresh = 'ran';
        } catch (err) {
          summary.baseline_refresh = 'failed';
          log('error', 'baseline_refresh_failed', { reason: 'unexpected_failure' });
        }
      } else if (settings.refreshBaselines && deps.refresh) {
        summary.baseline_refresh = 'deferred'; // not every ready user was reached
      }
    } catch (err) {
      cycleFailed = true;
      summary.status = 'failed';
      summary.reason = 'unexpected_failure';
      log('error', 'run_failed', { reason: 'unexpected_failure' });
    } finally {
      const released = await releaseLock(client, JOB, owner);
      if (released.error) log('error', 'lock_release_failed', { reason: 'database_error' }); // expires on its own
    }
    summary.duration_ms = clock().getTime() - startedAt.getTime();
    summary.cycle_failed = cycleFailed;
    log(summary.users_failed > 0 || cycleFailed ? 'error' : 'log', 'run_done', {
      status: summary.status, batches: summary.batches, users: summary.users_considered,
      failed: summary.users_failed, skipped: summary.users_skipped, scored: summary.metrics_scored,
      already: summary.metrics_already_scored, unclassified: summary.unclassified,
      persistence_unreachable: summary.persistence_unreachable_metrics, drained: summary.drained,
      deferred: summary.deferred_users, baseline_refresh: summary.baseline_refresh, duration_ms: summary.duration_ms,
    });
    return summary;
  }

  // One run. Never throws. Overlap (same process or another worker) is a skip.
  async function runOnce() {
    if (state.stopping) return { status: 'skipped', reason: 'stopping' };
    if (inFlight) return { status: 'skipped', reason: 'already_running' };
    state.running = true;
    state.runs += 1;
    inFlight = cycle().catch(() => ({ status: 'failed', reason: 'unexpected_failure', cycle_failed: true }));
    try {
      const result = await inFlight;
      if (result.status === 'skipped') { /* another worker holds it: not a failure */ } else if (result.cycle_failed) {
        state.consecutiveFailures += 1;
      } else {
        state.consecutiveFailures = 0;
      }
      state.lastResult = result;
      return result;
    } finally {
      inFlight = null;
      state.running = false;
    }
  }

  // Next run: the interval, backed off (x2 up to x8) while whole runs keep failing.
  function nextDelayMs() {
    const factor = Math.min(2 ** state.consecutiveFailures, 8);
    return settings.intervalSeconds * 1000 * factor;
  }

  function schedule(delayMs) {
    if (state.stopping) return;
    timer = timers.setTimeout(async () => {
      timer = null;
      await runOnce();
      schedule(nextDelayMs());
    }, delayMs);
    if (timer && timer.unref) timer.unref();
  }

  function start() {
    if (started) return;
    started = true;
    schedule(settings.initialDelaySeconds * 1000);
  }

  // Graceful shutdown: no new run, finish (or interrupt between users) the one
  // in hand, release the lease. -> { stopped: true, forced: boolean }
  async function stop(timeoutMs = settings.stopTimeoutSeconds * 1000) {
    state.stopping = true;
    if (timer) { timers.clearTimeout(timer); timer = null; }
    if (!inFlight) return { stopped: true, forced: false };
    let waiting;
    const timedOut = new Promise((resolve) => { waiting = setTimeout(() => resolve('timeout'), timeoutMs); });
    const outcome = await Promise.race([inFlight.then(() => 'done'), timedOut]);
    clearTimeout(waiting);
    if (outcome === 'timeout') {
      log('error', 'stop_timeout', { waited_ms: timeoutMs });
      return { stopped: true, forced: true };
    }
    return { stopped: true, forced: false };
  }

  return { runOnce, start, stop, state, owner };
}

// ---------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------

// Returns a job handle, or null when the job is not enabled or cannot be
// started safely. Never throws.
//   deps: { env, log, refresh, runner, now, timers }
function startUebaDetectionJob(supabase, deps = {}) {
  const env = deps.env || process.env;
  const log = deps.log || jsonLogger();
  let settings;
  try {
    settings = readDetectionJobSettings(env);
  } catch (err) {
    log('error', 'not_started', { reason: 'invalid_setting', detail: err.message });
    return null;
  }
  if (!settings.enabled) {
    log('log', 'disabled', { hint: 'set UEBA_DETECTION_JOB_ENABLED=true after applying migrations 0049-0051 and enabling the event sync' });
    return null;
  }

  let config;
  const daily = withDailyPersistenceDefault(env);
  try {
    config = {
      persistenceConfig: loadPersistenceConfigFromEnv(daily.env),
      anomalyConfig: loadAnomalyConfigFromEnv(env),
    };
  } catch (err) {
    log('error', 'not_started', { reason: 'invalid_ueba_configuration', detail: err.message });
    return null;
  }
  if (daily.defaulted) {
    log('log', 'note', {
      message: 'UEBA_PERSISTENCE_WINDOW_SECONDS is not set: the daily job uses a seven-day persistence window',
      window_seconds: DAILY_PERSISTENCE_WINDOW_SECONDS,
    });
  }
  const check = validateDailyPersistence(config.persistenceConfig);
  if (!check.ok) {
    log('error', 'not_started', {
      reason: 'persistence_window_too_short',
      problems: check.problems,
      hint: 'daily observations need UEBA_PERSISTENCE_WINDOW_SECONDS > (UEBA_PERSISTENCE_MIN_ANOMALIES - 1) days; 604800 (seven days) is recommended',
    });
    return null;
  }
  if (!flag(env, 'UEBA_PERSISTENCE_SWEEPER_ENABLED')) {
    log('log', 'note', { message: 'the persistence sweeper is off: open episodes will not expire or recover between detections (UEBA_PERSISTENCE_SWEEPER_ENABLED)' });
  }

  const job = createDetectionJob(supabase, settings, config, {
    refresh: deps.refresh,
    runner: deps.runner,
    now: deps.now,
    log,
    timers: deps.timers,
  });
  job.start();
  log('log', 'started', {
    interval_seconds: settings.intervalSeconds, user_batch: settings.userBatch, max_batches: settings.maxBatches,
    drives_baseline_refresh: Boolean(settings.refreshBaselines && deps.refresh),
  });
  return job;
}

module.exports = {
  JOB,
  DAILY_PERSISTENCE_WINDOW_SECONDS,
  withDailyPersistenceDefault,
  readDetectionJobSettings,
  validateDailyPersistence,
  createDetectionJob,
  startUebaDetectionJob,
};