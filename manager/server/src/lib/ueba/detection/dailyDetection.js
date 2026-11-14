// UEBA daily pipeline, Round 2: daily detection pipeline.
//
//   runDailyDetection(client, options)        a bounded batch of ready users
//   processUserDays(client, userId, options)  one user, every unscored day
//
// Connects Round 1 (observation/dailyObservation.js: what a completed local
// day looked like) to the existing detection stack through
// detectionAdapter.scoreBaselineObservation (baseline -> analyzeBehavior ->
// detectAnomaly -> processAnomaly). This file computes no statistic, applies
// no threshold and keeps no persistence count: it decides WHAT is scored,
// refuses what must not be scored, and makes reruns safe. Scheduling (Round 3),
// risk scoring and alerting are not here.
//
// Rules
//   * Only users whose baseline status is 'ready' are read, and only days that
//     start at or after the end of their baseline window and ended at least
//     settleSeconds ago (listEligibleDays). A day the baseline was built from
//     is never scored against itself.
//   * Every baseline row and every observation is validated before scoring
//     (mean, standard deviation, sample count, metric identity, window,
//     date). A failure skips that metric with a reason code; it never aborts
//     the run and is never stored as an anomaly.
//   * Each (user, metric, day) is scored once. The anomaly store is unique per
//     (user, detection activity, day end) and keeps the first classification;
//     this pipeline also looks the day's stored rows up first and skips them,
//     so a rerun costs one read per day and cannot change a count. Persistence
//     is re-derived from stored rows by the database, never incremented.
//   * A result the detector cannot classify (INSUFFICIENT_DATA, ZERO_VARIANCE,
//     INVALID_INPUT) is stored by processAnomaly and counted under
//     `unclassified`; it can never count toward persistence.
//   * Failures are contained per user. A database failure stops that user at
//     the failing day (later days are NOT scored past a gap, so a rerun
//     resumes exactly there) and is reported as retryable. Nothing throws for
//     data or database conditions; only bad options (programmer errors) throw.
//   * A stored anomaly whose persistence evaluation failed earlier is repaired
//     on the next run (evaluatePersistence is a pure re-derivation).
//   * Logs carry codes and counts only, never user ids or values.
//
// Resume point: the newest stored anomaly row after the baseline window marks
// the last day reached; that day is checked again (cheap, idempotent) and
// everything after it is new. Without a ledger table (none is needed), a user
// with NO scoreable metric on more than UEBA_OBSERVATION_MAX_DAYS consecutive
// eligible days is re-examined from the same first day each run; see the doc.

'use strict';

const { listEligibleDays } = require('../observation/dailyObservation');
const { getDailyObservations } = require('../observation/dailyObservation');
const { loadObservationConfig } = require('../observation/config');
const { addDays, localDate, isValidDay } = require('../observation/localDay');
const { canonicalUserIdForQuery } = require('../identity');
const { scoreBaselineObservation, detectionActivityType, persistenceReachableDaily } = require('../detectionAdapter');
const { evaluatePersistence } = require('../persistentAnomaly');
const { loadPersistenceConfigFromEnv, resolvePersistenceConfig, rulesFor } = require('../persistenceConfig');
const { loadAnomalyConfigFromEnv, ANOMALY_LEVEL } = require('../anomalyConfig');
const { isFiniteNumber, normalizeTime } = require('../contract');

const RESULTS_TABLE = 'ueba_anomaly_results';
const BASELINES_TABLE = 'ueba_user_baselines';
const DEFAULT_USER_BATCH = 25;
const MAX_USER_BATCH = 500;
const MAX_DETECTION_ID = 128;
const MIN_DAY_MS = 23 * 3600 * 1000;
const MAX_DAY_MS = 25 * 3600 * 1000;
const ROW_LIMIT = 1000; // PostgREST returns at most 1000 rows per request

const COUNTED_LEVELS = Object.freeze([ANOMALY_LEVEL.SUSPICIOUS, ANOMALY_LEVEL.ANOMALOUS]);

class RetryableError extends Error {
  constructor(code, detail) {
    super(code);
    this.code = code;
    this.detail = detail || null;
  }
}

// ---------------------------------------------------------------------
// Validation (pure)
// ---------------------------------------------------------------------

// A baseline statistics row must be complete and sane before it is used.
// -> null if usable, else a reason code.
function baselineRowProblem(row) {
  if (row === null || typeof row !== 'object') return 'baseline_row_invalid';
  if (typeof row.activity_type !== 'string' || row.activity_type.length === 0
      || typeof row.metric_key !== 'string' || row.metric_key.length === 0) return 'baseline_identity_invalid';
  if (!isFiniteNumber(row.baseline_mean) || row.baseline_mean < 0) return 'baseline_mean_invalid';
  if (!isFiniteNumber(row.baseline_standard_deviation)) return 'baseline_stddev_missing';
  if (row.baseline_standard_deviation < 0) return 'baseline_stddev_invalid';
  if (!Number.isSafeInteger(row.sample_count) || row.sample_count < 1) return 'baseline_sample_count_invalid';
  const w = row.observation_window;
  if (w === null || typeof w !== 'object' || typeof w.tz !== 'string' || w.tz.length === 0) return 'baseline_window_invalid';
  const start = normalizeTime(w.start);
  const end = normalizeTime(w.end);
  if (start === null || end === null || Date.parse(end) <= Date.parse(start)) return 'baseline_window_invalid';
  try {
    localDate(end, w.tz);
  } catch (_) {
    return 'baseline_window_invalid';
  }
  return null;
}

// One scoreable observation of a day, against the baseline rows of its user.
// -> null if it may be scored, else a reason code.
function observationProblem(day, dayMeta, metric, baselineByKey, baselineEndMs, tz) {
  const o = metric.observation;
  if (!o || typeof o !== 'object') return 'observation_invalid';
  if (o.userId !== dayMeta.user_id) return 'identity_mismatch';
  const baseline = baselineByKey.get(`${o.activityType}\u0000${o.metricKey}`);
  if (!baseline) return 'metric_not_in_baseline';
  if (baseline.problem) return baseline.problem;
  if (!isFiniteNumber(o.observedValue) || o.observedValue < 0) return 'observed_value_invalid';
  const start = normalizeTime(o.window && o.window.start);
  const end = normalizeTime(o.window && o.window.end);
  if (start === null || end === null) return 'window_invalid';
  const span = Date.parse(end) - Date.parse(start);
  if (span < MIN_DAY_MS || span > MAX_DAY_MS) return 'window_not_one_local_day';
  if (start !== normalizeTime(dayMeta.window.start) || end !== normalizeTime(dayMeta.window.end)) return 'window_mismatch';
  let startDay;
  try {
    startDay = localDate(start, tz);
  } catch (_) {
    return 'window_invalid';
  }
  if (startDay !== day) return 'date_mismatch';
  if (Date.parse(start) < baselineEndMs) return 'window_inside_baseline';
  return null;
}

// ---------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------

function resolveOptions(options) {
  if (options === null || typeof options !== 'object') throw new TypeError('options must be an object');
  const now = options.now === undefined ? new Date() : options.now;
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('options.now must be a valid Date');
  const batch = options.batchSize === undefined ? DEFAULT_USER_BATCH : options.batchSize;
  if (!Number.isInteger(batch) || batch < 1 || batch > MAX_USER_BATCH) {
    throw new TypeError(`options.batchSize must be an integer between 1 and ${MAX_USER_BATCH}`);
  }
  if (options.userIds !== undefined
      && (!Array.isArray(options.userIds) || options.userIds.length === 0 || options.userIds.length > MAX_USER_BATCH
        || !options.userIds.every((u) => typeof u === 'string'))) {
    throw new TypeError('options.userIds must be a non-empty array of strings');
  }
  if (options.afterUserId !== undefined && typeof options.afterUserId !== 'string') {
    throw new TypeError('options.afterUserId must be a string');
  }
  if (options.logger !== undefined && options.logger !== null && typeof options.logger !== 'function') {
    throw new TypeError('options.logger must be a function');
  }
  if (options.shouldStop !== undefined && typeof options.shouldStop !== 'function') {
    throw new TypeError('options.shouldStop must be a function');
  }
  return {
    now,
    batch,
    userIds: options.userIds,
    afterUserId: options.afterUserId,
    observationConfig: { ...loadObservationConfig(), ...(options.observationConfig || {}) },
    // The same rules the sweeper and the rest of UEBA read from the environment.
    anomalyConfig: options.anomalyConfig === undefined ? loadAnomalyConfigFromEnv() : options.anomalyConfig,
    persistenceConfig: options.persistenceConfig === undefined ? loadPersistenceConfigFromEnv() : resolvePersistenceConfig(options.persistenceConfig),
    statisticalConfig: options.statisticalConfig,
    logger: options.logger === undefined ? defaultLogger : options.logger,
    shouldStop: options.shouldStop,
  };
}

function defaultLogger(event, fields) {
  // codes and counts only
  console.log(`[ueba-detection] ${event} ${JSON.stringify(fields)}`);
}

function log(opts, event, fields) {
  if (!opts.logger) return;
  try {
    opts.logger(event, fields);
  } catch (_) { /* logging must never break the pipeline */ }
}

// ---------------------------------------------------------------------
// Summary
// ---------------------------------------------------------------------

function newTotals() {
  return {
    users_considered: 0,
    users_completed: 0,
    users_skipped: 0,
    users_failed: 0,
    days_examined: 0,
    days_scored: 0,
    metrics_scored: 0,
    metrics_already_scored: 0,
    metrics_skipped: 0,
    metrics_failed: 0,
    persistence_repaired: 0,
    persistence_unreachable_metrics: 0,
    levels: {},
    unclassified: 0,
    skipped_reasons: {},
    failure_reasons: {},
  };
}

function bump(map, key, n = 1) {
  map[key] = (map[key] || 0) + n;
}

function mergeUser(totals, u) {
  totals.days_examined += u.days_examined;
  totals.days_scored += u.days_scored;
  totals.metrics_scored += u.metrics_scored;
  totals.metrics_already_scored += u.metrics_already_scored;
  totals.metrics_skipped += u.metrics_skipped;
  totals.metrics_failed += u.metrics_failed;
  totals.persistence_repaired += u.persistence_repaired;
  totals.persistence_unreachable_metrics += u.persistence_unreachable_metrics;
  totals.unclassified += u.unclassified;
  for (const [k, v] of Object.entries(u.levels)) bump(totals.levels, k, v);
  for (const [k, v] of Object.entries(u.skipped_reasons)) bump(totals.skipped_reasons, k, v);
  for (const [k, v] of Object.entries(u.failure_reasons)) bump(totals.failure_reasons, k, v);
}

// ---------------------------------------------------------------------
// Database reads (every failure becomes a RetryableError)
// ---------------------------------------------------------------------

async function readRows(builder, code) {
  let res;
  try {
    res = await builder;
  } catch (err) {
    throw new RetryableError(code, err && err.message);
  }
  if (!res || res.error) throw new RetryableError(code, res && res.error && res.error.message);
  return res.data || [];
}

// Stored results of one day of one user -> Map(detection activity -> level).
async function storedForDay(client, userId, dayEndIso) {
  const rows = await readRows(
    client.from(RESULTS_TABLE).select('activity_type,anomaly_level').eq('user_id', userId).eq('occurred_at', dayEndIso).limit(ROW_LIMIT),
    'results_read_failed',
  );
  return new Map(rows.map((r) => [r.activity_type, r.anomaly_level]));
}

// Day to resume from: the last day that already has stored results.
async function resumeAfter(client, userId, baselineEndIso, tz) {
  const rows = await readRows(
    client.from(RESULTS_TABLE).select('occurred_at').eq('user_id', userId).gt('occurred_at', baselineEndIso)
      .order('occurred_at', { ascending: false }).limit(1),
    'results_read_failed',
  );
  if (!rows.length) return undefined;
  const reachedEnd = normalizeTime(rows[0].occurred_at);
  if (reachedEnd === null) return undefined;
  const lastDay = addDays(localDate(reachedEnd, tz), -1); // occurred_at is the day's END
  return addDays(lastDay, -1); // exclusive bound: resume AT the last reached day
}

// ---------------------------------------------------------------------
// One user
// ---------------------------------------------------------------------

function newUserReport(userStatus, userId) {
  return {
    user_id: userId, // for the caller's bookkeeping; never logged
    status: userStatus,
    days_examined: 0,
    days_scored: 0,
    metrics_scored: 0,
    metrics_already_scored: 0,
    metrics_skipped: 0,
    metrics_failed: 0,
    persistence_repaired: 0,
    persistence_unreachable_metrics: 0,
    unclassified: 0,
    levels: {},
    skipped_reasons: {},
    failure_reasons: {},
    stopped_at_day: null,
    stopped_reason: null,
    retryable: false,
    truncated: false,
  };
}

function skip(report, reason) {
  report.metrics_skipped += 1;
  bump(report.skipped_reasons, reason);
}

// Scores every eligible, not yet scored day of one user, oldest first.
// -> a report; never throws for data or database conditions.
async function processUserDays(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const opts = options.__resolved ? options : resolveOptions(options);
  const uid = canonicalUserIdForQuery(userId);
  if (!uid) throw new TypeError('userId is not valid');

  const report = newUserReport('completed', uid);
  const stop = (status, reason, retryable, day) => {
    report.status = status;
    report.stopped_reason = reason;
    report.retryable = Boolean(retryable);
    report.stopped_at_day = day || null;
    if (retryable) bump(report.failure_reasons, reason);
    return report;
  };

  try {
    // Loaded here, not at module load: the baseline layer needs the server env.
    const { getStatisticalInputs } = require('../baseline/service');
    const inputs = await getStatisticalInputs(uid, {}, { client });
    if (!inputs) return stop('skipped', 'no_baseline', false);
    if (inputs.status !== 'ready') return stop('skipped', 'baseline_not_ready', false);
    if (!inputs.statistics.length) return stop('skipped', 'baseline_has_no_statistics', false);

    // Validate every baseline row once; an invalid row blocks only its metric.
    const baselineByKey = new Map();
    let usable = null;
    for (const row of inputs.statistics) {
      const problem = baselineRowProblem(row);
      baselineByKey.set(`${row.activity_type}\u0000${row.metric_key}`, { row, problem });
      if (!problem && !usable) usable = row;
    }
    if (!usable) return stop('skipped', 'baseline_invalid', false);
    if (usable.user_id !== uid) return stop('skipped', 'baseline_identity_mismatch', false);
    const bw = usable.observation_window;
    const tz = bw.tz;
    const baselineEndIso = normalizeTime(bw.end);
    const baselineEndMs = Date.parse(baselineEndIso);

    const after = await resumeAfter(client, uid, baselineEndIso, tz);
    const { days, truncated } = listEligibleDays(usable, opts.now, {
      settleSeconds: opts.observationConfig.settleSeconds,
      maxDays: opts.observationConfig.maxDays,
      after,
    });
    report.truncated = truncated;
    if (!days.length) {
      report.status = 'completed';
      report.stopped_reason = 'no_eligible_days';
      return report;
    }

    for (const day of days) {
      report.days_examined += 1;
      let observed;
      try {
        observed = await getDailyObservations(uid, day, { client, now: opts.now, config: opts.observationConfig });
      } catch (err) {
        return stop('failed', 'observation_failed', true, day);
      }
      if (observed.status !== 'ok') {
        // sync_incomplete is retryable (the data may still arrive); the rest
        // are not days that can be scored now. Either way never score past it.
        const retryable = observed.status === 'sync_incomplete';
        return stop(retryable ? 'failed' : 'skipped', observed.status, retryable, day);
      }

      let stored;
      try {
        stored = await storedForDay(client, uid, normalizeTime(observed.window.end));
      } catch (err) {
        return stop('failed', err.code || 'results_read_failed', true, day);
      }

      let scoredThisDay = 0;
      for (const metric of observed.metrics) {
        if (!metric.scoreable) { skip(report, metric.reason); continue; }
        const obs = metric.observation;
        const problem = observationProblem(day, observed, metric, baselineByKey, baselineEndMs, tz);
        if (problem) { skip(report, problem); continue; }

        const detectionKey = detectionActivityType(obs.activityType, obs.metricKey);
        if (stored.has(detectionKey)) {
          report.metrics_already_scored += 1;
          // Repair: a stored anomaly whose persistence evaluation failed
          // earlier left no episode behind. Re-deriving is always safe.
          const rules = rulesFor(opts.persistenceConfig, detectionKey);
          if (COUNTED_LEVELS.includes(stored.get(detectionKey)) && rules.countedLevels.includes(stored.get(detectionKey))) {
            const repaired = await evaluatePersistence(client, { userId: uid, activityType: detectionKey }, {
              config: opts.persistenceConfig, now: () => opts.now,
            });
            if (!repaired.evaluated) { report.metrics_failed += 1; return stop('failed', 'persistence_repair_failed', true, day); }
            if (repaired.changed) report.persistence_repaired += 1;
          }
          continue;
        }

        let result;
        try {
          result = await scoreBaselineObservation(client, obs, {
            now: opts.now,
            statisticalConfig: opts.statisticalConfig,
            anomalyConfig: opts.anomalyConfig,
            persistenceConfig: opts.persistenceConfig,
          });
        } catch (err) {
          report.metrics_failed += 1;
          return stop('failed', err instanceof TypeError ? 'scoring_input_rejected' : 'scoring_failed', !(err instanceof TypeError), day);
        }

        if (!result.scored) {
          // The baseline changed or became unusable between the two reads.
          skip(report, result.reason);
          continue;
        }
        const outcome = result.outcome;
        if (!outcome.processed) {
          report.metrics_failed += 1;
          // A database error (storing or evaluating) is retryable and stops
          // this user at this day; a result that cannot be stored for data
          // reasons (no identity, no event time) only skips that metric.
          if (outcome.reason === 'db_error') return stop('failed', `score_db_error_${outcome.stage || 'store'}`, true, day);
          report.metrics_failed -= 1;
          skip(report, `score_${outcome.reason || 'not_processed'}`);
          continue;
        }
        report.metrics_scored += 1;
        scoredThisDay += 1;
        bump(report.levels, result.anomaly.anomaly_level);
        if (!result.persistence_reachable) report.persistence_unreachable_metrics += 1;
        if (result.anomaly.anomaly_level !== ANOMALY_LEVEL.NORMAL && !COUNTED_LEVELS.includes(result.anomaly.anomaly_level)) {
          report.unclassified += 1;
        }
      }
      if (scoredThisDay > 0) report.days_scored += 1;
    }
    return report;
  } catch (err) {
    // getStatisticalInputs / results reads: a database or contract failure.
    if (err instanceof RetryableError) return stop('failed', err.code, true);
    if (err && err.name === 'UebaInputError') return stop('skipped', 'input_rejected', false);
    return stop('failed', 'unexpected_failure', true);
  }
}

// ---------------------------------------------------------------------
// A batch of users
// ---------------------------------------------------------------------

async function discoverReadyUsers(client, opts) {
  let b = client.from(BASELINES_TABLE).select('user_id').eq('status', 'ready');
  if (opts.afterUserId !== undefined) b = b.gt('user_id', opts.afterUserId);
  b = b.order('user_id', { ascending: true }).limit(opts.batch);
  const rows = await readRows(b, 'baseline_list_failed');
  return rows.map((r) => r.user_id).filter((u) => typeof u === 'string' && u.length > 0 && u.length <= MAX_DETECTION_ID);
}

// One pass over a bounded batch of users with a ready baseline.
//   options: { now, batchSize, afterUserId (resume cursor), userIds (explicit),
//              observationConfig, anomalyConfig, persistenceConfig,
//              statisticalConfig, logger }
// -> { ok, ...totals, users: [{ index, status, ... }], next_cursor, more }
// ok is false only when the run could not even start (user list unreadable)
// or when any user failed. Never throws for data or database conditions.
async function runDailyDetection(client, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const opts = resolveOptions(options);
  opts.__resolved = true;
  const totals = newTotals();
  const users = [];

  let ids;
  try {
    ids = opts.userIds ? [...new Set(opts.userIds)] : await discoverReadyUsers(client, opts);
  } catch (err) {
    log(opts, 'run_failed', { reason: err.code || 'baseline_list_failed' });
    return { ok: false, started: false, reason: err.code || 'baseline_list_failed', ...totals, users, next_cursor: opts.afterUserId || null, more: false };
  }

  let interrupted = false;
  for (const id of ids) {
    // Graceful shutdown: finish the user in hand, start no new one.
    if (opts.shouldStop && opts.shouldStop()) { interrupted = true; break; }
    totals.users_considered += 1;
    const report = await processUserDays(client, id, opts);
    users.push({ index: users.length, ...report });
    if (report.status === 'failed') totals.users_failed += 1;
    else if (report.status === 'skipped') totals.users_skipped += 1;
    else totals.users_completed += 1;
    mergeUser(totals, report);
    log(opts, 'user_done', {
      status: report.status, reason: report.stopped_reason, scored: report.metrics_scored,
      already: report.metrics_already_scored, skipped: report.metrics_skipped, failed: report.metrics_failed,
    });
  }

  const full = !opts.userIds && ids.length === opts.batch;
  const result = {
    ok: totals.users_failed === 0 && !interrupted,
    started: true,
    interrupted,
    ...totals,
    users,
    next_cursor: full ? ids[ids.length - 1] : null,
    more: full || interrupted,
  };
  log(opts, 'run_done', {
    users: totals.users_considered, completed: totals.users_completed, skipped: totals.users_skipped, failed: totals.users_failed,
    scored: totals.metrics_scored, already: totals.metrics_already_scored, unclassified: totals.unclassified,
  });
  return result;
}

module.exports = {
  runDailyDetection,
  processUserDays,
  baselineRowProblem,
  observationProblem,
  resolveOptions,
  persistenceReachableDaily,
  COUNTED_LEVELS,
  isValidDay,
};