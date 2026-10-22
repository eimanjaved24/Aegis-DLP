// UEBA-Lite persistent anomaly detection (Round 3).
//
//   processAnomaly(supabase, anomalyResult, { config, now })   one new result
//   evaluatePersistence(supabase, { userId, activityType })    one user+activity
//   evaluateOpenPersistence(supabase, { limit })               scheduled sweep
//   getPersistenceState(supabase, userId, { ... })             read a user
//   listActivePersistentAnomalies(supabase, { ... })           read PERSISTENT
//   getAnomalyActivity(supabase, { userId, ... })              count in window
//
// Input is the result of detectAnomaly() (Round 2). This file never computes
// a z-score and never decides what is anomalous: it reads the level Round 2
// already produced. It also does not raise alerts, score users or escalate.
//
// Reliability model
//   * The anomaly result is stored first (idempotent: one row per user,
//     activity and observation time; the first classification wins), then
//     public.ueba_evaluate_persistence() (migration 0040) re-derives the
//     episode from the stored rows in ONE transaction. The count is never
//     incremented, so duplicates, replays, out-of-order delivery and process
//     restarts cannot change it. No state is kept in this process.
//   * If storing succeeds and evaluating fails, nothing is lost: the result
//     is on record and the next evaluation (a later event, or the sweep)
//     repairs the episode. processAnomaly reports that case explicitly
//     (stage 'evaluate') so the caller can retry; retrying is always safe.
//   * Bad DATA never throws: it returns { processed: false, reason }. Only
//     programmer errors (bad options, bad query arguments) throw TypeError.
//   * Logging is the caller's: reason/stage codes, never values.

'use strict';

const { isValidId, isPlainObject, normalizeTime } = require('./contract');
const { ANOMALY_LEVEL } = require('./anomalyConfig');
const { anomalyResultToRow, saveAnomalyResult, TABLE: RESULTS_TABLE } = require('./anomalyStore');
const {
  PERSISTENCE_STATUS,
  OPEN_STATUSES,
  DEFAULT_PERSISTENCE_CONFIG,
  resolvePersistenceConfig,
  rulesFor,
} = require('./persistenceConfig');

const TABLE = 'ueba_persistent_anomalies';
const EVALUATE_FUNCTION = 'ueba_evaluate_persistence';

const TRANSITION = Object.freeze({
  CREATED: 'created',
  BECAME_PERSISTENT: 'became_persistent',
  UPDATED: 'updated',
  RECOVERED: 'recovered',
  EXPIRED: 'expired',
});

// The exact shape of a persistence record handed to the next round.
const PERSISTENCE_RECORD_FIELDS = Object.freeze([
  'persistence_id',
  'user_id',
  'activity_type',
  'status',
  'is_active',
  'is_persistent',
  'first_detected_at',
  'last_detected_at',
  'became_persistent_at',
  'closed_at',
  'close_reason',
  'observation_window_start',
  'observation_window_end',
  'window_seconds',
  'persistence_threshold',
  'min_distinct_periods',
  'qualifying_anomaly_count',
  'anomalous_count',
  'suspicious_count',
  'distinct_period_count',
  'total_anomaly_count',
  'latest_anomaly_level',
  'latest_anomaly_result_id',
  'created_at',
  'updated_at',
]);

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1000;
const DEFAULT_SWEEP_LIMIT = 200;

function resolveClock(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('ueba options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new TypeError('ueba options.now must return a valid Date');
  }
  return value.toISOString();
}

function resolveConfigOption(config) {
  return config === undefined ? DEFAULT_PERSISTENCE_CONFIG : resolvePersistenceConfig(config);
}

function checkOptions(options) {
  if (options === null || typeof options !== 'object') throw new TypeError('ueba options must be an object');
}

function checkLimit(limit, fallback) {
  const value = limit === undefined ? fallback : limit;
  if (!Number.isInteger(value) || value < 1 || value > MAX_LIMIT) {
    throw new TypeError(`limit must be an integer between 1 and ${MAX_LIMIT}`);
  }
  return value;
}

function toIsoOrNull(value) {
  if (value === null || value === undefined) return null;
  const time = new Date(value);
  return Number.isNaN(time.getTime()) ? null : time.toISOString();
}

// Database row -> the record the next round consumes. Times are ISO 8601 UTC.
function toPersistenceRecord(row) {
  if (!isPlainObject(row)) return null;
  const open = OPEN_STATUSES.includes(row.status);
  return Object.freeze({
    persistence_id: row.id,
    user_id: row.user_id,
    activity_type: row.activity_type,
    status: row.status,
    is_active: open,
    is_persistent: row.status === PERSISTENCE_STATUS.PERSISTENT,
    first_detected_at: toIsoOrNull(row.first_detected_at),
    last_detected_at: toIsoOrNull(row.last_detected_at),
    became_persistent_at: toIsoOrNull(row.became_persistent_at),
    closed_at: toIsoOrNull(row.closed_at),
    close_reason: row.close_reason === undefined ? null : row.close_reason,
    observation_window_start: toIsoOrNull(row.observation_window_start),
    observation_window_end: toIsoOrNull(row.observation_window_end),
    window_seconds: row.window_seconds,
    persistence_threshold: row.persistence_threshold,
    min_distinct_periods: row.min_distinct_periods,
    qualifying_anomaly_count: row.qualifying_anomaly_count,
    anomalous_count: row.anomalous_count,
    suspicious_count: row.suspicious_count,
    distinct_period_count: row.distinct_period_count,
    total_anomaly_count: row.total_anomaly_count,
    latest_anomaly_level: row.latest_anomaly_level,
    latest_anomaly_result_id: row.latest_anomaly_result_id === undefined ? null : row.latest_anomaly_result_id,
    created_at: toIsoOrNull(row.created_at),
    updated_at: toIsoOrNull(row.updated_at),
  });
}

function failure(reason, extra = {}) {
  return {
    processed: false,
    stored: false,
    evaluated: false,
    reason,
    transition: null,
    changed: false,
    persistence: null,
    ...extra,
  };
}

// One evaluation of one user + activity. Returns { ok, ... } and never throws
// on database trouble.
async function runEvaluation(supabase, userId, activityType, nowIso, rules) {
  const { data, error } = await supabase.rpc(EVALUATE_FUNCTION, {
    p_user_id: userId,
    p_activity_type: activityType,
    p_now: nowIso,
    p_window_seconds: rules.windowSeconds,
    p_min_anomalies: rules.minAnomalies,
    p_counted_levels: [...rules.countedLevels],
    p_recovery_normals: rules.recoveryNormalObservations,
    p_period_seconds: rules.periodSeconds,
    p_min_distinct_periods: rules.minDistinctPeriods,
  });
  if (error) return { ok: false, error: error.message || 'rpc_error' };
  if (!isPlainObject(data) || typeof data.changed !== 'boolean') return { ok: false, error: 'bad_rpc_response' };
  return {
    ok: true,
    changed: data.changed,
    transition: data.transition === undefined ? null : data.transition,
    persistence: data.episode ? toPersistenceRecord(data.episode) : null,
  };
}

// Stores a Round 2 result and updates the persistence episode it belongs to.
// options: { config, now, sourceEventId }
async function processAnomaly(supabase, anomalyResult, options = {}) {
  checkOptions(options);
  const config = resolveConfigOption(options.config);
  const nowIso = resolveClock(options.now);

  if (!isPlainObject(anomalyResult)) return failure('not_an_anomaly_result');
  if (!Object.values(ANOMALY_LEVEL).includes(anomalyResult.anomaly_level)) return failure('invalid_anomaly_status');
  const { row, reason } = anomalyResultToRow(anomalyResult, { sourceEventId: options.sourceEventId });
  if (row === null) return failure(reason);

  const saved = await saveAnomalyResult(supabase, anomalyResult, { sourceEventId: options.sourceEventId });
  if (!saved.saved) return failure(saved.reason, { stage: 'store', error: saved.error });

  const level = anomalyResult.anomaly_level;
  const rules = rulesFor(config, row.activity_type);
  const classified = level === ANOMALY_LEVEL.NORMAL || level === ANOMALY_LEVEL.SUSPICIOUS || level === ANOMALY_LEVEL.ANOMALOUS;
  const relevant = level === ANOMALY_LEVEL.NORMAL || rules.countedLevels.includes(level);
  if (!relevant) {
    // Stored (Round 2 keeps every level) but it can neither count nor recover.
    return {
      processed: true,
      stored: true,
      evaluated: false,
      reason: classified ? 'level_not_counted' : 'unclassified_level',
      transition: null,
      changed: false,
      persistence: null,
    };
  }

  const evaluation = await runEvaluation(supabase, row.user_id, row.activity_type, nowIso, rules);
  if (!evaluation.ok) {
    // The result is stored; a retry or the next sweep repairs the episode.
    return failure('db_error', { stored: true, stage: 'evaluate', error: evaluation.error });
  }
  return {
    processed: true,
    stored: true,
    evaluated: true,
    reason: null,
    transition: evaluation.transition,
    changed: evaluation.changed,
    persistence: evaluation.persistence,
  };
}

// Re-evaluates one user + activity as of now: the expiry/recovery check used
// by the scheduled sweep and available to any caller.
async function evaluatePersistence(supabase, key, options = {}) {
  checkOptions(options);
  if (!isPlainObject(key) || !isValidId(key.userId)) throw new TypeError('userId is required');
  if (!isValidId(key.activityType)) throw new TypeError('activityType is required');
  const config = resolveConfigOption(options.config);
  const nowIso = resolveClock(options.now);
  const rules = rulesFor(config, key.activityType);

  const evaluation = await runEvaluation(supabase, key.userId, key.activityType, nowIso, rules);
  if (!evaluation.ok) return { evaluated: false, reason: 'db_error', error: evaluation.error, transition: null, changed: false, persistence: null };
  return {
    evaluated: true,
    reason: null,
    transition: evaluation.transition,
    changed: evaluation.changed,
    persistence: evaluation.persistence,
  };
}

// Scheduled evaluation of OPEN episodes (so a record never stays active just
// because no new event arrives). Bounded: at most `limit` episodes per call,
// oldest last detection first; those are exactly the ones about to age out.
// One failing episode does not stop the others.
async function evaluateOpenPersistence(supabase, options = {}) {
  checkOptions(options);
  const limit = checkLimit(options.limit, DEFAULT_SWEEP_LIMIT);
  const config = resolveConfigOption(options.config);
  const nowIso = resolveClock(options.now);

  const { data, error } = await supabase
    .from(TABLE)
    .select('user_id,activity_type')
    .in('status', [...OPEN_STATUSES])
    .order('last_detected_at', { ascending: true })
    .limit(limit);
  const summary = {
    listed: 0,
    evaluated: 0,
    changed: 0,
    failed: 0,
    transitions: Object.fromEntries(Object.values(TRANSITION).map((t) => [t, 0])),
    error: null,
  };
  if (error) return { ...summary, error: error.message || 'db_error' };

  const keys = data || [];
  summary.listed = keys.length;
  for (const key of keys) {
    const rules = rulesFor(config, key.activity_type);
    const evaluation = await runEvaluation(supabase, key.user_id, key.activity_type, nowIso, rules);
    if (!evaluation.ok) {
      summary.failed += 1;
      if (summary.error === null) summary.error = evaluation.error;
      continue;
    }
    summary.evaluated += 1;
    if (evaluation.changed) summary.changed += 1;
    if (evaluation.transition) summary.transitions[evaluation.transition] += 1;
  }
  return summary;
}

// Persistence records of one user, newest episode first. Bounded.
// query: { activityType, statuses, limit }
async function getPersistenceState(supabase, userId, query = {}) {
  if (!isValidId(userId)) throw new TypeError('userId is required');
  checkOptions(query);
  const { activityType, statuses } = query;
  if (activityType !== undefined && !isValidId(activityType)) throw new TypeError('activityType is invalid');
  if (statuses !== undefined) {
    if (!Array.isArray(statuses) || statuses.length === 0
      || !statuses.every((s) => Object.values(PERSISTENCE_STATUS).includes(s))) {
      throw new TypeError('statuses must be a non-empty array of persistence statuses');
    }
  }
  const limit = checkLimit(query.limit, DEFAULT_LIMIT);

  let builder = supabase.from(TABLE).select('*').eq('user_id', userId);
  if (activityType !== undefined) builder = builder.eq('activity_type', activityType);
  if (statuses !== undefined) builder = builder.in('status', statuses);
  builder = builder.order('first_detected_at', { ascending: false }).limit(limit);

  const { data, error } = await builder;
  if (error) return { records: [], error: error.message || 'db_error' };
  return { records: (data || []).map(toPersistenceRecord), error: null };
}

// Episodes that are PERSISTENT right now (optionally TRACKING too), most
// recently detected first. Bounded. Reads the stored state; run the sweep
// first if it must reflect elapsed time.
// query: { activityType, includeTracking, limit }
async function listActivePersistentAnomalies(supabase, query = {}) {
  checkOptions(query);
  const { activityType } = query;
  if (activityType !== undefined && !isValidId(activityType)) throw new TypeError('activityType is invalid');
  const limit = checkLimit(query.limit, DEFAULT_LIMIT);
  const includeTracking = query.includeTracking === true;

  let builder = supabase.from(TABLE).select('*');
  builder = includeTracking
    ? builder.in('status', [...OPEN_STATUSES])
    : builder.eq('status', PERSISTENCE_STATUS.PERSISTENT);
  if (activityType !== undefined) builder = builder.eq('activity_type', activityType);
  builder = builder.order('last_detected_at', { ascending: false }).limit(limit);

  const { data, error } = await builder;
  if (error) return { records: [], error: error.message || 'db_error' };
  return { records: (data || []).map(toPersistenceRecord), error: null };
}

// "How many independent anomalous observations in the last <window>, and when
// was the latest one?" Counts stored observations (one row per user, activity
// and time), so a duplicate delivery is one observation. Window: lower bound
// exclusive, upper inclusive, same as the persistence rule.
// query: { userId, activityType, windowSeconds, levels, now }
async function getAnomalyActivity(supabase, query = {}) {
  checkOptions(query);
  const { userId, activityType, windowSeconds } = query;
  if (!isValidId(userId)) throw new TypeError('userId is required');
  if (activityType !== undefined && !isValidId(activityType)) throw new TypeError('activityType is invalid');
  if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 2592000) {
    throw new TypeError('windowSeconds must be an integer between 1 and 2592000');
  }
  const levels = query.levels === undefined ? [ANOMALY_LEVEL.ANOMALOUS] : query.levels;
  if (!Array.isArray(levels) || levels.length === 0
    || !levels.every((l) => l === ANOMALY_LEVEL.SUSPICIOUS || l === ANOMALY_LEVEL.ANOMALOUS)) {
    throw new TypeError('levels must be a non-empty array of SUSPICIOUS and/or ANOMALOUS');
  }
  const nowIso = resolveClock(query.now);
  const windowStart = normalizeTime(new Date(Date.parse(nowIso) - windowSeconds * 1000).toISOString());

  let builder = supabase
    .from(RESULTS_TABLE)
    .select('occurred_at', { count: 'exact' })
    .eq('user_id', userId);
  if (activityType !== undefined) builder = builder.eq('activity_type', activityType);
  builder = builder
    .in('anomaly_level', levels)
    .gt('occurred_at', windowStart)
    .lte('occurred_at', nowIso)
    .order('occurred_at', { ascending: false })
    .limit(1);

  const { data, error, count } = await builder;
  if (error) return { count: null, most_recent_at: null, window_start: windowStart, window_end: nowIso, error: error.message || 'db_error' };
  const newest = data && data.length > 0 ? toIsoOrNull(data[0].occurred_at) : null;
  return {
    count: Number.isInteger(count) ? count : (data || []).length,
    most_recent_at: newest,
    window_start: windowStart,
    window_end: nowIso,
    error: null,
  };
}

module.exports = {
  TABLE,
  EVALUATE_FUNCTION,
  TRANSITION,
  PERSISTENCE_RECORD_FIELDS,
  DEFAULT_LIMIT,
  MAX_LIMIT,
  DEFAULT_SWEEP_LIMIT,
  toPersistenceRecord,
  processAnomaly,
  evaluatePersistence,
  evaluateOpenPersistence,
  getPersistenceState,
  listActivePersistentAnomalies,
  getAnomalyActivity,
};
