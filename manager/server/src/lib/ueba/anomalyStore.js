// UEBA-Lite anomaly results -- storage primitives (Round 2).
//
// Saves detectAnomaly() results into public.ueba_anomaly_results
// (migration 0039) and reads them back with a bounded query. That is all.
// Counting anomalies, windows like "last X hours", consecutive-streak logic
// and the like belong to the persistent-anomaly round and are NOT here.
//
// Uses the server's supabase-js (service-role) client, passed in by the
// caller like every other server module. It writes with
// ON CONFLICT (user_id, activity_type, occurred_at) DO NOTHING, so saving the
// same observation twice never double-counts and never errors.
//
// Nothing is silently dropped: a result that cannot be stored (no identity,
// no event time) returns { saved: false, reason } so the caller can log it
// (codes only, never values, per the "[ueba]" console.error convention).

'use strict';

const { isValidId, normalizeTime } = require('./contract');
const { ANOMALY_LEVEL } = require('./anomalyConfig');

const TABLE = 'ueba_anomaly_results';
const CONFLICT_KEY = 'user_id,activity_type,occurred_at';

const COLUMNS = Object.freeze([
  'id',
  'user_id',
  'activity_type',
  'occurred_at',
  'window_start',
  'window_end',
  'observed_value',
  'baseline_mean',
  'baseline_standard_deviation',
  'sample_count',
  'deviation',
  'deviation_direction',
  'z_score',
  'method',
  'primary_score',
  'absolute_score',
  'anomaly_level',
  'threshold_suspicious',
  'threshold_anomalous',
  'threshold_source',
  'reason',
  'source_event_id',
  'calculated_at',
  'created_at',
]);

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1000;

// Maps a detector result to a table row, or explains why it can't be one.
// The observation time is observed_at, else the end of the observation window.
function anomalyResultToRow(result, { sourceEventId = null } = {}) {
  if (result === null || typeof result !== 'object' || !Object.values(ANOMALY_LEVEL).includes(result.anomaly_level)) {
    return { row: null, reason: 'not_an_anomaly_result' };
  }
  if (!isValidId(result.user_id) || !isValidId(result.activity_type)) {
    return { row: null, reason: 'no_identity' };
  }
  const window = result.observation_window || null;
  const occurredAt = result.observed_at || (window && window.end) || null;
  if (!occurredAt || !result.calculated_at) return { row: null, reason: 'no_event_time' };

  const threshold = result.threshold_used || null;
  return {
    row: {
      user_id: result.user_id,
      activity_type: result.activity_type,
      occurred_at: occurredAt,
      window_start: window ? window.start : null,
      window_end: window ? window.end : null,
      observed_value: result.observed_value,
      baseline_mean: result.baseline_mean,
      baseline_standard_deviation: result.baseline_standard_deviation,
      sample_count: result.sample_count,
      deviation: result.deviation,
      deviation_direction: result.deviation_direction,
      z_score: result.z_score,
      method: result.method,
      primary_score: result.primary_score,
      absolute_score: result.absolute_score,
      anomaly_level: result.anomaly_level,
      threshold_suspicious: threshold ? threshold.suspicious : null,
      threshold_anomalous: threshold ? threshold.anomalous : null,
      threshold_source: threshold ? threshold.source : null,
      reason: result.reason ? String(result.reason).slice(0, 80) : null,
      source_event_id: sourceEventId,
      calculated_at: result.calculated_at,
    },
    reason: null,
  };
}

async function saveAnomalyResult(supabase, result, options) {
  const { row, reason } = anomalyResultToRow(result, options);
  if (row === null) return { saved: false, reason };

  const { error } = await supabase.from(TABLE).upsert(row, { onConflict: CONFLICT_KEY, ignoreDuplicates: true });
  if (error) return { saved: false, reason: 'db_error', error: error.message };
  return { saved: true, reason: null };
}

// Bounded read, newest first. userId is required: there is deliberately no
// "all users" unbounded scan. `to` is exclusive, `from` inclusive.
// Invalid arguments are programmer errors and throw TypeError.
async function listAnomalyResults(supabase, query = {}) {
  const { userId, activityType, levels, from, to } = query;
  if (!isValidId(userId)) throw new TypeError('userId is required');
  if (activityType !== undefined && !isValidId(activityType)) throw new TypeError('activityType is invalid');
  if (levels !== undefined) {
    if (!Array.isArray(levels) || levels.length === 0 || !levels.every((l) => Object.values(ANOMALY_LEVEL).includes(l))) {
      throw new TypeError('levels must be a non-empty array of anomaly levels');
    }
  }
  const fromIso = from === undefined ? null : normalizeTime(from);
  const toIso = to === undefined ? null : normalizeTime(to);
  if (from !== undefined && fromIso === null) throw new TypeError('from must be an ISO 8601 time with an offset');
  if (to !== undefined && toIso === null) throw new TypeError('to must be an ISO 8601 time with an offset');
  const limit = query.limit === undefined ? DEFAULT_LIMIT : query.limit;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIMIT) {
    throw new TypeError(`limit must be an integer between 1 and ${MAX_LIMIT}`);
  }

  let builder = supabase.from(TABLE).select(COLUMNS.join(',')).eq('user_id', userId);
  if (activityType !== undefined) builder = builder.eq('activity_type', activityType);
  if (levels !== undefined) builder = builder.in('anomaly_level', levels);
  if (fromIso !== null) builder = builder.gte('occurred_at', fromIso);
  if (toIso !== null) builder = builder.lt('occurred_at', toIso);
  builder = builder.order('occurred_at', { ascending: false }).limit(limit);

  const { data, error } = await builder;
  if (error) return { rows: [], error: error.message };
  return { rows: data || [], error: null };
}

module.exports = {
  TABLE,
  COLUMNS,
  DEFAULT_LIMIT,
  MAX_LIMIT,
  anomalyResultToRow,
  saveAnomalyResult,
  listAnomalyResults,
};
