// UEBA-Lite integration: baseline statistics -> anomaly detection.
//
//   detectionActivityType(activityType, metricKey)            the detection key
//   buildDetectionInputs(row, { observedValue, window, now })  pure mapping
//   persistenceReachableDaily(rules)                           config sanity
//   scoreBaselineObservation(client, observation, options)     one full pass
//
// Connects the two halves without changing either of them:
//
//   baseline side   getStatisticalInputs() (baseline/service.js): one row per
//                   (activity_type, metric_key) of a READY baseline or module;
//                   mean and sample standard deviation of a DAILY count over
//                   whole local days in the baseline's time zone; sample_count
//                   = number of days behind them.
//   detection side  analyzeBehavior() -> detectAnomaly() -> processAnomaly():
//                   one (user_id, activity_type) per observation; anomaly rows
//                   are unique per (user_id, activity_type, occurred_at) and a
//                   persistence episode is per (user_id, activity_type).
//
// What this file decides, and why:
//   * The detection activity type is the baseline activity_type for its
//     'total' metric and '<activity_type>:<metric_key>' for a breakdown
//     metric, so two metrics of one activity never share an anomaly row or an
//     episode. Ids longer than the detection limit (128) keep a prefix plus a
//     stable hash, so the key is the same on every run.
//   * The observation is ONE whole, completed local day of the baseline's time
//     zone that starts at or after the end of the baseline window: a day the
//     baseline was computed from is never scored against itself.
//   * occurred_at is that day's end, so re-scoring a day is idempotent (the
//     anomaly store keeps the first classification and persistence re-derives
//     its counts from stored rows).
//   * A baseline row without a standard deviation is refused, never treated as
//     zero variance.
//
// What it does not do: compute the observed value (the caller supplies the
// day's count for that metric, counted exactly as the baseline counts it --
// no producer for that exists yet), schedule anything, score users, alert or
// escalate.

'use strict';

const crypto = require('node:crypto');
const { analyzeBehavior } = require('./analyzeBehavior');
const { detectAnomaly } = require('./anomalyDetector');
const { processAnomaly } = require('./persistentAnomaly');
const { normalizeTime, isFiniteNumber } = require('./contract');
const { DEFAULT_PERSISTENCE_CONFIG, resolvePersistenceConfig, rulesFor } = require('./persistenceConfig');

const MAX_DETECTION_ID = 128;
const TOTAL_METRIC = 'total';
const DAY_SECONDS = 86400;
// A local day is 23-25 hours long across DST changes.
const MIN_DAY_MS = 23 * 3600 * 1000;
const MAX_DAY_MS = 25 * 3600 * 1000;

function detectionActivityType(activityType, metricKey) {
  const key = metricKey === TOTAL_METRIC ? activityType : `${activityType}:${metricKey}`;
  if (key.length <= MAX_DETECTION_ID) return key;
  const hash = crypto.createHash('sha256').update(key).digest('hex').slice(0, 16);
  return `${key.slice(0, MAX_DETECTION_ID - hash.length - 1)}#${hash}`;
}

// Seconds since local midnight of an instant in an IANA time zone.
function localSecondsOfDay(iso, tz) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, hourCycle: 'h23', hour: '2-digit', minute: '2-digit', second: '2-digit',
  }).formatToParts(new Date(iso));
  const get = (type) => Number(parts.find((p) => p.type === type).value);
  return get('hour') * 3600 + get('minute') * 60 + get('second');
}

function isLocalMidnight(iso, tz) {
  try {
    return new Date(iso).getUTCMilliseconds() === 0 && localSecondsOfDay(iso, tz) === 0;
  } catch (_) {
    return false; // unknown time zone
  }
}

// Maps one getStatisticalInputs() row plus the observed day to the
// analyzeBehavior() inputs. Never throws on bad data:
// -> { ok: true, detectionActivityType, observation, baseline } | { ok: false, reason }
function buildDetectionInputs(row, { observedValue, window, now } = {}) {
  if (row === null || typeof row !== 'object' || typeof row.user_id !== 'string'
      || typeof row.activity_type !== 'string' || typeof row.metric_key !== 'string') {
    return { ok: false, reason: 'baseline_row_invalid' };
  }
  if (row.user_id.length > MAX_DETECTION_ID) return { ok: false, reason: 'user_id_too_long' };
  if (!isFiniteNumber(row.baseline_standard_deviation)) return { ok: false, reason: 'baseline_stddev_missing' };

  const bw = row.observation_window || {};
  const baselineStart = normalizeTime(bw.start);
  const baselineEnd = normalizeTime(bw.end);
  if (baselineStart === null || baselineEnd === null || typeof bw.tz !== 'string') {
    return { ok: false, reason: 'baseline_window_invalid' };
  }

  const start = window ? normalizeTime(window.start) : null;
  const end = window ? normalizeTime(window.end) : null;
  if (start === null || end === null) return { ok: false, reason: 'window_invalid' };
  const span = Date.parse(end) - Date.parse(start);
  if (span < MIN_DAY_MS || span > MAX_DAY_MS || !isLocalMidnight(start, bw.tz) || !isLocalMidnight(end, bw.tz)) {
    return { ok: false, reason: 'window_not_one_local_day' };
  }
  if (Date.parse(start) < Date.parse(baselineEnd)) return { ok: false, reason: 'window_inside_baseline' };
  if (now instanceof Date && Date.parse(end) > now.getTime()) return { ok: false, reason: 'day_not_complete' };

  const activityType = detectionActivityType(row.activity_type, row.metric_key);
  return {
    ok: true,
    detectionActivityType: activityType,
    observation: {
      user_id: row.user_id,
      activity_type: activityType,
      observed_value: observedValue,
      window: { start, end },
    },
    baseline: {
      user_id: row.user_id,
      activity_type: activityType,
      baseline_mean: row.baseline_mean,
      baseline_standard_deviation: row.baseline_standard_deviation,
      sample_count: row.sample_count,
      baseline_window: { start: baselineStart, end: baselineEnd },
    },
  };
}

// Can `rules` ever reach PERSISTENT when one observation arrives per day (at
// each day's end)? k such observations fit in the window (now - W, now] only
// when W > (k - 1) days. The defaults (24 h, 3 anomalies) assume sub-daily
// observations and can never be met by daily baselines.
function persistenceReachableDaily(rules) {
  return rules.windowSeconds > (rules.minAnomalies - 1) * DAY_SECONDS;
}

// Scores one completed day of one baseline metric and records the outcome.
//   observation: { userId, activityType, metricKey, observedValue, window: { start, end } }
//   options:     { now: Date, statisticalConfig, anomalyConfig, persistenceConfig, sourceEventId }
// The caller passes the same persistence config the sweeper uses (both read
// the UEBA_PERSISTENCE_* environment in production).
// -> { scored: false, reason, ... } | { scored: true, detection_activity_type,
//      persistence_reachable, statistical, anomaly, outcome }
// Throws only for programmer errors (bad ids/filters, bad options), like the
// layers it calls.
async function scoreBaselineObservation(client, observation, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const o = observation || {};
  const now = options.now || new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('options.now must be a valid Date');
  const clock = () => now;
  // Loaded here, not at module load: the baseline layer pulls in the
  // service-role client, which needs the server environment.
  const { getStatisticalInputs } = require('./baseline/service');

  const inputs = await getStatisticalInputs(o.userId, { activityType: o.activityType, metricKey: o.metricKey }, { client });
  if (!inputs) return { scored: false, reason: 'no_baseline' };
  const row = inputs.statistics.find((r) => r.activity_type === o.activityType && r.metric_key === o.metricKey);
  if (!row) {
    const mod = inputs.modules.find((m) => m.activity_type === o.activityType);
    return {
      scored: false,
      reason: 'baseline_not_ready',
      baseline_status: inputs.status,
      module_status: mod ? mod.status : null,
    };
  }

  const built = buildDetectionInputs(row, { observedValue: o.observedValue, window: o.window, now });
  if (!built.ok) return { scored: false, reason: built.reason };

  const persistenceConfig = options.persistenceConfig === undefined
    ? DEFAULT_PERSISTENCE_CONFIG
    : resolvePersistenceConfig(options.persistenceConfig);
  const statistical = analyzeBehavior(built.observation, built.baseline, { config: options.statisticalConfig, now: clock });
  const anomaly = detectAnomaly(statistical, { config: options.anomalyConfig, now: clock });
  const outcome = await processAnomaly(client, anomaly, {
    config: persistenceConfig, now: clock, sourceEventId: options.sourceEventId,
  });
  return {
    scored: true,
    detection_activity_type: built.detectionActivityType,
    persistence_reachable: persistenceReachableDaily(rulesFor(persistenceConfig, built.detectionActivityType)),
    statistical,
    anomaly,
    outcome,
  };
}

module.exports = {
  TOTAL_METRIC,
  detectionActivityType,
  buildDetectionInputs,
  persistenceReachableDaily,
  scoreBaselineObservation,
};
