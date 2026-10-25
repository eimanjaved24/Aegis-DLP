// UEBA-Lite anomaly detection (Round 2).
//
//   detectAnomaly(statisticalResult, { config, now }) -> anomaly result
//
// Input is the result of analyzeBehavior() (Round 1). This file never
// computes a z-score or any other statistic: it reads the score Round 1
// already produced and compares its magnitude to configured thresholds.
//
// Classification (only for statistical_status VALID):
//     |primary_score| <  suspicious                -> NORMAL
//     suspicious <= |primary_score| < anomalous    -> SUSPICIOUS
//     |primary_score| >= anomalous                 -> ANOMALOUS
// Comparisons are exact (no epsilon). The lower bound of each band is
// inclusive. Beware that floating point decides what "exactly 3" is: a score
// that is mathematically 3 but computed as 2.9999999999999996 is SUSPICIOUS.
//
// Both directions count: -3.4 is as anomalous as +3.4. The signed score and
// the direction (above/below) are kept in the result.
//
// Not classified, never anomalous by default:
//     INSUFFICIENT_DATA  no reliable baseline yet (warm-up)
//     ZERO_VARIANCE      baseline is constant; z is undefined. Deviation and
//                        direction are kept so a later round can decide what
//                        "differs from a perfectly constant baseline" means
//     INVALID_INPUT      bad/missing/non-finite statistics, or a malformed
//                        statistical result
// These levels are reported as such and carry a `reason` code.
//
// No risk score, no alert severity, no persistence-level logic lives here:
// anomaly level and security-alert severity stay separate concepts.
//
// Pure and deterministic given the injected clock. Never throws on bad DATA
// (INVALID_INPUT); it only throws TypeError for a bad config or clock.
// No logging; callers log level/reason codes, never values.

'use strict';

const { STATISTICAL_STATUS, METHOD, isValidId, isPlainObject } = require('./contract');
const {
  ANOMALY_LEVEL,
  DEFAULT_ANOMALY_CONFIG,
  resolveAnomalyConfig,
  thresholdsFor,
} = require('./anomalyConfig');

const DIRECTIONS = Object.freeze(['above', 'below', 'equal']);

function resolveClock(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('ueba options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new TypeError('ueba options.now must return a valid Date');
  }
  return value.toISOString();
}

function numberOrNull(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function stringIfValid(value) {
  return isValidId(value) ? value : null;
}

function isoOrNull(value) {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value)) ? value : null;
}

function windowOrNull(value) {
  if (!isPlainObject(value)) return null;
  const start = isoOrNull(value.start);
  const end = isoOrNull(value.end);
  return start && end ? Object.freeze({ start, end }) : null;
}

// Every result has the same keys, so consumers never branch on shape.
function build(fields) {
  return Object.freeze({
    user_id: null,
    activity_type: null,
    observed_value: null,
    observed_at: null,
    observation_window: null,
    baseline_mean: null,
    baseline_standard_deviation: null,
    sample_count: null,
    deviation: null,
    deviation_direction: null,
    z_score: null,
    method: null,
    primary_score: null,
    absolute_score: null,
    anomaly_level: ANOMALY_LEVEL.INVALID_INPUT,
    threshold_used: null,
    statistical_status: null,
    reason: null,
    calculated_at: null,
    ...fields,
  });
}

// Only echoes values that are well-formed and finite, so a malformed input
// can never smuggle NaN/Infinity or junk identities into the output.
function echo(stat) {
  return {
    user_id: stringIfValid(stat.user_id),
    activity_type: stringIfValid(stat.activity_type),
    observed_value: numberOrNull(stat.observed_value),
    observed_at: isoOrNull(stat.observed_at),
    observation_window: windowOrNull(stat.observation_window),
    baseline_mean: numberOrNull(stat.baseline_mean),
    baseline_standard_deviation: numberOrNull(stat.baseline_standard_deviation),
    sample_count: Number.isSafeInteger(stat.sample_count) ? stat.sample_count : null,
    deviation: numberOrNull(stat.deviation),
    deviation_direction: DIRECTIONS.includes(stat.deviation_direction) ? stat.deviation_direction : null,
    z_score: numberOrNull(stat.z_score),
    method: Object.values(METHOD).includes(stat.method) ? stat.method : null,
  };
}

function classify(absoluteScore, pair) {
  if (absoluteScore >= pair.anomalous) return ANOMALY_LEVEL.ANOMALOUS;
  if (absoluteScore >= pair.suspicious) return ANOMALY_LEVEL.SUSPICIOUS;
  return ANOMALY_LEVEL.NORMAL;
}

function detectAnomaly(statisticalResult, options = {}) {
  if (options === null || typeof options !== 'object') throw new TypeError('ueba options must be an object');
  const config = options.config === undefined ? DEFAULT_ANOMALY_CONFIG : resolveAnomalyConfig(options.config);
  const calculatedAt = resolveClock(options.now);

  if (!isPlainObject(statisticalResult)) {
    return build({ reason: 'statistical_result.not_an_object', calculated_at: calculatedAt });
  }
  const stat = statisticalResult;
  const base = echo(stat);

  switch (stat.statistical_status) {
    case STATISTICAL_STATUS.INSUFFICIENT_DATA:
      return build({
        ...base,
        anomaly_level: ANOMALY_LEVEL.INSUFFICIENT_DATA,
        statistical_status: STATISTICAL_STATUS.INSUFFICIENT_DATA,
        reason: 'baseline_not_reliable_yet',
        calculated_at: calculatedAt,
      });
    case STATISTICAL_STATUS.ZERO_VARIANCE:
      return build({
        ...base,
        anomaly_level: ANOMALY_LEVEL.ZERO_VARIANCE,
        statistical_status: STATISTICAL_STATUS.ZERO_VARIANCE,
        reason: 'zero_variance_not_classified',
        calculated_at: calculatedAt,
      });
    case STATISTICAL_STATUS.INVALID_INPUT:
      return build({
        ...base,
        anomaly_level: ANOMALY_LEVEL.INVALID_INPUT,
        statistical_status: STATISTICAL_STATUS.INVALID_INPUT,
        reason: 'statistical_result_invalid',
        calculated_at: calculatedAt,
      });
    case STATISTICAL_STATUS.VALID:
      break;
    default:
      // Missing or unknown status: refuse to guess.
      return build({ ...base, reason: 'statistical_status.unrecognized', calculated_at: calculatedAt });
  }

  // VALID: everything the classification depends on must be well-formed.
  const method = Object.values(METHOD).includes(stat.method) ? stat.method : null;
  const score = numberOrNull(stat.primary_score);
  let reason = null;
  if (!isValidId(stat.user_id)) reason = 'statistical_result.user_id.invalid';
  else if (!isValidId(stat.activity_type)) reason = 'statistical_result.activity_type.invalid';
  else if (method === null) reason = 'statistical_result.method.invalid';
  else if (score === null) reason = 'statistical_result.primary_score.not_finite';
  if (reason !== null) {
    return build({
      ...base,
      anomaly_level: ANOMALY_LEVEL.INVALID_INPUT,
      statistical_status: STATISTICAL_STATUS.VALID,
      reason,
      calculated_at: calculatedAt,
    });
  }

  const pair = thresholdsFor(config, stat.activity_type, method);
  const absoluteScore = Math.abs(score);
  return build({
    ...base,
    primary_score: score,
    absolute_score: absoluteScore,
    anomaly_level: classify(absoluteScore, pair),
    threshold_used: Object.freeze({
      method,
      suspicious: pair.suspicious,
      anomalous: pair.anomalous,
      source: pair.source,
    }),
    statistical_status: STATISTICAL_STATUS.VALID,
    calculated_at: calculatedAt,
  });
}

module.exports = { detectAnomaly };
