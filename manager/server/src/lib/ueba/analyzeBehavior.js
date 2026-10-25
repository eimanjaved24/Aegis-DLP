// UEBA-Lite statistical foundation -- the service the anomaly detector calls.
//
//   analyzeBehavior(observation, baseline, { config, now }) -> result
//
// It compares ONE observation against ONE baseline and reports statistics:
// deviation, z-score, and the optional robust z / percentile rank. It does
// NOT decide whether anything is suspicious or anomalous; thresholds and
// severity belong to the anomaly-detection round, which reads this result.
//
// Guarantees:
//   - Pure and deterministic. The clock is injected (`now`), and
//     calculated_at is the only field that depends on it.
//   - Never throws on bad DATA; that comes back as statistical_status
//     INVALID_INPUT with stable error codes (no raw values echoed). It only
//     throws TypeError for programmer mistakes (bad `config`/`now`).
//   - No NaN/Infinity in the result; a non-finite outcome is INVALID_INPUT.
//   - No logging here. Callers log result.errors (codes only) using the
//     server's "[ueba]" console.error convention; nothing sensitive is in them.
//   - Internal values are never rounded. Use roundForDisplay() at the edge.

'use strict';

const {
  STATISTICAL_STATUS,
  SUPPORTING_STATUS,
  METHOD,
  resolveConfig,
  validateObservation,
  validateBaseline,
} = require('./contract');
const {
  applyTransform,
  computeDeviation,
  computeRelativeDeviation,
  computeDirection,
  computeZScore,
  computeRobustZ,
  computePercentileRank,
} = require('./statistics');

function resolveClock(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('ueba options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new TypeError('ueba options.now must return a valid Date');
  }
  return value.toISOString();
}

// Every result has the same keys, so consumers never branch on shape.
function buildResult(fields) {
  return Object.freeze({
    user_id: null,
    activity_type: null,
    observed_value: null,
    observed_at: null,
    observation_window: null,
    transformed_observed_value: null,
    baseline_mean: null,
    baseline_standard_deviation: null,
    sample_count: null,
    baseline_window: null,
    baseline_transform: null,
    min_sample_count: null,
    deviation: null,
    absolute_deviation: null,
    relative_deviation: null,
    deviation_direction: null,
    z_score: null,
    robust_z_score: null,
    robust_z_status: SUPPORTING_STATUS.NOT_PROVIDED,
    percentile_rank: null,
    percentile_bound: null,
    percentile_status: SUPPORTING_STATUS.NOT_PROVIDED,
    method: null,
    primary_score: null,
    statistical_status: STATISTICAL_STATUS.INVALID_INPUT,
    errors: Object.freeze([]),
    calculated_at: null,
    ...fields,
  });
}

function echoObservation(obs) {
  if (!obs) return {};
  return {
    user_id: obs.user_id,
    activity_type: obs.activity_type,
    observed_value: obs.observed_value,
    observed_at: obs.observed_at,
    observation_window: obs.window,
  };
}

function echoBaseline(base) {
  if (!base) return {};
  return {
    baseline_mean: base.baseline_mean,
    baseline_standard_deviation: base.baseline_standard_deviation,
    sample_count: base.sample_count,
    baseline_window: base.baseline_window,
    baseline_transform: base.baseline_transform,
  };
}

function invalidResult(obs, base, errors, config, calculatedAt) {
  return buildResult({
    ...echoObservation(obs),
    ...echoBaseline(base),
    min_sample_count: config.minSampleCount,
    robust_z_status: SUPPORTING_STATUS.INVALID_INPUT,
    percentile_status: SUPPORTING_STATUS.INVALID_INPUT,
    method: config.method,
    statistical_status: STATISTICAL_STATUS.INVALID_INPUT,
    errors: Object.freeze([...errors]),
    calculated_at: calculatedAt,
  });
}

function analyzeBehavior(observation, baseline, options = {}) {
  if (options === null || typeof options !== 'object') {
    throw new TypeError('ueba options must be an object');
  }
  const config = resolveConfig(options.config);
  const calculatedAt = resolveClock(options.now);

  const obsCheck = validateObservation(observation);
  const baseCheck = validateBaseline(baseline);
  const obs = obsCheck.ok ? obsCheck.value : null;
  const base = baseCheck.ok ? baseCheck.value : null;

  const errors = [...obsCheck.errors, ...baseCheck.errors];

  if (obs && base) {
    // A baseline that names its owner must belong to this observation.
    if (base.user_id !== null && base.user_id !== obs.user_id) errors.push('baseline.user_id.mismatch');
    if (base.activity_type !== null && base.activity_type !== obs.activity_type) {
      errors.push('baseline.activity_type.mismatch');
    }
    if (config.method === METHOD.ROBUST_Z && base.baseline_median === null) {
      errors.push('baseline.median_mad.required_for_method');
    }
  }
  if (errors.length > 0) return invalidResult(obs, base, errors, config, calculatedAt);

  // Move the observation into the baseline's space (identity unless log1p).
  const x = applyTransform(obs.observed_value, base.baseline_transform);
  if (x === null) {
    return invalidResult(obs, base, ['observation.observed_value.outside_transform_domain'], config, calculatedAt);
  }

  const dev = computeDeviation(x, base.baseline_mean);
  if (dev === null) {
    return invalidResult(obs, base, ['result.deviation.not_finite'], config, calculatedAt);
  }

  const insufficient = base.sample_count < config.minSampleCount;
  const nonFinite = [];

  // Plain z-score.
  let zScore = null;
  let zStatus;
  if (insufficient) {
    zStatus = STATISTICAL_STATUS.INSUFFICIENT_DATA;
  } else {
    const z = computeZScore(dev.deviation, base.baseline_standard_deviation, base.baseline_mean, config);
    if (z.nonFinite) nonFinite.push('result.z_score.not_finite');
    zScore = z.value;
    zStatus = z.zeroVariance ? STATISTICAL_STATUS.ZERO_VARIANCE : STATISTICAL_STATUS.VALID;
  }

  // Robust z-score (only when the baseline supplied median + MAD).
  let robustZ = null;
  let robustStatus = SUPPORTING_STATUS.NOT_PROVIDED;
  if (base.baseline_median !== null) {
    if (insufficient) {
      robustStatus = SUPPORTING_STATUS.INSUFFICIENT_DATA;
    } else {
      const r = computeRobustZ(x, base.baseline_median, base.baseline_mad, config);
      if (r.nonFinite) nonFinite.push('result.robust_z_score.not_finite');
      robustZ = r.value;
      robustStatus = r.zeroVariance ? SUPPORTING_STATUS.ZERO_VARIANCE : SUPPORTING_STATUS.VALID;
    }
  }

  // Percentile rank (only when the baseline supplied percentile knots).
  let percentileRank = null;
  let percentileBound = null;
  let percentileStatus = SUPPORTING_STATUS.NOT_PROVIDED;
  if (base.baseline_percentiles !== null) {
    if (insufficient) {
      percentileStatus = SUPPORTING_STATUS.INSUFFICIENT_DATA;
    } else {
      const p = computePercentileRank(x, base.baseline_percentiles);
      percentileRank = p.rank;
      percentileBound = p.bound;
      percentileStatus = SUPPORTING_STATUS.VALID;
    }
  }

  if (nonFinite.length > 0) return invalidResult(obs, base, nonFinite, config, calculatedAt);

  const primaryIsRobust = config.method === METHOD.ROBUST_Z;
  const statistical_status = primaryIsRobust ? robustStatus : zStatus;

  return buildResult({
    ...echoObservation(obs),
    ...echoBaseline(base),
    transformed_observed_value: x,
    min_sample_count: config.minSampleCount,
    deviation: dev.deviation,
    absolute_deviation: dev.absolute_deviation,
    relative_deviation: computeRelativeDeviation(dev.deviation, base.baseline_mean, config),
    deviation_direction: computeDirection(dev.deviation, base.baseline_mean, config),
    z_score: zScore,
    robust_z_score: robustZ,
    robust_z_status: robustStatus,
    percentile_rank: percentileRank,
    percentile_bound: percentileBound,
    percentile_status: percentileStatus,
    method: config.method,
    primary_score: primaryIsRobust ? robustZ : zScore,
    statistical_status,
    errors: Object.freeze([]),
    calculated_at: calculatedAt,
  });
}

module.exports = { analyzeBehavior };
