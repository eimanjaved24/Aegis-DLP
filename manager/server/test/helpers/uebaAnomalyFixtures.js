// TEST/DEVELOPMENT FIXTURES ONLY. Never import this from src/.
//
// Hand-built objects in the shape analyzeBehavior() returns. The anomaly
// detector is supposed to depend only on that result contract, so most tests
// feed it these directly instead of going through the Round 1 engine; a few
// integration tests run the real pipeline (analyzeBehavior -> detectAnomaly).

'use strict';

const FIXED_NOW = () => new Date('2026-10-09T12:00:00.000Z');

// Every UEBA activity category the detector must treat uniformly.
const ACTIVITY_TYPES = Object.freeze([
  'application_usage',
  'file_access',
  'clipboard_activity',
  'customer_profile_access',
  'authentication/activity',
  'after_hours_activity',
  'other_security_activity',
]);

// A VALID, plain z-score result: observed 35 vs mean 20 / sigma 5 -> z = 3.
function makeStatisticalResult(overrides = {}) {
  return {
    user_id: 'user-a',
    activity_type: 'clipboard_activity',
    observed_value: 35,
    observed_at: '2026-10-09T09:00:00.000Z',
    observation_window: null,
    transformed_observed_value: 35,
    baseline_mean: 20,
    baseline_standard_deviation: 5,
    sample_count: 30,
    baseline_window: null,
    baseline_transform: 'none',
    min_sample_count: 10,
    deviation: 15,
    absolute_deviation: 15,
    relative_deviation: 0.75,
    deviation_direction: 'above',
    z_score: 3,
    robust_z_score: null,
    robust_z_status: 'NOT_PROVIDED',
    percentile_rank: null,
    percentile_bound: null,
    percentile_status: 'NOT_PROVIDED',
    method: 'zscore',
    primary_score: 3,
    statistical_status: 'VALID',
    errors: [],
    calculated_at: '2026-10-09T11:59:00.000Z',
    ...overrides,
  };
}

// A VALID result whose primary score is exactly `score` (signed).
function resultWithScore(score, overrides = {}) {
  return makeStatisticalResult({
    z_score: score,
    primary_score: score,
    deviation: score * 5,
    absolute_deviation: Math.abs(score * 5),
    deviation_direction: score > 0 ? 'above' : score < 0 ? 'below' : 'equal',
    ...overrides,
  });
}

// Result for a non-VALID Round 1 status, shaped like the real engine's output.
function unclassifiedResult(status, overrides = {}) {
  return makeStatisticalResult({
    statistical_status: status,
    z_score: null,
    primary_score: null,
    robust_z_score: null,
    ...(status === 'INVALID_INPUT'
      ? { observed_value: null, deviation: null, absolute_deviation: null, deviation_direction: null, errors: ['observation.observed_value.not_a_finite_number'] }
      : {}),
    ...overrides,
  });
}

// Recursively freezes an object so a detector that mutates its input throws
// (tests run in strict mode only inside functions that opt in; use with
// assert.deepEqual against a JSON copy as well).
function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Object.keys(value)) deepFreeze(value[key]);
  }
  return value;
}

// The next representable double above / below x (for exact boundary tests).
function nextUp(x) {
  const buf = new DataView(new ArrayBuffer(8));
  buf.setFloat64(0, x);
  buf.setBigUint64(0, buf.getBigUint64(0) + 1n);
  return buf.getFloat64(0);
}
function nextDown(x) {
  const buf = new DataView(new ArrayBuffer(8));
  buf.setFloat64(0, x);
  buf.setBigUint64(0, buf.getBigUint64(0) - 1n);
  return buf.getFloat64(0);
}

module.exports = {
  FIXED_NOW,
  ACTIVITY_TYPES,
  makeStatisticalResult,
  resultWithScore,
  unclassifiedResult,
  deepFreeze,
  nextUp,
  nextDown,
};
