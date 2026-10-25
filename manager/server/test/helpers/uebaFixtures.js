// TEST/DEVELOPMENT FIXTURES ONLY. Never import this from src/.
//
// The baseline producer is built separately; these objects stand in for what
// it will hand to analyzeBehavior(), in the shape documented in
// docs/ueba-statistical-contract.md. The numbers are illustrative, not data
// from any real user or endpoint.

'use strict';

const FIXED_NOW = () => new Date('2026-10-07T12:00:00.000Z');

// "User A": the worked example from the task -- mean 20, sigma 5, observed 35
// -> deviation 15, z 3.
function makeObservation(overrides = {}) {
  return {
    user_id: 'user-a',
    activity_type: 'clipboard_activity',
    observed_value: 35,
    observed_at: '2026-10-07T09:00:00Z',
    ...overrides,
  };
}

function makeBaseline(overrides = {}) {
  return {
    baseline_mean: 20,
    baseline_standard_deviation: 5,
    sample_count: 30,
    baseline_window: { start: '2026-09-01T00:00:00Z', end: '2026-09-30T23:59:59Z' },
    ...overrides,
  };
}

// A baseline that also carries the optional robust statistics. Median/MAD are
// slightly different from mean/sigma on purpose (a skewed distribution), so
// tests can tell the two scores apart.
function makeRobustBaseline(overrides = {}) {
  return makeBaseline({
    baseline_median: 18,
    baseline_mad: 4,
    baseline_percentiles: [
      { p: 5, value: 2 },
      { p: 25, value: 8 },
      { p: 50, value: 18 },
      { p: 75, value: 24 },
      { p: 95, value: 40 },
    ],
    ...overrides,
  });
}

// Plain-number approximate comparison for decimal results.
function approxEqual(actual, expected, tolerance = 1e-12) {
  return typeof actual === 'number' && Math.abs(actual - expected) <= tolerance;
}

module.exports = { FIXED_NOW, makeObservation, makeBaseline, makeRobustBaseline, approxEqual };
