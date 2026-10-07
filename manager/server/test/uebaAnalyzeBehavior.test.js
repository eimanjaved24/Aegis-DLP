const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  analyzeBehavior,
  STATISTICAL_STATUS,
  SUPPORTING_STATUS,
  roundForDisplay,
} = require('../src/lib/ueba');
const {
  FIXED_NOW,
  makeObservation,
  makeBaseline,
  makeRobustBaseline,
  approxEqual,
} = require('./helpers/uebaFixtures');

const run = (obs, base, options = {}) => analyzeBehavior(obs, base, { now: FIXED_NOW, ...options });

function assertNoNonFinite(result) {
  for (const [key, value] of Object.entries(result)) {
    if (typeof value === 'number') assert.ok(Number.isFinite(value), `${key} must be finite`);
  }
}

describe('worked example: user A, mean 20, sigma 5, observed 35', () => {
  const r = run(makeObservation(), makeBaseline());
  test('deviation and absolute deviation', () => {
    assert.equal(r.deviation, 15);
    assert.equal(r.absolute_deviation, 15);
    assert.equal(r.relative_deviation, 0.75);
    assert.equal(r.deviation_direction, 'above');
  });
  test('z-score is exactly 3 and the result is VALID', () => {
    assert.equal(r.z_score, 3);
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
    assert.equal(r.method, 'zscore');
    assert.equal(r.primary_score, 3);
    assert.deepEqual(r.errors, []);
  });
  test('echoes the identifying fields and baseline stats it used', () => {
    assert.equal(r.user_id, 'user-a');
    assert.equal(r.activity_type, 'clipboard_activity');
    assert.equal(r.observed_value, 35);
    assert.equal(r.baseline_mean, 20);
    assert.equal(r.baseline_standard_deviation, 5);
    assert.equal(r.sample_count, 30);
    assert.equal(r.min_sample_count, 10);
    assert.equal(r.calculated_at, '2026-10-07T12:00:00.000Z');
  });
  test('optional scores report NOT_PROVIDED when the baseline lacks them', () => {
    assert.equal(r.robust_z_score, null);
    assert.equal(r.robust_z_status, SUPPORTING_STATUS.NOT_PROVIDED);
    assert.equal(r.percentile_rank, null);
    assert.equal(r.percentile_status, SUPPORTING_STATUS.NOT_PROVIDED);
  });
  test('the result is immutable', () => {
    assert.ok(Object.isFrozen(r));
    assert.throws(() => {
      'use strict';
      r.z_score = 0;
    }, TypeError);
  });
});

describe('normal calculations', () => {
  test('negative deviation and z-score', () => {
    const r = run(makeObservation({ observed_value: 10 }), makeBaseline());
    assert.equal(r.deviation, -10);
    assert.equal(r.absolute_deviation, 10);
    assert.equal(r.z_score, -2);
    assert.equal(r.deviation_direction, 'below');
  });
  test('zero deviation and zero z-score (VALID, not a special case)', () => {
    const r = run(makeObservation({ observed_value: 20 }), makeBaseline());
    assert.equal(r.deviation, 0);
    assert.equal(r.z_score, 0);
    assert.equal(r.deviation_direction, 'equal');
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
  });
  test('decimal values', () => {
    const r = run(
      makeObservation({ observed_value: 15.1 }),
      makeBaseline({ baseline_mean: 12.5, baseline_standard_deviation: 2.5 }),
    );
    assert.ok(approxEqual(r.deviation, 2.6));
    assert.ok(approxEqual(r.z_score, 1.04));
  });
  test('negative baseline mean works and relative deviation uses |mean|', () => {
    const r = run(makeObservation({ observed_value: -10 }), makeBaseline({ baseline_mean: -20, baseline_standard_deviation: 5 }));
    assert.equal(r.deviation, 10);
    assert.equal(r.z_score, 2);
    assert.equal(r.relative_deviation, 0.5);
  });
  test('zero baseline mean gives a null relative deviation, not Infinity', () => {
    const r = run(makeObservation({ observed_value: 4 }), makeBaseline({ baseline_mean: 0, baseline_standard_deviation: 2 }));
    assert.equal(r.relative_deviation, null);
    assert.equal(r.z_score, 2);
  });
  test('works with an observation window instead of a single time', () => {
    const r = run(
      makeObservation({ observed_at: undefined, window: { start: '2026-10-07T09:00:00Z', end: '2026-10-07T10:00:00Z' } }),
      makeBaseline(),
    );
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
    assert.equal(r.observed_at, null);
    assert.equal(r.observation_window.end, '2026-10-07T10:00:00.000Z');
  });
});

describe('zero variance (sigma = 0)', () => {
  const base = makeBaseline({ baseline_standard_deviation: 0 });
  test('observed == mean: ZERO_VARIANCE, z null, direction equal, deviation 0', () => {
    const r = run(makeObservation({ observed_value: 20 }), base);
    assert.equal(r.statistical_status, STATISTICAL_STATUS.ZERO_VARIANCE);
    assert.equal(r.z_score, null);
    assert.equal(r.deviation, 0);
    assert.equal(r.deviation_direction, 'equal');
  });
  test('observed > mean: ZERO_VARIANCE, z null, deviation positive, direction above', () => {
    const r = run(makeObservation({ observed_value: 25 }), base);
    assert.equal(r.statistical_status, STATISTICAL_STATUS.ZERO_VARIANCE);
    assert.equal(r.z_score, null);
    assert.equal(r.deviation, 5);
    assert.equal(r.deviation_direction, 'above');
  });
  test('observed < mean: ZERO_VARIANCE, z null, deviation negative, direction below', () => {
    const r = run(makeObservation({ observed_value: 12 }), base);
    assert.equal(r.statistical_status, STATISTICAL_STATUS.ZERO_VARIANCE);
    assert.equal(r.z_score, null);
    assert.equal(r.deviation, -8);
    assert.equal(r.deviation_direction, 'below');
  });
  test('no NaN or Infinity ever appears', () => {
    for (const v of [20, 25, 12]) assertNoNonFinite(run(makeObservation({ observed_value: v }), base));
  });
});

describe('insufficient data', () => {
  test('below the minimum: INSUFFICIENT_DATA, no scores, deviation still reported', () => {
    const r = run(makeObservation(), makeRobustBaseline({ sample_count: 9 }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.INSUFFICIENT_DATA);
    assert.equal(r.z_score, null);
    assert.equal(r.robust_z_score, null);
    assert.equal(r.robust_z_status, SUPPORTING_STATUS.INSUFFICIENT_DATA);
    assert.equal(r.percentile_rank, null);
    assert.equal(r.percentile_status, SUPPORTING_STATUS.INSUFFICIENT_DATA);
    assert.equal(r.primary_score, null);
    assert.equal(r.deviation, 15);
  });
  test('exactly at the minimum is sufficient', () => {
    const r = run(makeObservation(), makeBaseline({ sample_count: 10 }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
    assert.equal(r.z_score, 3);
  });
  test('zero samples is insufficient', () => {
    const r = run(makeObservation(), makeBaseline({ sample_count: 0 }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.INSUFFICIENT_DATA);
  });
  test('the minimum is configurable', () => {
    const base = makeBaseline({ sample_count: 5 });
    assert.equal(run(makeObservation(), base).statistical_status, STATISTICAL_STATUS.INSUFFICIENT_DATA);
    assert.equal(
      run(makeObservation(), base, { config: { minSampleCount: 5 } }).statistical_status,
      STATISTICAL_STATUS.VALID,
    );
  });
  test('INSUFFICIENT_DATA outranks ZERO_VARIANCE (documented precedence)', () => {
    const r = run(makeObservation(), makeBaseline({ sample_count: 3, baseline_standard_deviation: 0 }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.INSUFFICIENT_DATA);
  });
});

describe('invalid input', () => {
  test('INVALID_INPUT outranks everything and reports codes, no scores', () => {
    const r = run(makeObservation({ observed_value: 'oops' }), makeBaseline({ sample_count: 0, baseline_standard_deviation: 0 }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
    assert.deepEqual(r.errors, ['observation.observed_value.not_a_finite_number']);
    assert.equal(r.z_score, null);
    assert.equal(r.deviation, null);
  });
  test('null / missing / non-numeric values are never turned into valid results', () => {
    const cases = [
      [makeObservation({ observed_value: null }), makeBaseline()],
      [makeObservation({ observed_value: undefined }), makeBaseline()],
      [makeObservation({ observed_value: NaN }), makeBaseline()],
      [makeObservation({ observed_value: Infinity }), makeBaseline()],
      [makeObservation({ observed_value: '35' }), makeBaseline()],
      [makeObservation(), makeBaseline({ baseline_mean: null })],
      [makeObservation(), makeBaseline({ baseline_mean: '20' })],
      [makeObservation(), makeBaseline({ baseline_standard_deviation: -5 })],
      [makeObservation(), makeBaseline({ baseline_standard_deviation: NaN })],
      [makeObservation(), makeBaseline({ sample_count: 12.5 })],
      [makeObservation(), makeBaseline({ sample_count: -1 })],
      [null, makeBaseline()],
      [makeObservation(), null],
      [undefined, undefined],
    ];
    for (const [o, b] of cases) {
      const r = run(o, b);
      assert.equal(r.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
      assert.ok(r.errors.length > 0);
      assert.equal(r.z_score, null);
      assertNoNonFinite(r);
    }
  });
  test('does not echo an invalid identity back', () => {
    const r = run(makeObservation({ user_id: '' }), makeBaseline());
    assert.equal(r.user_id, null);
  });
  test('baseline for another user or activity is refused', () => {
    const wrongUser = run(makeObservation(), makeBaseline({ user_id: 'user-b' }));
    assert.deepEqual(wrongUser.errors, ['baseline.user_id.mismatch']);
    assert.equal(wrongUser.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
    const wrongActivity = run(makeObservation(), makeBaseline({ activity_type: 'file_access' }));
    assert.deepEqual(wrongActivity.errors, ['baseline.activity_type.mismatch']);
  });
  test('a baseline that names the matching owner is accepted', () => {
    const r = run(makeObservation(), makeBaseline({ user_id: 'user-a', activity_type: 'clipboard_activity' }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
  });
  test('bad config / clock are programmer errors and throw', () => {
    assert.throws(() => analyzeBehavior(makeObservation(), makeBaseline(), { config: { method: 'x' } }), TypeError);
    assert.throws(() => analyzeBehavior(makeObservation(), makeBaseline(), { now: () => 'not a date' }), TypeError);
    assert.throws(() => analyzeBehavior(makeObservation(), makeBaseline(), { now: 5 }), TypeError);
    assert.throws(() => analyzeBehavior(makeObservation(), makeBaseline(), null), TypeError);
  });
});

describe('extremely large values', () => {
  test('overflowing deviation is INVALID_INPUT, not Infinity', () => {
    const r = run(makeObservation({ observed_value: 1e308 }), makeBaseline({ baseline_mean: -1e308 }));
    assert.equal(r.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
    assert.deepEqual(r.errors, ['result.deviation.not_finite']);
    assertNoNonFinite(r);
  });
  test('overflowing z quotient is INVALID_INPUT, not Infinity', () => {
    const r = run(
      makeObservation({ observed_value: 1e305 }),
      makeBaseline({ baseline_mean: 0, baseline_standard_deviation: 1e-8 }),
    );
    assert.equal(r.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
    assert.deepEqual(r.errors, ['result.z_score.not_finite']);
    assertNoNonFinite(r);
  });
  test('large but well-behaved values compute normally', () => {
    const r = run(
      makeObservation({ observed_value: 3e15 }),
      makeBaseline({ baseline_mean: 1e15, baseline_standard_deviation: 1e15 }),
    );
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
    assert.equal(r.z_score, 2);
  });
  test('very small values compute normally', () => {
    const r = run(
      makeObservation({ observed_value: 3e-6 }),
      makeBaseline({ baseline_mean: 1e-6, baseline_standard_deviation: 1e-6 }),
    );
    assert.ok(approxEqual(r.z_score, 2, 1e-9));
  });
});

describe('robust z-score and percentile rank (optional baseline statistics)', () => {
  const r = run(makeObservation({ observed_value: 30 }), makeRobustBaseline());
  test('robust z = 0.6745 * (x - median) / MAD, reported alongside plain z', () => {
    assert.ok(approxEqual(r.robust_z_score, (0.6745 * (30 - 18)) / 4));
    assert.equal(r.robust_z_status, SUPPORTING_STATUS.VALID);
    assert.ok(approxEqual(r.z_score, 2)); // (30-20)/5
  });
  test('percentile rank is interpolated from the knots', () => {
    // 30 sits (30-24)/(40-24) = 0.375 of the way from 24 (p75) to 40 (p95) -> 75 + 0.375 * 20
    assert.ok(approxEqual(r.percentile_rank, 82.5));
    assert.equal(r.percentile_bound, null);
    assert.equal(r.percentile_status, SUPPORTING_STATUS.VALID);
  });
  test('beyond the knots the percentile is a bound', () => {
    const high = run(makeObservation({ observed_value: 500 }), makeRobustBaseline());
    assert.equal(high.percentile_rank, 95);
    assert.equal(high.percentile_bound, 'at_least');
  });
  test('MAD = 0 gives robust ZERO_VARIANCE without touching the plain z', () => {
    const z = run(makeObservation(), makeRobustBaseline({ baseline_mad: 0 }));
    assert.equal(z.robust_z_status, SUPPORTING_STATUS.ZERO_VARIANCE);
    assert.equal(z.robust_z_score, null);
    assert.equal(z.z_score, 3);
    assert.equal(z.statistical_status, STATISTICAL_STATUS.VALID);
  });
  test('method robust_z makes the robust score primary', () => {
    const rz = run(makeObservation({ observed_value: 30 }), makeRobustBaseline(), { config: { method: 'robust_z' } });
    assert.equal(rz.method, 'robust_z');
    assert.equal(rz.primary_score, rz.robust_z_score);
    assert.equal(rz.statistical_status, STATISTICAL_STATUS.VALID);
  });
  test('method robust_z with MAD = 0 reports ZERO_VARIANCE as the overall status', () => {
    const rz = run(makeObservation(), makeRobustBaseline({ baseline_mad: 0 }), { config: { method: 'robust_z' } });
    assert.equal(rz.statistical_status, STATISTICAL_STATUS.ZERO_VARIANCE);
    assert.equal(rz.primary_score, null);
  });
  test('method robust_z without median/MAD is INVALID_INPUT, never a silent fallback to plain z', () => {
    const rz = run(makeObservation(), makeBaseline(), { config: { method: 'robust_z' } });
    assert.equal(rz.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
    assert.deepEqual(rz.errors, ['baseline.median_mad.required_for_method']);
  });
});

describe('log1p baselines', () => {
  const base = makeBaseline({ baseline_transform: 'log1p', baseline_mean: 2, baseline_standard_deviation: 0.5 });
  test('the observed value is moved into the baseline space, stats are left alone', () => {
    const r = run(makeObservation({ observed_value: 20 }), base);
    assert.ok(approxEqual(r.transformed_observed_value, Math.log1p(20)));
    assert.ok(approxEqual(r.deviation, Math.log1p(20) - 2));
    assert.ok(approxEqual(r.z_score, (Math.log1p(20) - 2) / 0.5));
    assert.equal(r.observed_value, 20); // the raw value is still reported
    assert.equal(r.baseline_transform, 'log1p');
  });
  test('an observed value outside the log1p domain is INVALID_INPUT', () => {
    for (const v of [-1, -5]) {
      const r = run(makeObservation({ observed_value: v }), base);
      assert.equal(r.statistical_status, STATISTICAL_STATUS.INVALID_INPUT);
      assert.deepEqual(r.errors, ['observation.observed_value.outside_transform_domain']);
    }
  });
  test('zero observed count is valid under log1p', () => {
    const r = run(makeObservation({ observed_value: 0 }), base);
    assert.equal(r.statistical_status, STATISTICAL_STATUS.VALID);
    assert.equal(r.transformed_observed_value, 0);
  });
});

describe('determinism and inputs are not mutated', () => {
  test('same input always produces an identical result (with a fixed clock)', () => {
    const o = makeObservation();
    const b = makeRobustBaseline();
    const first = run(o, b);
    for (let i = 0; i < 25; i += 1) assert.deepEqual(run(o, b), first);
  });
  test('with the real clock only calculated_at differs', () => {
    const o = makeObservation();
    const b = makeBaseline();
    const a = analyzeBehavior(o, b);
    const c = analyzeBehavior(o, b);
    const { calculated_at: _a, ...restA } = a;
    const { calculated_at: _c, ...restC } = c;
    assert.deepEqual(restA, restC);
  });
  test('inputs are not mutated', () => {
    const o = makeObservation();
    const b = makeRobustBaseline();
    const oCopy = JSON.parse(JSON.stringify(o));
    const bCopy = JSON.parse(JSON.stringify(b));
    run(o, b);
    assert.deepEqual(o, oCopy);
    assert.deepEqual(b, bCopy);
  });
  test('every result, valid or not, has the same set of keys', () => {
    const good = Object.keys(run(makeObservation(), makeBaseline())).sort();
    assert.deepEqual(Object.keys(run(null, null)).sort(), good);
    assert.deepEqual(Object.keys(run(makeObservation(), makeBaseline({ sample_count: 1 }))).sort(), good);
  });
});

describe('precision: nothing is rounded inside the calculation', () => {
  test('z is the full-precision quotient; rounding is a separate display step', () => {
    const r = run(makeObservation({ observed_value: 1 }), makeBaseline({ baseline_mean: 0, baseline_standard_deviation: 3 }));
    assert.equal(r.z_score, 1 / 3);
    assert.equal(roundForDisplay(r.z_score, 4), 0.3333);
    assert.equal(r.z_score, 1 / 3); // result untouched by display rounding
  });
});

describe('scope guard: this round reports statistics only', () => {
  test('no anomaly classification or risk fields exist on the result', () => {
    const keys = Object.keys(run(makeObservation(), makeBaseline())).join(' ').toLowerCase();
    assert.doesNotMatch(keys, /anomal|severity|suspicious|risk|alert|normal/);
  });
});
