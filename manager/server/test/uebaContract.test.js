const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_CONFIG,
  resolveConfig,
  validateObservation,
  validateBaseline,
  normalizeTime,
} = require('../src/lib/ueba/contract');
const { makeObservation, makeBaseline, makeRobustBaseline } = require('./helpers/uebaFixtures');

describe('normalizeTime', () => {
  test('accepts ISO 8601 with Z or an offset, normalizes to UTC', () => {
    assert.equal(normalizeTime('2026-10-07T09:00:00Z'), '2026-10-07T09:00:00.000Z');
    assert.equal(normalizeTime('2026-10-07T10:00:00+05:00'), '2026-10-07T05:00:00.000Z');
    assert.equal(normalizeTime('2026-10-07T09:00Z'), '2026-10-07T09:00:00.000Z');
  });
  test('accepts a valid Date', () => {
    assert.equal(normalizeTime(new Date('2026-10-07T09:00:00Z')), '2026-10-07T09:00:00.000Z');
  });
  test('rejects a time with no offset (ambiguous)', () => {
    assert.equal(normalizeTime('2026-10-07T09:00:00'), null);
  });
  test('rejects calendar values Date.parse would silently roll over', () => {
    assert.equal(normalizeTime('2026-02-31T00:00:00Z'), null);
    assert.equal(normalizeTime('2026-10-07T24:00:00Z'), null);
    assert.equal(normalizeTime('2026-13-01T00:00:00Z'), null);
    assert.equal(normalizeTime('2026-10-07T10:60:00Z'), null);
    assert.equal(normalizeTime('2026-10-07T10:00:60Z'), null);
  });
  test('accepts a real leap day, rejects a fake one', () => {
    assert.equal(normalizeTime('2028-02-29T00:00:00Z'), '2028-02-29T00:00:00.000Z');
    assert.equal(normalizeTime('2026-02-29T00:00:00Z'), null);
  });
  test('rejects numbers, invalid Dates, null and garbage', () => {
    for (const bad of [1791367200000, new Date('nope'), null, undefined, '', 'yesterday', {}, []]) {
      assert.equal(normalizeTime(bad), null);
    }
  });
});

describe('validateObservation', () => {
  test('accepts the fixture and returns a normalized frozen value', () => {
    const r = validateObservation(makeObservation());
    assert.equal(r.ok, true);
    assert.equal(r.value.observed_at, '2026-10-07T09:00:00.000Z');
    assert.ok(Object.isFrozen(r.value));
  });
  test('accepts a window instead of observed_at', () => {
    const r = validateObservation(
      makeObservation({
        observed_at: undefined,
        window: { start: '2026-10-07T09:00:00Z', end: '2026-10-07T10:00:00Z' },
      }),
    );
    assert.equal(r.ok, true);
    assert.equal(r.value.window.start, '2026-10-07T09:00:00.000Z');
    assert.equal(r.value.observed_at, null);
  });
  test('requires some time information', () => {
    const r = validateObservation(makeObservation({ observed_at: undefined }));
    assert.deepEqual(r.errors, ['observation.time.missing']);
  });
  test('rejects a window whose end precedes its start', () => {
    const r = validateObservation(
      makeObservation({ observed_at: undefined, window: { start: '2026-10-07T10:00:00Z', end: '2026-10-07T09:00:00Z' } }),
    );
    assert.deepEqual(r.errors, ['observation.window.invalid']);
  });
  test('rejects non-objects', () => {
    for (const bad of [null, undefined, 5, 'x', [], true]) {
      assert.deepEqual(validateObservation(bad).errors, ['observation.not_an_object']);
    }
  });
  test('rejects missing / blank / too long / control-char ids', () => {
    for (const bad of [undefined, null, '', '   ', 42, 'x'.repeat(129), 'bad\nid', 'a\u0000b']) {
      assert.ok(validateObservation(makeObservation({ user_id: bad })).errors.includes('observation.user_id.invalid'));
      assert.ok(
        validateObservation(makeObservation({ activity_type: bad })).errors.includes('observation.activity_type.invalid'),
      );
    }
  });
  test('observed_value must be a real finite number, never coerced', () => {
    for (const bad of [undefined, null, NaN, Infinity, -Infinity, '20', '', true, [], {}, 10n]) {
      assert.deepEqual(validateObservation(makeObservation({ observed_value: bad })).errors, [
        'observation.observed_value.not_a_finite_number',
      ]);
    }
  });
  test('reports every problem at once', () => {
    const r = validateObservation({ user_id: '', activity_type: '', observed_value: 'x' });
    assert.equal(r.ok, false);
    assert.equal(r.errors.length, 4);
  });
});

describe('validateBaseline', () => {
  test('accepts the fixtures', () => {
    assert.equal(validateBaseline(makeBaseline()).ok, true);
    assert.equal(validateBaseline(makeRobustBaseline()).ok, true);
  });
  test('defaults: transform none, optionals null', () => {
    const v = validateBaseline(makeBaseline()).value;
    assert.equal(v.baseline_transform, 'none');
    assert.equal(v.baseline_median, null);
    assert.equal(v.baseline_percentiles, null);
  });
  test('mean must be a finite number', () => {
    for (const bad of [undefined, null, NaN, Infinity, '20', true]) {
      assert.deepEqual(validateBaseline(makeBaseline({ baseline_mean: bad })).errors, [
        'baseline.baseline_mean.not_a_finite_number',
      ]);
    }
  });
  test('standard deviation must be finite and >= 0 (zero is allowed)', () => {
    assert.equal(validateBaseline(makeBaseline({ baseline_standard_deviation: 0 })).ok, true);
    for (const bad of [-1, NaN, Infinity, '5', null, undefined]) {
      assert.deepEqual(validateBaseline(makeBaseline({ baseline_standard_deviation: bad })).errors, [
        'baseline.baseline_standard_deviation.invalid',
      ]);
    }
  });
  test('sample_count must be a non-negative integer', () => {
    assert.equal(validateBaseline(makeBaseline({ sample_count: 0 })).ok, true);
    for (const bad of [-1, 3.5, NaN, Infinity, '30', null, undefined, 2 ** 60]) {
      assert.deepEqual(validateBaseline(makeBaseline({ sample_count: bad })).errors, ['baseline.sample_count.invalid']);
    }
  });
  test('baseline_window and baseline_transform are validated when present', () => {
    assert.deepEqual(validateBaseline(makeBaseline({ baseline_window: { start: 'x', end: 'y' } })).errors, [
      'baseline.baseline_window.invalid',
    ]);
    assert.deepEqual(validateBaseline(makeBaseline({ baseline_transform: 'sqrt' })).errors, [
      'baseline.baseline_transform.invalid',
    ]);
  });
  test('median and MAD must come together and be valid', () => {
    assert.deepEqual(validateBaseline(makeBaseline({ baseline_median: 18 })).errors, ['baseline.median_mad.incomplete']);
    assert.deepEqual(validateBaseline(makeBaseline({ baseline_mad: 4 })).errors, ['baseline.median_mad.incomplete']);
    assert.deepEqual(validateBaseline(makeBaseline({ baseline_median: NaN, baseline_mad: 4 })).errors, [
      'baseline.baseline_median.not_a_finite_number',
    ]);
    assert.deepEqual(validateBaseline(makeBaseline({ baseline_median: 18, baseline_mad: -1 })).errors, [
      'baseline.baseline_mad.invalid',
    ]);
  });
  test('percentile knots must be sorted, in range, and at least two', () => {
    const bad = [
      [{ p: 50, value: 1 }],
      [{ p: 50, value: 1 }, { p: 25, value: 2 }], // p not increasing
      [{ p: 25, value: 5 }, { p: 50, value: 2 }], // value decreasing
      [{ p: -1, value: 1 }, { p: 50, value: 2 }],
      [{ p: 10, value: 1 }, { p: 101, value: 2 }],
      [{ p: 10, value: 1 }, { p: 20, value: NaN }],
      'p50',
    ];
    for (const knots of bad) {
      assert.deepEqual(validateBaseline(makeBaseline({ baseline_percentiles: knots })).errors, [
        'baseline.baseline_percentiles.invalid',
      ]);
    }
  });
  test('rejects non-objects', () => {
    for (const bad of [null, undefined, 5, 'x', []]) {
      assert.deepEqual(validateBaseline(bad).errors, ['baseline.not_an_object']);
    }
  });
  test('error codes never echo input values', () => {
    const r = validateBaseline(makeBaseline({ baseline_mean: 'secret-value-123', user_id: 'x'.repeat(200) }));
    for (const code of r.errors) assert.match(code, /^[a-z_.]+$/);
  });
});

describe('resolveConfig', () => {
  test('defaults', () => {
    assert.deepEqual({ ...resolveConfig() }, { ...DEFAULT_CONFIG });
    assert.equal(DEFAULT_CONFIG.minSampleCount, 10);
    assert.equal(DEFAULT_CONFIG.method, 'zscore');
  });
  test('overrides merge over defaults and the result is frozen', () => {
    const c = resolveConfig({ minSampleCount: 5 });
    assert.equal(c.minSampleCount, 5);
    assert.equal(c.method, 'zscore');
    assert.ok(Object.isFrozen(c));
  });
  test('contains no anomaly thresholds (those belong to the anomaly round)', () => {
    const keys = Object.keys(DEFAULT_CONFIG).join(' ').toLowerCase();
    assert.doesNotMatch(keys, /threshold|suspicious|anomal|severity/);
  });
  test('bad config is a programmer error and throws', () => {
    for (const bad of [
      null,
      [],
      'x',
      { method: 'median' },
      { minSampleCount: 0 },
      { minSampleCount: 2.5 },
      { zeroVarianceAbsEpsilon: -1 },
      { zeroVarianceRelEpsilon: NaN },
    ]) {
      assert.throws(() => resolveConfig(bad), TypeError);
    }
  });
});
