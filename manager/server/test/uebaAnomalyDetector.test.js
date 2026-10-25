const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  analyzeBehavior,
  detectAnomaly,
  ANOMALY_LEVEL,
  DEFAULT_ANOMALY_CONFIG,
} = require('../src/lib/ueba');
const {
  FIXED_NOW,
  ACTIVITY_TYPES,
  makeStatisticalResult,
  resultWithScore,
  unclassifiedResult,
  deepFreeze,
  nextUp,
  nextDown,
} = require('./helpers/uebaAnomalyFixtures');
const { makeObservation, makeBaseline, makeRobustBaseline } = require('./helpers/uebaFixtures');

const detect = (stat, options = {}) => detectAnomaly(stat, { now: FIXED_NOW, ...options });
const levelOf = (score, overrides) => detect(resultWithScore(score, overrides)).anomaly_level;

function assertNoNonFinite(result) {
  for (const [key, value] of Object.entries(result)) {
    if (typeof value === 'number') assert.ok(Number.isFinite(value), `${key} must be finite`);
  }
}

describe('defaults', () => {
  test('initial thresholds: 2 / 3 for plain z, 2.5 / 3.5 for robust z', () => {
    assert.deepEqual({ ...DEFAULT_ANOMALY_CONFIG.thresholds.zscore }, { suspicious: 2, anomalous: 3 });
    assert.deepEqual({ ...DEFAULT_ANOMALY_CONFIG.thresholds.robust_z }, { suspicious: 2.5, anomalous: 3.5 });
  });
});

describe('NORMAL', () => {
  test('z = 0, 1, -1', () => {
    for (const z of [0, 1, -1]) assert.equal(levelOf(z), ANOMALY_LEVEL.NORMAL);
  });
  test('-0 is normal too', () => {
    assert.equal(levelOf(-0), ANOMALY_LEVEL.NORMAL);
  });
  test('well below the suspicious threshold', () => {
    for (const z of [0.5, -0.5, 1.5, -1.99]) assert.equal(levelOf(z), ANOMALY_LEVEL.NORMAL);
  });
});

describe('SUSPICIOUS', () => {
  test('between the thresholds, both directions', () => {
    for (const z of [2, 2.5, 2.99, -2, -2.5, -2.99]) assert.equal(levelOf(z), ANOMALY_LEVEL.SUSPICIOUS);
  });
});

describe('ANOMALOUS', () => {
  test('z = +3, -3, +4, -4', () => {
    for (const z of [3, -3, 4, -4]) assert.equal(levelOf(z), ANOMALY_LEVEL.ANOMALOUS);
  });
  test('very large finite scores are anomalous', () => {
    for (const z of [1e6, -1e6, 1e300, -1e300]) assert.equal(levelOf(z), ANOMALY_LEVEL.ANOMALOUS);
  });
  test('+3.4 and -3.4 are equally anomalous, and the sign is preserved', () => {
    const up = detect(resultWithScore(3.4));
    const down = detect(resultWithScore(-3.4));
    assert.equal(up.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.equal(down.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.equal(up.primary_score, 3.4);
    assert.equal(down.primary_score, -3.4);
    assert.equal(down.z_score, -3.4);
    assert.equal(down.absolute_score, 3.4);
    assert.equal(up.deviation_direction, 'above');
    assert.equal(down.deviation_direction, 'below');
  });
});

describe('boundaries (exact, adjacent doubles; lower bound inclusive)', () => {
  for (const [name, edge, lower, upper] of [
    ['suspicious (2)', 2, ANOMALY_LEVEL.NORMAL, ANOMALY_LEVEL.SUSPICIOUS],
    ['anomalous (3)', 3, ANOMALY_LEVEL.SUSPICIOUS, ANOMALY_LEVEL.ANOMALOUS],
  ]) {
    test(`${name}: just below, exactly at, just above`, () => {
      assert.equal(levelOf(nextDown(edge)), lower);
      assert.equal(levelOf(edge), upper);
      assert.equal(levelOf(nextUp(edge)), upper);
    });
    test(`${name}: identical on the negative side`, () => {
      assert.equal(levelOf(-nextDown(edge)), lower);
      assert.equal(levelOf(-edge), upper);
      assert.equal(levelOf(-nextUp(edge)), upper);
    });
  }
  test('a score that floating point computed as just under 3 is SUSPICIOUS (documented)', () => {
    assert.equal(levelOf(2.9999999999999996), ANOMALY_LEVEL.SUSPICIOUS);
  });
});

describe('sign symmetry', () => {
  test('level(s) === level(-s) for a sweep of scores', () => {
    for (let s = 0; s <= 6; s += 0.05) {
      assert.equal(levelOf(s), levelOf(-s), `score ${s}`);
    }
  });
});

describe('result model', () => {
  const r = detect(resultWithScore(-3.5, { user_id: 'user-z', activity_type: 'file_access', observed_value: 2 }));
  test('carries the required fields', () => {
    assert.equal(r.user_id, 'user-z');
    assert.equal(r.activity_type, 'file_access');
    assert.equal(r.observed_value, 2);
    assert.equal(r.baseline_mean, 20);
    assert.equal(r.baseline_standard_deviation, 5);
    assert.equal(r.deviation, -17.5);
    assert.equal(r.z_score, -3.5);
    assert.equal(r.anomaly_level, 'ANOMALOUS');
    assert.equal(r.calculated_at, '2026-10-09T12:00:00.000Z');
  });
  test('threshold_used says which pair decided and where it came from', () => {
    assert.deepEqual({ ...r.threshold_used }, { method: 'zscore', suspicious: 2, anomalous: 3, source: 'default' });
  });
  test('the result is immutable and every result has the same keys', () => {
    assert.ok(Object.isFrozen(r));
    assert.ok(Object.isFrozen(r.threshold_used));
    const keys = Object.keys(r).sort();
    assert.deepEqual(Object.keys(detect(null)).sort(), keys);
    assert.deepEqual(Object.keys(detect(unclassifiedResult('INSUFFICIENT_DATA'))).sort(), keys);
    assert.deepEqual(Object.keys(detect(resultWithScore(0))).sort(), keys);
  });
  test('scope guard: no risk score, alert severity or persistence fields', () => {
    const keys = Object.keys(r).join(' ').toLowerCase();
    assert.doesNotMatch(keys, /risk|severity|alert|escalat|consecutive|persist/);
  });
  test('the observation window is passed through when there is one', () => {
    const win = { start: '2026-10-09T08:00:00.000Z', end: '2026-10-09T09:00:00.000Z' };
    const w = detect(resultWithScore(2.5, { observed_at: null, observation_window: win }));
    assert.deepEqual({ ...w.observation_window }, win);
    assert.equal(w.observed_at, null);
  });
});

describe('does not recompute anything', () => {
  test('classifies primary_score even when other fields disagree with it', () => {
    // z_score says 0 and deviation says 0, but the primary score Round 1
    // reported is 4. The detector trusts the engine's score, not its own math.
    const r = detect(makeStatisticalResult({ z_score: 0, deviation: 0, primary_score: 4 }));
    assert.equal(r.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.equal(r.z_score, 0);
    assert.equal(r.primary_score, 4);
  });
});

describe('statuses that are not classified (never labelled anomalous)', () => {
  test('INSUFFICIENT_DATA is reported as such, even with an enormous deviation', () => {
    const r = detect(unclassifiedResult('INSUFFICIENT_DATA', { observed_value: 1e9, deviation: 1e9 - 20 }));
    assert.equal(r.anomaly_level, ANOMALY_LEVEL.INSUFFICIENT_DATA);
    assert.equal(r.reason, 'baseline_not_reliable_yet');
    assert.equal(r.primary_score, null);
    assert.equal(r.threshold_used, null);
    assert.equal(r.statistical_status, 'INSUFFICIENT_DATA');
  });
  test('ZERO_VARIANCE is reported as such and keeps deviation and direction', () => {
    const r = detect(unclassifiedResult('ZERO_VARIANCE', { baseline_standard_deviation: 0, deviation: 11, deviation_direction: 'above' }));
    assert.equal(r.anomaly_level, ANOMALY_LEVEL.ZERO_VARIANCE);
    assert.equal(r.reason, 'zero_variance_not_classified');
    assert.equal(r.deviation, 11);
    assert.equal(r.deviation_direction, 'above');
    assert.equal(r.primary_score, null);
  });
  test('INVALID_INPUT is reported as such', () => {
    const r = detect(unclassifiedResult('INVALID_INPUT'));
    assert.equal(r.anomaly_level, ANOMALY_LEVEL.INVALID_INPUT);
    assert.equal(r.reason, 'statistical_result_invalid');
  });
  test('a score present on a non-VALID result is ignored, not classified', () => {
    for (const status of ['INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT']) {
      const r = detect(makeStatisticalResult({ statistical_status: status, primary_score: 99, z_score: 99 }));
      assert.notEqual(r.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
      assert.equal(r.primary_score, null);
    }
  });
});

describe('malformed or missing statistical results', () => {
  test('non-objects are INVALID_INPUT', () => {
    for (const bad of [null, undefined, 5, 'x', [], true]) {
      const r = detect(bad);
      assert.equal(r.anomaly_level, ANOMALY_LEVEL.INVALID_INPUT);
      assert.equal(r.reason, 'statistical_result.not_an_object');
    }
  });
  test('missing or unknown status is INVALID_INPUT, never guessed', () => {
    for (const status of [undefined, null, '', 'MAYBE', 'valid', 3]) {
      const r = detect(makeStatisticalResult({ statistical_status: status }));
      assert.equal(r.anomaly_level, ANOMALY_LEVEL.INVALID_INPUT);
      assert.equal(r.reason, 'statistical_status.unrecognized');
    }
  });
  test('VALID but the score is missing / NaN / infinite / not a number is INVALID_INPUT', () => {
    for (const bad of [null, undefined, NaN, Infinity, -Infinity, '3', true, {}, []]) {
      const r = detect(makeStatisticalResult({ primary_score: bad }));
      assert.equal(r.anomaly_level, ANOMALY_LEVEL.INVALID_INPUT, String(bad));
      assert.equal(r.reason, 'statistical_result.primary_score.not_finite');
      assert.equal(r.primary_score, null);
      assertNoNonFinite(r);
    }
  });
  test('VALID but identity or method is bad is INVALID_INPUT', () => {
    assert.equal(detect(makeStatisticalResult({ user_id: '' })).reason, 'statistical_result.user_id.invalid');
    assert.equal(detect(makeStatisticalResult({ user_id: 42 })).reason, 'statistical_result.user_id.invalid');
    assert.equal(detect(makeStatisticalResult({ activity_type: null })).reason, 'statistical_result.activity_type.invalid');
    assert.equal(detect(makeStatisticalResult({ method: 'median' })).reason, 'statistical_result.method.invalid');
    assert.equal(detect(makeStatisticalResult({ method: undefined })).reason, 'statistical_result.method.invalid');
  });
  test('NaN / Infinity in other fields never reach the output', () => {
    const r = detect(
      makeStatisticalResult({
        observed_value: NaN,
        baseline_mean: Infinity,
        baseline_standard_deviation: -Infinity,
        deviation: NaN,
        z_score: Infinity,
        sample_count: 1.5,
      }),
    );
    assertNoNonFinite(r);
    assert.equal(r.observed_value, null);
    assert.equal(r.baseline_mean, null);
    assert.equal(r.z_score, null);
    assert.equal(r.sample_count, null);
    // the score itself was fine, so it is still classified
    assert.equal(r.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
  });
  test('an invalid identity is not echoed back', () => {
    const r = detect(makeStatisticalResult({ statistical_status: 'INVALID_INPUT', user_id: 'bad\nid', activity_type: 'x'.repeat(500) }));
    assert.equal(r.user_id, null);
    assert.equal(r.activity_type, null);
  });
  test('never throws on data, whatever it looks like', () => {
    const weird = [Object.create(null), { statistical_status: 'VALID' }, { statistical_status: 'VALID', primary_score: 3 }, new Date(), () => 1];
    for (const w of weird) assert.doesNotThrow(() => detect(w));
  });
});

describe('same detector for every activity type', () => {
  test('identical scores give identical levels across all UEBA categories', () => {
    for (const activity of ACTIVITY_TYPES) {
      assert.equal(levelOf(0.5, { activity_type: activity }), ANOMALY_LEVEL.NORMAL, activity);
      assert.equal(levelOf(2.5, { activity_type: activity }), ANOMALY_LEVEL.SUSPICIOUS, activity);
      assert.equal(levelOf(-3.5, { activity_type: activity }), ANOMALY_LEVEL.ANOMALOUS, activity);
      assert.equal(detect(resultWithScore(3, { activity_type: activity })).activity_type, activity);
    }
  });
  test('an activity-specific override applies to that activity only', () => {
    const config = { activityThresholds: { file_access: { zscore: { suspicious: 2.5, anomalous: 4 } } } };
    const file = detect(resultWithScore(3.2, { activity_type: 'file_access' }), { config });
    assert.equal(file.anomaly_level, ANOMALY_LEVEL.SUSPICIOUS);
    assert.deepEqual({ ...file.threshold_used }, { method: 'zscore', suspicious: 2.5, anomalous: 4, source: 'activity_override' });

    const clip = detect(resultWithScore(3.2, { activity_type: 'clipboard_activity' }), { config });
    assert.equal(clip.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.equal(clip.threshold_used.source, 'default');
  });
  test('an override for one method does not leak into another method', () => {
    const config = { activityThresholds: { file_access: { zscore: { suspicious: 5, anomalous: 6 } } } };
    const robust = detect(
      resultWithScore(3, { activity_type: 'file_access', method: 'robust_z', z_score: null }),
      { config },
    );
    assert.equal(robust.threshold_used.source, 'default');
    assert.equal(robust.threshold_used.method, 'robust_z');
  });
  test('odd activity names (like Object prototype keys) cannot hit inherited config', () => {
    for (const activity of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
      const r = detect(resultWithScore(2.5, { activity_type: activity }));
      assert.equal(r.anomaly_level, ANOMALY_LEVEL.SUSPICIOUS);
      assert.equal(r.threshold_used.source, 'default');
    }
  });
});

describe('scoring method decides which thresholds apply', () => {
  test('a robust score of 3 is only SUSPICIOUS (robust anomalous starts at 3.5)', () => {
    const plain = detect(resultWithScore(3));
    const robust = detect(resultWithScore(3, { method: 'robust_z', z_score: null }));
    assert.equal(plain.anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.equal(robust.anomaly_level, ANOMALY_LEVEL.SUSPICIOUS);
    assert.equal(robust.threshold_used.method, 'robust_z');
    assert.equal(detect(resultWithScore(3.5, { method: 'robust_z' })).anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.equal(detect(resultWithScore(-2.4, { method: 'robust_z' })).anomaly_level, ANOMALY_LEVEL.NORMAL);
  });
});

describe('configuration and options', () => {
  test('custom thresholds change the outcome without touching the detector', () => {
    const config = { thresholds: { zscore: { suspicious: 1, anomalous: 1.5 } } };
    assert.equal(levelOf(1.2), ANOMALY_LEVEL.NORMAL);
    assert.equal(detect(resultWithScore(1.2), { config }).anomaly_level, ANOMALY_LEVEL.SUSPICIOUS);
    assert.equal(detect(resultWithScore(1.5), { config }).anomaly_level, ANOMALY_LEVEL.ANOMALOUS);
    assert.deepEqual(
      { ...detect(resultWithScore(1.5), { config }).threshold_used },
      { method: 'zscore', suspicious: 1, anomalous: 1.5, source: 'default' },
    );
  });
  test('bad config / clock / options are programmer errors and throw', () => {
    const s = resultWithScore(3);
    assert.throws(() => detectAnomaly(s, { config: { thresholds: { zscore: { suspicious: 3, anomalous: 2 } } } }), TypeError);
    assert.throws(() => detectAnomaly(s, { config: 'x' }), TypeError);
    assert.throws(() => detectAnomaly(s, { now: () => 'not a date' }), TypeError);
    assert.throws(() => detectAnomaly(s, { now: 7 }), TypeError);
    assert.throws(() => detectAnomaly(s, null), TypeError);
  });
});

describe('determinism and purity', () => {
  test('same input and clock always give an identical result', () => {
    const stat = resultWithScore(2.7);
    const first = detect(stat);
    for (let i = 0; i < 25; i += 1) assert.deepEqual(detect(stat), first);
  });
  test('with the real clock only calculated_at differs', () => {
    const stat = resultWithScore(2.7);
    const { calculated_at: _a, ...a } = detectAnomaly(stat);
    const { calculated_at: _b, ...b } = detectAnomaly(stat);
    assert.deepEqual(a, b);
  });
  test('the input is never mutated (works on a deeply frozen input)', () => {
    const stat = deepFreeze(resultWithScore(3.1, { observation_window: { start: '2026-10-09T08:00:00.000Z', end: '2026-10-09T09:00:00.000Z' } }));
    const copy = JSON.parse(JSON.stringify(stat));
    assert.doesNotThrow(() => detect(stat));
    assert.deepEqual(JSON.parse(JSON.stringify(stat)), copy);
  });
});

describe('with the real Round 1 engine (analyzeBehavior -> detectAnomaly)', () => {
  const run = (value, baseline = makeBaseline(), config) => {
    const stat = analyzeBehavior(makeObservation({ observed_value: value }), baseline, { now: FIXED_NOW, ...(config ? { config } : {}) });
    return { stat, out: detect(stat) };
  };

  test('mean 20, sigma 5: 20 / 28 normal, 30 and 12 suspicious boundary, 35 and 5 anomalous', () => {
    assert.equal(run(20).out.anomaly_level, 'NORMAL');
    assert.equal(run(28).out.anomaly_level, 'NORMAL');
    assert.equal(run(30).out.anomaly_level, 'SUSPICIOUS'); // z = 2 exactly
    assert.equal(run(10).out.anomaly_level, 'SUSPICIOUS'); // z = -2 exactly
    assert.equal(run(35).out.anomaly_level, 'ANOMALOUS'); // z = 3 exactly
    assert.equal(run(5).out.anomaly_level, 'ANOMALOUS'); // z = -3 exactly
  });
  test('the detector adds nothing to the statistics: z, deviation and baseline pass through', () => {
    const { stat, out } = run(35);
    assert.equal(out.z_score, stat.z_score);
    assert.equal(out.deviation, stat.deviation);
    assert.equal(out.baseline_mean, stat.baseline_mean);
    assert.equal(out.baseline_standard_deviation, stat.baseline_standard_deviation);
    assert.equal(out.user_id, stat.user_id);
    assert.equal(out.observed_value, stat.observed_value);
  });
  test('warm-up: too few samples is INSUFFICIENT_DATA, not an anomaly', () => {
    const { out } = run(900, makeBaseline({ sample_count: 3 }));
    assert.equal(out.anomaly_level, 'INSUFFICIENT_DATA');
  });
  test('constant baseline: ZERO_VARIANCE, with the deviation kept', () => {
    const { out } = run(500, makeBaseline({ baseline_standard_deviation: 0 }));
    assert.equal(out.anomaly_level, 'ZERO_VARIANCE');
    assert.equal(out.deviation, 480);
    assert.equal(out.deviation_direction, 'above');
  });
  test('bad data upstream is INVALID_INPUT, not an anomaly', () => {
    const stat = analyzeBehavior(makeObservation({ observed_value: 'oops' }), makeBaseline(), { now: FIXED_NOW });
    const out = detect(stat);
    assert.equal(out.anomaly_level, 'INVALID_INPUT');
    assertNoNonFinite(out);
  });
  test('robust method flows through with the robust thresholds', () => {
    // median 18, MAD 4, x 30 -> robust z = 0.6745 * 12 / 4 = 2.0235, below the robust 2.5 -> NORMAL
    const normal = run(30, makeRobustBaseline(), { method: 'robust_z' });
    assert.equal(normal.stat.method, 'robust_z');
    assert.equal(normal.out.anomaly_level, 'NORMAL');
    assert.equal(normal.out.threshold_used.method, 'robust_z');
    // x 40 -> 0.6745 * 22 / 4 = 3.70975 -> ANOMALOUS (>= 3.5)
    assert.equal(run(40, makeRobustBaseline(), { method: 'robust_z' }).out.anomaly_level, 'ANOMALOUS');
    // x 34 -> 0.6745 * 16 / 4 = 2.698 -> SUSPICIOUS
    assert.equal(run(34, makeRobustBaseline(), { method: 'robust_z' }).out.anomaly_level, 'SUSPICIOUS');
  });
  test('robust method with MAD = 0 stays ZERO_VARIANCE through the detector', () => {
    const { out } = run(30, makeRobustBaseline({ baseline_mad: 0 }), { method: 'robust_z' });
    assert.equal(out.anomaly_level, 'ZERO_VARIANCE');
  });
});
