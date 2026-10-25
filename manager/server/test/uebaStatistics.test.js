const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  MAD_SCALE,
  applyTransform,
  computeDeviation,
  computeRelativeDeviation,
  computeDirection,
  computeZScore,
  computeRobustZ,
  computePercentileRank,
  roundForDisplay,
} = require('../src/lib/ueba/statistics');
const { DEFAULT_CONFIG } = require('../src/lib/ueba/contract');
const { approxEqual } = require('./helpers/uebaFixtures');

const CFG = DEFAULT_CONFIG;

describe('computeDeviation', () => {
  test('positive deviation', () => {
    assert.deepEqual(computeDeviation(35, 20), { deviation: 15, absolute_deviation: 15 });
  });
  test('negative deviation keeps its sign, absolute is positive', () => {
    assert.deepEqual(computeDeviation(10, 20), { deviation: -10, absolute_deviation: 10 });
  });
  test('zero deviation', () => {
    assert.deepEqual(computeDeviation(20, 20), { deviation: 0, absolute_deviation: 0 });
  });
  test('decimal values', () => {
    const r = computeDeviation(15.1, 12.5);
    assert.ok(approxEqual(r.deviation, 2.6));
    assert.ok(approxEqual(r.absolute_deviation, 2.6));
  });
  test('overflowing subtraction returns null, never Infinity', () => {
    assert.equal(computeDeviation(1e308, -1e308), null);
  });
  test('very large but representable values still work', () => {
    assert.deepEqual(computeDeviation(1e300, 1e300), { deviation: 0, absolute_deviation: 0 });
  });
});

describe('computeRelativeDeviation / computeDirection', () => {
  test('relative deviation is deviation over |mean|', () => {
    assert.equal(computeRelativeDeviation(15, 20, CFG), 0.75);
    assert.equal(computeRelativeDeviation(-10, -20, CFG), -0.5);
  });
  test('relative deviation is null when the mean is zero', () => {
    assert.equal(computeRelativeDeviation(5, 0, CFG), null);
  });
  test('direction above / below / equal', () => {
    assert.equal(computeDirection(1, 20, CFG), 'above');
    assert.equal(computeDirection(-1, 20, CFG), 'below');
    assert.equal(computeDirection(0, 20, CFG), 'equal');
  });
  test('direction treats float noise as equal', () => {
    assert.equal(computeDirection(1e-12, 20, CFG), 'equal');
  });
});

describe('computeZScore', () => {
  test('positive z-score (the 20 / 5 / 35 example)', () => {
    assert.deepEqual(computeZScore(15, 5, 20, CFG), { value: 3, zeroVariance: false, nonFinite: false });
  });
  test('negative z-score', () => {
    assert.equal(computeZScore(-10, 5, 20, CFG).value, -2);
  });
  test('zero z-score', () => {
    assert.equal(computeZScore(0, 5, 20, CFG).value, 0);
  });
  test('decimal z-score', () => {
    const z = computeZScore(2.6, 2.5, 12.5, CFG);
    assert.ok(approxEqual(z.value, 1.04));
  });
  test('sigma = 0 never divides: value null, zeroVariance true', () => {
    for (const deviation of [0, 7, -7]) {
      assert.deepEqual(computeZScore(deviation, 0, 20, CFG), { value: null, zeroVariance: true, nonFinite: false });
    }
  });
  test('sigma below the epsilon counts as zero', () => {
    assert.equal(computeZScore(5, 1e-10, 20, CFG).zeroVariance, true);
  });
  test('relative epsilon absorbs float noise on a huge mean', () => {
    // sigma 1e-5 against a mean of 1e9 is below 1e-12 * 1e9 = 1e-3
    assert.equal(computeZScore(1, 1e-5, 1e9, CFG).zeroVariance, true);
  });
  test('a tiny-but-real sigma that overflows the quotient is flagged non-finite', () => {
    const r = computeZScore(1e305, 1e-8, 0, CFG);
    assert.deepEqual(r, { value: null, zeroVariance: false, nonFinite: true });
  });
});

describe('computeRobustZ', () => {
  test('0.6745 * (x - median) / MAD', () => {
    const r = computeRobustZ(30, 18, 4, CFG);
    assert.ok(approxEqual(r.value, (MAD_SCALE * 12) / 4));
    assert.equal(r.zeroVariance, false);
  });
  test('negative side', () => {
    assert.ok(computeRobustZ(10, 18, 4, CFG).value < 0);
  });
  test('MAD = 0 is zero variance, with no fallback score', () => {
    assert.deepEqual(computeRobustZ(30, 18, 0, CFG), { value: null, zeroVariance: true, nonFinite: false });
  });
  test('overflow is flagged non-finite', () => {
    assert.equal(computeRobustZ(1e308, -1e308, 4, CFG).nonFinite, true);
  });
  test('robust z is far less affected than plain z by a skewed baseline', () => {
    // Baseline poisoned by one huge day: mean/sigma blow up, median/MAD do not.
    const plainZ = computeZScore(40 - 60, 140, 60, CFG).value; // mean 60, sigma 140
    const robust = computeRobustZ(40, 10, 3, CFG).value; // median 10, MAD 3
    assert.ok(Math.abs(plainZ) < 0.5, 'plain z is masked by the poisoned sigma');
    assert.ok(robust > 3.5, 'robust z still shows the deviation');
  });
});

describe('computePercentileRank', () => {
  const knots = [
    { p: 5, value: 2 },
    { p: 25, value: 8 },
    { p: 50, value: 18 },
    { p: 75, value: 24 },
    { p: 95, value: 40 },
  ];
  test('exact knot value returns its percentile', () => {
    assert.deepEqual(computePercentileRank(18, knots), { rank: 50, bound: null });
  });
  test('interpolates linearly between knots', () => {
    // 13 is halfway between 8 (p25) and 18 (p50) -> p37.5
    assert.deepEqual(computePercentileRank(13, knots), { rank: 37.5, bound: null });
  });
  test('below the lowest knot is a bound, not an estimate', () => {
    assert.deepEqual(computePercentileRank(-5, knots), { rank: 5, bound: 'at_most' });
  });
  test('above the highest knot is a bound, not an estimate', () => {
    assert.deepEqual(computePercentileRank(1000, knots), { rank: 95, bound: 'at_least' });
  });
  test('tied knot values return the middle of the tied range', () => {
    const tied = [
      { p: 10, value: 0 },
      { p: 50, value: 0 },
      { p: 90, value: 5 },
    ];
    assert.deepEqual(computePercentileRank(0, tied), { rank: 30, bound: null });
  });
});

describe('applyTransform', () => {
  test('none is the identity', () => {
    assert.equal(applyTransform(7.5, 'none'), 7.5);
  });
  test('log1p', () => {
    assert.ok(approxEqual(applyTransform(20, 'log1p'), Math.log1p(20)));
    assert.equal(applyTransform(0, 'log1p'), 0);
  });
  test('log1p outside its domain (<= -1) is null', () => {
    assert.equal(applyTransform(-1, 'log1p'), null);
    assert.equal(applyTransform(-5, 'log1p'), null);
  });
});

describe('roundForDisplay (display/persistence only)', () => {
  test('rounds half away from zero at the given places', () => {
    assert.equal(roundForDisplay(1.005, 2), 1.01);
    assert.equal(roundForDisplay(-1.005, 2), -1.01);
    assert.equal(roundForDisplay(2.5, 0), 3);
    assert.equal(roundForDisplay(-2.5, 0), -3);
  });
  test('default is 4 places', () => {
    assert.equal(roundForDisplay(1 / 3), 0.3333);
  });
  test('null/undefined/non-finite become null, tiny values become 0 (never -0)', () => {
    assert.equal(roundForDisplay(null), null);
    assert.equal(roundForDisplay(undefined), null);
    assert.equal(roundForDisplay(NaN), null);
    assert.equal(roundForDisplay(Infinity), null);
    assert.ok(Object.is(roundForDisplay(-1e-9), 0));
  });
  test('huge values are returned unchanged', () => {
    assert.equal(roundForDisplay(1e20), 1e20);
  });
});
