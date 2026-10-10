// Property-based and fuzz tests for the whole UEBA pipeline
// (analyzeBehavior -> detectAnomaly). Instead of hand-picked examples, these
// check rules that must hold for ANY input, over thousands of seeded random
// ones (deterministic: the seed is fixed, so a failure is reproducible).

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  analyzeBehavior,
  detectAnomaly,
  STATISTICAL_STATUS,
  ANOMALY_LEVEL,
} = require('../src/lib/ueba');
const { makeRng } = require('../scripts/ueba-eval/metrics');
const { FIXED_NOW } = require('./helpers/uebaAnomalyFixtures');

const STATUSES = new Set(Object.values(STATISTICAL_STATUS));
const LEVELS = new Set(Object.values(ANOMALY_LEVEL));
const RANK = { NORMAL: 0, SUSPICIOUS: 1, ANOMALOUS: 2 };

// Values that have broken real systems.
const NASTY = [
  undefined, null, NaN, Infinity, -Infinity, 0, -0, 1, -1, 1e308, -1e308, 1e-320, 5e-324,
  Number.MAX_SAFE_INTEGER, Number.MIN_SAFE_INTEGER, 2 ** 53, '', ' ', 'x', '20', 'NaN', '__proto__',
  true, false, {}, [], [1], () => 1, new Date(), new Date('x'), 10n, Symbol('s'),
  { start: 'x', end: 'y' }, { valueOf: () => 5 }, Object.create(null),
];

function pick(rng, list) {
  return list[Math.floor(rng() * list.length)];
}
function maybeNasty(rng, valid, p = 0.45) {
  return rng() < p ? pick(rng, NASTY) : valid;
}

function randomObservation(rng) {
  return {
    user_id: maybeNasty(rng, 'user-a', 0.15),
    activity_type: maybeNasty(rng, 'file_access', 0.15),
    observed_value: maybeNasty(rng, Math.round(rng() * 100) - 20, 0.4),
    observed_at: maybeNasty(rng, '2026-10-09T09:00:00Z', 0.2),
  };
}
function randomBaseline(rng) {
  const base = {
    baseline_mean: maybeNasty(rng, rng() * 40, 0.3),
    baseline_standard_deviation: maybeNasty(rng, rng() < 0.2 ? 0 : rng() * 10, 0.3),
    sample_count: maybeNasty(rng, Math.floor(rng() * 40), 0.25),
  };
  if (rng() < 0.5) {
    base.baseline_median = maybeNasty(rng, rng() * 40, 0.3);
    base.baseline_mad = maybeNasty(rng, rng() < 0.2 ? 0 : rng() * 8, 0.3);
  }
  if (rng() < 0.2) base.baseline_transform = pick(rng, ['none', 'log1p', 'sqrt', ...NASTY]);
  if (rng() < 0.1) base.user_id = pick(rng, ['user-a', 'user-b', ...NASTY]);
  return base;
}

function assertAllNumbersFinite(value, where) {
  if (typeof value === 'number') assert.ok(Number.isFinite(value), `${where} is not finite`);
  else if (value && typeof value === 'object') for (const [k, v] of Object.entries(value)) assertAllNumbersFinite(v, `${where}.${k}`);
}

describe('fuzz: garbage in, a well-formed answer out', () => {
  test('analyzeBehavior -> detectAnomaly never throws and never emits NaN/Infinity', () => {
    const rng = makeRng(20261009);
    const methods = ['zscore', 'robust_z'];
    for (let i = 0; i < 6000; i += 1) {
      const obs = randomObservation(rng);
      const base = randomBaseline(rng);
      const method = pick(rng, methods);
      let stat;
      let out;
      assert.doesNotThrow(() => {
        stat = analyzeBehavior(obs, base, { now: FIXED_NOW, config: { method } });
        out = detectAnomaly(stat, { now: FIXED_NOW });
      }, `iteration ${i}`);
      assert.ok(STATUSES.has(stat.statistical_status), `iteration ${i}`);
      assert.ok(LEVELS.has(out.anomaly_level), `iteration ${i}`);
      assertAllNumbersFinite(stat, `stat[${i}]`);
      assertAllNumbersFinite(out, `out[${i}]`);
      assert.ok(Object.isFrozen(stat) && Object.isFrozen(out));
      // A classification can only come from a VALID statistical result with a finite score.
      if (RANK[out.anomaly_level] !== undefined) {
        assert.equal(stat.statistical_status, 'VALID', `iteration ${i}`);
        assert.ok(Number.isFinite(out.primary_score), `iteration ${i}`);
        assert.ok(Number.isFinite(out.threshold_used.suspicious));
      } else {
        assert.equal(out.primary_score, null, `iteration ${i}`);
        assert.equal(out.threshold_used, null, `iteration ${i}`);
      }
    }
  });

  test('detectAnomaly on arbitrary objects never throws and never classifies junk', () => {
    const rng = makeRng(99);
    const fields = [
      'user_id', 'activity_type', 'observed_value', 'observed_at', 'observation_window', 'baseline_mean',
      'baseline_standard_deviation', 'sample_count', 'deviation', 'deviation_direction', 'z_score', 'method',
      'primary_score', 'statistical_status',
    ];
    const statuses = ['VALID', 'INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT', 'valid', 'OTHER'];
    for (let i = 0; i < 6000; i += 1) {
      const stat = {};
      for (const f of fields) if (rng() < 0.7) stat[f] = pick(rng, NASTY);
      if (rng() < 0.8) stat.statistical_status = pick(rng, statuses);
      if (rng() < 0.5) stat.method = pick(rng, ['zscore', 'robust_z', 'other']);
      if (rng() < 0.5) stat.primary_score = pick(rng, [3, -3, 2.5, 0, ...NASTY]);
      let out;
      assert.doesNotThrow(() => {
        out = detectAnomaly(stat, { now: FIXED_NOW });
      }, `iteration ${i}`);
      assert.ok(LEVELS.has(out.anomaly_level));
      assertAllNumbersFinite(out, `out[${i}]`);
      if (RANK[out.anomaly_level] !== undefined) {
        assert.equal(stat.statistical_status, 'VALID');
        assert.equal(typeof stat.primary_score, 'number');
        assert.ok(Number.isFinite(stat.primary_score));
      }
    }
  });
});

describe('properties over valid inputs', () => {
  function randomValidBaseline(rng) {
    return {
      baseline_mean: (rng() - 0.5) * 2000,
      baseline_standard_deviation: 0.01 + rng() * 100,
      sample_count: 10 + Math.floor(rng() * 90),
    };
  }
  const analyze = (x, base, config) =>
    analyzeBehavior({ user_id: 'u', activity_type: 'a', observed_value: x, observed_at: '2026-10-09T09:00:00Z' }, base, { now: FIXED_NOW, ...(config ? { config } : {}) });
  const detect = (stat) => detectAnomaly(stat, { now: FIXED_NOW });

  test('the level equals an independent recomputation from the definition', () => {
    const rng = makeRng(1);
    for (let i = 0; i < 4000; i += 1) {
      const base = randomValidBaseline(rng);
      const x = base.baseline_mean + (rng() - 0.5) * 12 * base.baseline_standard_deviation;
      const z = (x - base.baseline_mean) / base.baseline_standard_deviation;
      const expected = Math.abs(z) >= 3 ? 'ANOMALOUS' : Math.abs(z) >= 2 ? 'SUSPICIOUS' : 'NORMAL';
      const out = detect(analyze(x, base));
      assert.equal(out.anomaly_level, expected, `x=${x} z=${z}`);
      assert.equal(out.primary_score, z);
    }
  });

  test('moving further from the mean never lowers the level (both directions)', () => {
    const rng = makeRng(2);
    for (let i = 0; i < 300; i += 1) {
      const base = randomValidBaseline(rng);
      for (const sign of [1, -1]) {
        let previous = 0;
        for (let k = 0; k <= 160; k += 1) {
          const x = base.baseline_mean + sign * k * 0.05 * base.baseline_standard_deviation;
          const rank = RANK[detect(analyze(x, base)).anomaly_level];
          assert.ok(rank >= previous, `baseline ${i}, step ${k}, sign ${sign}`);
          previous = rank;
        }
        assert.equal(previous, 2, 'eventually anomalous');
      }
    }
  });

  test('symmetric: the same distance above or below the mean gives the same level', () => {
    const rng = makeRng(3);
    for (let i = 0; i < 3000; i += 1) {
      const sigma = 0.01 + rng() * 100;
      const base = { baseline_mean: 0, baseline_standard_deviation: sigma, sample_count: 30 };
      const d = rng() * 8 * sigma;
      assert.equal(detect(analyze(d, base)).anomaly_level, detect(analyze(-d, base)).anomaly_level);
    }
  });

  test('units do not matter: scaling observation, mean and sigma together keeps the verdict', () => {
    const rng = makeRng(4);
    for (let i = 0; i < 3000; i += 1) {
      const base = randomValidBaseline(rng);
      const x = base.baseline_mean + (rng() - 0.5) * 10 * base.baseline_standard_deviation;
      const factor = [0.25, 0.5, 2, 8, 1024][Math.floor(rng() * 5)]; // powers of two scale exactly
      const scaled = {
        baseline_mean: base.baseline_mean * factor,
        baseline_standard_deviation: base.baseline_standard_deviation * factor,
        sample_count: base.sample_count,
      };
      const a = detect(analyze(x, base));
      const b = detect(analyze(x * factor, scaled));
      assert.equal(a.anomaly_level, b.anomaly_level, `factor ${factor}`);
      assert.equal(a.primary_score, b.primary_score);
    }
  });

  test('a baseline that is not reliable yet is never judged, whatever the value', () => {
    const rng = makeRng(5);
    for (let i = 0; i < 2000; i += 1) {
      const base = { ...randomValidBaseline(rng), sample_count: Math.floor(rng() * 10) }; // 0-9 < default minimum 10
      const x = (rng() - 0.5) * 1e6;
      assert.equal(detect(analyze(x, base)).anomaly_level, 'INSUFFICIENT_DATA');
    }
  });

  test('a constant baseline is never classified, whatever the value', () => {
    const rng = makeRng(6);
    for (let i = 0; i < 2000; i += 1) {
      const base = { ...randomValidBaseline(rng), baseline_standard_deviation: 0 };
      const x = (rng() - 0.5) * 1e6;
      const out = detect(analyze(x, base));
      assert.equal(out.anomaly_level, 'ZERO_VARIANCE');
      assert.equal(out.primary_score, null);
      assert.equal(out.deviation, x - base.baseline_mean);
    }
  });

  test('raising a threshold can only lower or keep a level; lowering can only raise or keep it', () => {
    const rng = makeRng(7);
    const make = (s, a) => ({ thresholds: { zscore: { suspicious: s, anomalous: a } } });
    for (let i = 0; i < 3000; i += 1) {
      const base = randomValidBaseline(rng);
      const x = base.baseline_mean + (rng() - 0.5) * 12 * base.baseline_standard_deviation;
      const stat = analyze(x, base);
      const strict = RANK[detectAnomaly(stat, { now: FIXED_NOW, config: make(3, 4) }).anomaly_level];
      const normal = RANK[detectAnomaly(stat, { now: FIXED_NOW, config: make(2, 3) }).anomaly_level];
      const loose = RANK[detectAnomaly(stat, { now: FIXED_NOW, config: make(1, 2) }).anomaly_level];
      assert.ok(strict <= normal && normal <= loose, `x=${x}`);
    }
  });

  test('the detector adds nothing to the statistics: everything it echoes equals the statistical result', () => {
    const rng = makeRng(8);
    for (let i = 0; i < 1000; i += 1) {
      const base = randomValidBaseline(rng);
      const x = base.baseline_mean + (rng() - 0.5) * 10 * base.baseline_standard_deviation;
      const stat = analyze(x, base);
      const out = detect(stat);
      for (const key of ['user_id', 'activity_type', 'observed_value', 'baseline_mean', 'baseline_standard_deviation', 'sample_count', 'deviation', 'deviation_direction', 'z_score']) {
        assert.equal(out[key], stat[key], key);
      }
    }
  });

  test('deterministic: the same random input always gives the same answer', () => {
    const rng = makeRng(9);
    for (let i = 0; i < 500; i += 1) {
      const obs = randomObservation(rng);
      const base = randomBaseline(rng);
      const first = detect(analyze(obs.observed_value, base));
      assert.deepEqual(detect(analyze(obs.observed_value, base)), first);
    }
  });
});
