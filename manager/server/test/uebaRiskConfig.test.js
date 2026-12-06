// UEBA user risk score -- configuration (src/lib/ueba/risk/riskConfig.js).

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  RISK_SCORING_VERSION,
  DEFAULT_RISK_CONFIG,
  resolveRiskConfig,
  loadRiskConfigFromEnv,
  configHash,
  canonicalJson,
  levelFor,
} = require('../src/lib/ueba/risk/riskConfig');

describe('risk config: defaults', () => {
  test('resolving nothing gives the documented defaults', () => {
    const c = resolveRiskConfig();
    assert.deepEqual(c, {
      windowDays: 14,
      halfLifeDays: 7,
      levelWeights: { SUSPICIOUS: 0.4, ANOMALOUS: 1 },
      magnitudeCap: 2,
      fullConfidenceSamples: 21,
      familyCap: 3,
      aggregateFamilyWeight: 0.5,
      persistenceWeight: 1.5,
      diversityStep: 0.15,
      diversityCap: 1.6,
      diversityMinContribution: 0.25,
      curveK: 5,
      levels: { medium: 25, high: 50, critical: 75 },
      maxEvidenceRows: 2000,
    });
    assert.ok(Object.isFrozen(c) && Object.isFrozen(c.levels) && Object.isFrozen(c.levelWeights));
    assert.equal(RISK_SCORING_VERSION, 1);
  });

  test('the empty environment gives the defaults', () => {
    assert.deepEqual(loadRiskConfigFromEnv({}), resolveRiskConfig());
    assert.deepEqual(loadRiskConfigFromEnv({ UEBA_RISK_WINDOW_DAYS: '' }), resolveRiskConfig());
  });
});

describe('risk config: validation (invalid values throw, never default silently)', () => {
  const bad = [
    [{ windowDays: 0 }, /windowDays/],
    [{ windowDays: 91 }, /windowDays/],
    [{ windowDays: 1.5 }, /integer/],
    [{ halfLifeDays: 0 }, /halfLifeDays/],
    [{ magnitudeCap: 0.5 }, /magnitudeCap/],
    [{ fullConfidenceSamples: 0 }, /fullConfidenceSamples/],
    [{ familyCap: 0 }, /familyCap/],
    [{ aggregateFamilyWeight: 1.2 }, /aggregateFamilyWeight/],
    [{ persistenceWeight: -1 }, /persistenceWeight/],
    [{ diversityCap: 0.9 }, /diversityCap/],
    [{ diversityMinContribution: -0.1 }, /diversityMinContribution/],
    [{ diversityMinContribution: 101 }, /diversityMinContribution/],
    [{ diversityMinContribution: '0.25' }, /finite/],
    [{ curveK: 0 }, /curveK/],
    [{ curveK: NaN }, /finite/],
    [{ curveK: '5' }, /finite/],
    [{ maxEvidenceRows: 10001 }, /maxEvidenceRows/],
    [{ levels: { medium: 50, high: 50, critical: 75 } }, /ascending/],
    [{ levels: { medium: 25, high: 50, critical: 101 } }, /critical/],
    [{ levels: { medium: 0 } }, /medium/],
    [{ levels: { severe: 90 } }, /unknown level/],
    [{ levelWeights: { SUSPICIOUS: 2 } }, /cannot weigh more/],
    [{ levelWeights: { ANOMALOUS: 0 } }, /ANOMALOUS/],
    [{ levelWeights: { NORMAL: 1 } }, /unknown level weight/],
    [{ somethingElse: 1 }, /unknown setting/],
    ['x', /must be an object/],
    [[], /must be an object/],
  ];
  for (const [input, message] of bad) {
    test(`rejects ${JSON.stringify(input)}`, () => {
      assert.throws(() => resolveRiskConfig(input), message);
    });
  }

  test('partial level bands and weights merge with the defaults', () => {
    const c = resolveRiskConfig({ levels: { critical: 90 }, levelWeights: { SUSPICIOUS: 0.2 } });
    assert.deepEqual(c.levels, { medium: 25, high: 50, critical: 90 });
    assert.deepEqual(c.levelWeights, { SUSPICIOUS: 0.2, ANOMALOUS: 1 });
  });
});

describe('risk config: environment', () => {
  test('reads every variable', () => {
    const c = loadRiskConfigFromEnv({
      UEBA_RISK_WINDOW_DAYS: '21',
      UEBA_RISK_HALF_LIFE_DAYS: '3.5',
      UEBA_RISK_SUSPICIOUS_WEIGHT: '0.3',
      UEBA_RISK_ANOMALOUS_WEIGHT: '1.2',
      UEBA_RISK_MAGNITUDE_CAP: '3',
      UEBA_RISK_FULL_CONFIDENCE_SAMPLES: '28',
      UEBA_RISK_FAMILY_CAP: '4',
      UEBA_RISK_AGGREGATE_FAMILY_WEIGHT: '0.25',
      UEBA_RISK_PERSISTENCE_WEIGHT: '2',
      UEBA_RISK_DIVERSITY_STEP: '0.1',
      UEBA_RISK_DIVERSITY_CAP: '1.5',
      UEBA_RISK_DIVERSITY_MIN_CONTRIBUTION: '0.5',
      UEBA_RISK_CURVE_K: '6',
      UEBA_RISK_LEVELS: '{"medium":20,"high":45,"critical":70}',
      UEBA_RISK_MAX_EVIDENCE_ROWS: '500',
    });
    assert.deepEqual(c, {
      windowDays: 21, halfLifeDays: 3.5, levelWeights: { SUSPICIOUS: 0.3, ANOMALOUS: 1.2 },
      magnitudeCap: 3, fullConfidenceSamples: 28, familyCap: 4, aggregateFamilyWeight: 0.25,
      persistenceWeight: 2, diversityStep: 0.1, diversityCap: 1.5, diversityMinContribution: 0.5, curveK: 6,
      levels: { medium: 20, high: 45, critical: 70 }, maxEvidenceRows: 500,
    });
  });

  test('invalid environment values throw', () => {
    assert.throws(() => loadRiskConfigFromEnv({ UEBA_RISK_CURVE_K: 'abc' }), /UEBA_RISK_CURVE_K must be a finite number/);
    assert.throws(() => loadRiskConfigFromEnv({ UEBA_RISK_LEVELS: '{nope' }), /UEBA_RISK_LEVELS must be valid JSON/);
    assert.throws(() => loadRiskConfigFromEnv({ UEBA_RISK_WINDOW_DAYS: '0' }), /windowDays/);
  });
});

describe('risk config: hash and levels', () => {
  test('the hash is stable, 64 hex characters, and independent of key order', () => {
    const a = resolveRiskConfig();
    const b = resolveRiskConfig({ curveK: 5, windowDays: 14 });
    assert.match(configHash(a), /^[0-9a-f]{64}$/);
    assert.equal(configHash(a), configHash(b));
    assert.equal(canonicalJson({ b: 1, a: { d: 2, c: [3, { f: 1, e: 0 }] } }), '{"a":{"c":[3,{"e":0,"f":1}],"d":2},"b":1}');
  });

  test('any parameter change changes the hash', () => {
    const base = configHash(resolveRiskConfig());
    for (const over of [{ curveK: 5.0001 }, { windowDays: 15 }, { levels: { critical: 76 } }, { levelWeights: { SUSPICIOUS: 0.41 } }, { diversityMinContribution: 0.26 }]) {
      assert.notEqual(configHash(resolveRiskConfig(over)), base, JSON.stringify(over));
    }
  });

  test('level bands: lower bound inclusive', () => {
    const L = DEFAULT_RISK_CONFIG.levels;
    const cases = [[0, 'low'], [24, 'low'], [25, 'medium'], [49, 'medium'], [50, 'high'], [74, 'high'], [75, 'critical'], [100, 'critical']];
    for (const [score, level] of cases) assert.equal(levelFor(score, L), level, String(score));
    for (const bad of [-1, 101, 2.5, NaN, '50', null]) assert.throws(() => levelFor(bad, L), TypeError);
  });
});
