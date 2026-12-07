// UEBA behavioural risk escalation (Phase 4): policy defaults, validation,
// hashing and environment loading. Pure; no database.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_ESCALATION_POLICY,
  ESCALATION_POLICY_VERSION,
  ESCALATION_TRIGGER,
  resolveEscalationPolicy,
  policyHash,
  toPolicyRecord,
  loadEscalationPolicyFromEnv,
} = require('../src/lib/ueba/escalation/escalationPolicy');

describe('escalation policy: defaults (master plan section 11)', () => {
  test('nothing given -> the plan defaults', () => {
    assert.deepEqual({ ...resolveEscalationPolicy() }, {
      minEscalationLevel: 'medium', jumpPoints: 20, jumpDays: 3, sustainedDays: 3, cooldownHours: 24,
    });
    assert.deepEqual({ ...resolveEscalationPolicy({}) }, { ...DEFAULT_ESCALATION_POLICY });
    assert.ok(Object.isFrozen(resolveEscalationPolicy()));
    assert.equal(ESCALATION_POLICY_VERSION, 1);
  });

  test('the four triggers of the plan', () => {
    assert.deepEqual(Object.values(ESCALATION_TRIGGER).sort(),
      ['de_escalation', 'level_increase', 'score_jump', 'sustained_critical']);
  });

  test('a partial policy is completed with the defaults', () => {
    const p = resolveEscalationPolicy({ jumpPoints: 30 });
    assert.equal(p.jumpPoints, 30);
    assert.equal(p.cooldownHours, 24);
  });

  test('boundaries that are valid', () => {
    for (const ok of [
      { minEscalationLevel: 'high' }, { minEscalationLevel: 'critical' },
      { jumpPoints: 1 }, { jumpPoints: 100 },
      { jumpDays: 0.5 }, { jumpDays: 90 }, { sustainedDays: 90 }, { sustainedDays: 0.25 },
      { cooldownHours: 0 }, { cooldownHours: 720 }, { cooldownHours: 1.5 },
    ]) assert.doesNotThrow(() => resolveEscalationPolicy(ok), JSON.stringify(ok));
  });
});

describe('escalation policy: invalid values throw, never fall back', () => {
  const bad = [
    [{ minEscalationLevel: 'low' }, /minEscalationLevel/],
    [{ minEscalationLevel: 'HIGH' }, /minEscalationLevel/],
    [{ jumpPoints: 0 }, /jumpPoints/],
    [{ jumpPoints: 101 }, /jumpPoints/],
    [{ jumpPoints: 20.5 }, /jumpPoints/],
    [{ jumpPoints: '20' }, /jumpPoints/],
    [{ jumpDays: 0 }, /jumpDays/],
    [{ jumpDays: 90.01 }, /jumpDays/],
    [{ jumpDays: NaN }, /jumpDays/],
    [{ sustainedDays: -1 }, /sustainedDays/],
    [{ sustainedDays: Infinity }, /sustainedDays/],
    [{ cooldownHours: -0.1 }, /cooldownHours/],
    [{ cooldownHours: 721 }, /cooldownHours/],
    [{ cooldownHours: null }, /cooldownHours/],
    [{ cooldownDays: 1 }, /unknown setting "cooldownDays"/],
  ];
  for (const [input, re] of bad) {
    test(`rejects ${JSON.stringify(input)}`, () => assert.throws(() => resolveEscalationPolicy(input), re));
  }
  test('not an object', () => {
    assert.throws(() => resolveEscalationPolicy([]), /must be an object/);
    assert.throws(() => resolveEscalationPolicy('x'), /must be an object/);
  });
});

describe('escalation policy: hash and database record', () => {
  test('hash is stable, key-order independent and changes with any setting', () => {
    const a = policyHash({ jumpPoints: 20, jumpDays: 3 });
    const b = policyHash({ jumpDays: 3, jumpPoints: 20 });
    assert.equal(a, b);
    assert.equal(a, policyHash({}));
    assert.match(a, /^[0-9a-f]{64}$/);
    assert.notEqual(a, policyHash({ cooldownHours: 12 }));
  });

  test('record carries the version, the hash and every setting in snake_case', () => {
    assert.deepEqual(toPolicyRecord({ minEscalationLevel: 'high' }), {
      version: 1,
      hash: policyHash({ minEscalationLevel: 'high' }),
      min_escalation_level: 'high',
      jump_points: 20,
      jump_days: 3,
      sustained_days: 3,
      cooldown_hours: 24,
    });
    assert.throws(() => toPolicyRecord({ jumpPoints: 0 }), /jumpPoints/);
  });
});

describe('escalation policy: environment', () => {
  test('unset or blank -> defaults', () => {
    assert.deepEqual({ ...loadEscalationPolicyFromEnv({}) }, { ...DEFAULT_ESCALATION_POLICY });
    assert.deepEqual({ ...loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '  ' }) }, { ...DEFAULT_ESCALATION_POLICY });
  });

  test('JSON object, partial', () => {
    const p = loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '{"jumpPoints":25,"cooldownHours":0}' });
    assert.equal(p.jumpPoints, 25);
    assert.equal(p.cooldownHours, 0);
    assert.equal(p.sustainedDays, 3);
  });

  test('invalid JSON, a non-object or an invalid value throws', () => {
    assert.throws(() => loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '{jumpPoints:1}' }), /valid JSON/);
    assert.throws(() => loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '[1]' }), /JSON object/);
    assert.throws(() => loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '20' }), /JSON object/);
    assert.throws(() => loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '{"jumpDays":0}' }), /jumpDays/);
    assert.throws(() => loadEscalationPolicyFromEnv({ UEBA_RISK_ESCALATION_POLICY: '{"x":1}' }), /unknown setting/);
  });
});
