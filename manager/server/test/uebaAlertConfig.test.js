// UEBA behavioural alerts (Phase 3): configuration defaults, validation and
// environment loading. Pure; no database.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  DEFAULT_ALERT_CONFIG,
  resolveAlertConfig,
  loadAlertConfigFromEnv,
  RISK_ALERT_LEVELS,
} = require('../src/lib/ueba/alerts/alertConfig');

describe('alert config: defaults (master plan 10.2)', () => {
  test('nothing given -> the documented defaults', () => {
    assert.deepEqual({ ...resolveAlertConfig() }, {
      extremeFactor: 2, persistentSeverity: 'high', extremeSeverity: 'medium', riskMinLevel: 'high',
    });
    assert.deepEqual({ ...resolveAlertConfig({}) }, { ...DEFAULT_ALERT_CONFIG });
    assert.ok(Object.isFrozen(resolveAlertConfig()));
  });

  test('risk alerts only for high or critical', () => {
    assert.deepEqual([...RISK_ALERT_LEVELS], ['high', 'critical']);
  });

  test('a partial config is completed with the defaults', () => {
    const c = resolveAlertConfig({ extremeFactor: 3 });
    assert.equal(c.extremeFactor, 3);
    assert.equal(c.persistentSeverity, 'high');
  });
});

describe('alert config: invalid values throw, never fall back', () => {
  const bad = [
    [{ extremeFactor: 0.99 }, /extremeFactor/],
    [{ extremeFactor: 101 }, /extremeFactor/],
    [{ extremeFactor: NaN }, /extremeFactor/],
    [{ extremeFactor: '2' }, /extremeFactor/],
    [{ persistentSeverity: 'urgent' }, /persistentSeverity/],
    [{ extremeSeverity: 'HIGH' }, /extremeSeverity/],
    [{ riskMinLevel: 'medium' }, /riskMinLevel/],
    [{ riskMinLevel: 'low' }, /riskMinLevel/],
    [{ cooldownHours: 24 }, /unknown setting/],
    ['config', /must be an object/],
  ];
  for (const [input, message] of bad) {
    test(JSON.stringify(input), () => {
      assert.throws(() => resolveAlertConfig(input), (err) => err instanceof TypeError && message.test(err.message));
    });
  }

  test('the boundary values are accepted', () => {
    assert.equal(resolveAlertConfig({ extremeFactor: 1 }).extremeFactor, 1);
    assert.equal(resolveAlertConfig({ extremeFactor: 100 }).extremeFactor, 100);
    assert.equal(resolveAlertConfig({ riskMinLevel: 'critical' }).riskMinLevel, 'critical');
    assert.equal(resolveAlertConfig({ persistentSeverity: 'low' }).persistentSeverity, 'low');
  });
});

describe('alert config: environment', () => {
  test('reads every variable (case-insensitive enums)', () => {
    const c = loadAlertConfigFromEnv({
      UEBA_ALERT_EXTREME_FACTOR: '2.5',
      UEBA_ALERT_PERSISTENT_SEVERITY: 'Critical',
      UEBA_ALERT_EXTREME_SEVERITY: 'high',
      UEBA_ALERT_RISK_MIN_LEVEL: ' critical ',
    });
    assert.deepEqual({ ...c }, { extremeFactor: 2.5, persistentSeverity: 'critical', extremeSeverity: 'high', riskMinLevel: 'critical' });
  });

  test('empty or absent variables mean the defaults', () => {
    assert.deepEqual({ ...loadAlertConfigFromEnv({}) }, { ...DEFAULT_ALERT_CONFIG });
    assert.deepEqual({ ...loadAlertConfigFromEnv({ UEBA_ALERT_EXTREME_FACTOR: '' }) }, { ...DEFAULT_ALERT_CONFIG });
  });

  test('invalid variables throw', () => {
    assert.throws(() => loadAlertConfigFromEnv({ UEBA_ALERT_EXTREME_FACTOR: 'twice' }), /UEBA_ALERT_EXTREME_FACTOR/);
    assert.throws(() => loadAlertConfigFromEnv({ UEBA_ALERT_RISK_MIN_LEVEL: 'medium' }), /riskMinLevel/);
    assert.throws(() => loadAlertConfigFromEnv({ UEBA_ALERT_EXTREME_SEVERITY: 'severe' }), /extremeSeverity/);
  });
});
