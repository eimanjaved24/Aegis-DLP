const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  ANOMALY_LEVEL,
  CLASSIFIED_LEVELS,
  DEFAULT_ANOMALY_CONFIG,
  resolveAnomalyConfig,
  loadAnomalyConfigFromEnv,
  thresholdsFor,
} = require('../src/lib/ueba/anomalyConfig');

describe('levels', () => {
  test('the six levels, and which are real classifications', () => {
    assert.deepEqual(Object.keys(ANOMALY_LEVEL).sort(), [
      'ANOMALOUS',
      'INSUFFICIENT_DATA',
      'INVALID_INPUT',
      'NORMAL',
      'SUSPICIOUS',
      'ZERO_VARIANCE',
    ]);
    assert.deepEqual([...CLASSIFIED_LEVELS], ['NORMAL', 'SUSPICIOUS', 'ANOMALOUS']);
    assert.ok(Object.isFrozen(ANOMALY_LEVEL));
  });
  test('the non-classified levels reuse the statistical status names', () => {
    for (const status of ['INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT']) {
      assert.equal(ANOMALY_LEVEL[status], status);
    }
  });
});

describe('resolveAnomalyConfig', () => {
  test('no overrides returns the defaults, frozen', () => {
    const c = resolveAnomalyConfig();
    assert.deepEqual({ ...c.thresholds.zscore }, { suspicious: 2, anomalous: 3 });
    assert.deepEqual({ ...c.thresholds.robust_z }, { suspicious: 2.5, anomalous: 3.5 });
    assert.deepEqual({ ...c.activityThresholds }, {});
    assert.ok(Object.isFrozen(c));
    assert.ok(Object.isFrozen(c.thresholds));
    assert.ok(Object.isFrozen(c.thresholds.zscore));
  });
  test('overriding one method leaves the other at its default', () => {
    const c = resolveAnomalyConfig({ thresholds: { zscore: { suspicious: 2.5, anomalous: 3.5 } } });
    assert.deepEqual({ ...c.thresholds.zscore }, { suspicious: 2.5, anomalous: 3.5 });
    assert.deepEqual({ ...c.thresholds.robust_z }, { suspicious: 2.5, anomalous: 3.5 });
  });
  test('defaults are not mutated by overrides', () => {
    resolveAnomalyConfig({ thresholds: { zscore: { suspicious: 9, anomalous: 10 } } });
    assert.deepEqual({ ...DEFAULT_ANOMALY_CONFIG.thresholds.zscore }, { suspicious: 2, anomalous: 3 });
  });
  test('per-activity overrides are kept per activity and per method', () => {
    const c = resolveAnomalyConfig({
      activityThresholds: { file_access: { zscore: { suspicious: 2.5, anomalous: 4 } } },
    });
    assert.deepEqual({ ...c.activityThresholds.file_access.zscore }, { suspicious: 2.5, anomalous: 4 });
  });
  test('rejects a pair that is not ordered, positive and finite', () => {
    const bad = [
      { suspicious: 3, anomalous: 2 },
      { suspicious: 2, anomalous: 2 },
      { suspicious: 0, anomalous: 3 },
      { suspicious: -1, anomalous: 3 },
      { suspicious: NaN, anomalous: 3 },
      { suspicious: 2, anomalous: Infinity },
      { suspicious: '2', anomalous: 3 },
      { suspicious: 2 },
      null,
      5,
    ];
    for (const pair of bad) {
      assert.throws(() => resolveAnomalyConfig({ thresholds: { zscore: pair } }), TypeError, JSON.stringify(pair));
    }
  });
  test('rejects unknown methods, bad shapes and bad activity keys', () => {
    assert.throws(() => resolveAnomalyConfig({ thresholds: { median: { suspicious: 1, anomalous: 2 } } }), TypeError);
    assert.throws(() => resolveAnomalyConfig({ thresholds: 5 }), TypeError);
    assert.throws(() => resolveAnomalyConfig('x'), TypeError);
    assert.throws(() => resolveAnomalyConfig([]), TypeError);
    assert.throws(() => resolveAnomalyConfig({ activityThresholds: [] }), TypeError);
    assert.throws(() => resolveAnomalyConfig({ activityThresholds: { '': { zscore: { suspicious: 1, anomalous: 2 } } } }), TypeError);
    assert.throws(
      () => resolveAnomalyConfig({ activityThresholds: JSON.parse('{"__proto__":{"zscore":{"suspicious":1,"anomalous":2}}}') }),
      TypeError,
    );
    assert.throws(
      () => resolveAnomalyConfig({ activityThresholds: { file_access: { zscore: { suspicious: 5, anomalous: 4 } } } }),
      TypeError,
    );
  });
});

describe('loadAnomalyConfigFromEnv', () => {
  test('an empty environment gives the defaults', () => {
    const c = loadAnomalyConfigFromEnv({});
    assert.deepEqual({ ...c.thresholds.zscore }, { suspicious: 2, anomalous: 3 });
    assert.deepEqual({ ...c.thresholds.robust_z }, { suspicious: 2.5, anomalous: 3.5 });
  });
  test('reads both thresholds for each method', () => {
    const c = loadAnomalyConfigFromEnv({
      UEBA_ZSCORE_SUSPICIOUS: '2.5',
      UEBA_ZSCORE_ANOMALOUS: '3.5',
      UEBA_ROBUST_Z_SUSPICIOUS: '3',
      UEBA_ROBUST_Z_ANOMALOUS: '4',
    });
    assert.deepEqual({ ...c.thresholds.zscore }, { suspicious: 2.5, anomalous: 3.5 });
    assert.deepEqual({ ...c.thresholds.robust_z }, { suspicious: 3, anomalous: 4 });
  });
  test('setting only one half keeps the other half at its default', () => {
    const c = loadAnomalyConfigFromEnv({ UEBA_ZSCORE_ANOMALOUS: '4' });
    assert.deepEqual({ ...c.thresholds.zscore }, { suspicious: 2, anomalous: 4 });
  });
  test('empty strings count as unset', () => {
    const c = loadAnomalyConfigFromEnv({ UEBA_ZSCORE_SUSPICIOUS: '', UEBA_ACTIVITY_THRESHOLDS: '' });
    assert.deepEqual({ ...c.thresholds.zscore }, { suspicious: 2, anomalous: 3 });
  });
  test('per-activity overrides come from JSON', () => {
    const c = loadAnomalyConfigFromEnv({
      UEBA_ACTIVITY_THRESHOLDS: '{"file_access":{"zscore":{"suspicious":2.5,"anomalous":3.5}}}',
    });
    assert.deepEqual({ ...thresholdsFor(c, 'file_access', 'zscore') }, { suspicious: 2.5, anomalous: 3.5, source: 'activity_override' });
    assert.equal(thresholdsFor(c, 'clipboard_activity', 'zscore').source, 'default');
  });
  test('invalid values throw, naming the variable, instead of falling back to defaults', () => {
    assert.throws(() => loadAnomalyConfigFromEnv({ UEBA_ZSCORE_SUSPICIOUS: 'abc' }), /UEBA_ZSCORE_SUSPICIOUS/);
    assert.throws(() => loadAnomalyConfigFromEnv({ UEBA_ROBUST_Z_ANOMALOUS: 'Infinity' }), /UEBA_ROBUST_Z_ANOMALOUS/);
    assert.throws(() => loadAnomalyConfigFromEnv({ UEBA_ACTIVITY_THRESHOLDS: '{not json' }), /UEBA_ACTIVITY_THRESHOLDS/);
  });
  test('values that parse but break the ordering rule throw', () => {
    assert.throws(() => loadAnomalyConfigFromEnv({ UEBA_ZSCORE_SUSPICIOUS: '5' }), TypeError); // 5 >= default anomalous 3
    assert.throws(() => loadAnomalyConfigFromEnv({ UEBA_ZSCORE_ANOMALOUS: '1' }), TypeError); // 1 <= default suspicious 2
    assert.throws(() => loadAnomalyConfigFromEnv({ UEBA_ZSCORE_SUSPICIOUS: '-1' }), TypeError);
  });
  test('defaults to process.env and does not touch it', () => {
    const before = JSON.stringify(process.env);
    assert.doesNotThrow(() => loadAnomalyConfigFromEnv());
    assert.equal(JSON.stringify(process.env), before);
  });
});

describe('thresholdsFor', () => {
  const c = resolveAnomalyConfig({ activityThresholds: { file_access: { zscore: { suspicious: 2.5, anomalous: 4 } } } });
  test('uses the activity override for that activity and method only', () => {
    assert.deepEqual({ ...thresholdsFor(c, 'file_access', 'zscore') }, { suspicious: 2.5, anomalous: 4, source: 'activity_override' });
    assert.deepEqual({ ...thresholdsFor(c, 'file_access', 'robust_z') }, { suspicious: 2.5, anomalous: 3.5, source: 'default' });
    assert.deepEqual({ ...thresholdsFor(c, 'application_usage', 'zscore') }, { suspicious: 2, anomalous: 3, source: 'default' });
  });
  test('inherited Object properties are never mistaken for overrides', () => {
    for (const activity of ['constructor', 'toString', '__proto__', 'hasOwnProperty', 'valueOf']) {
      assert.equal(thresholdsFor(c, activity, 'zscore').source, 'default');
    }
  });
});
