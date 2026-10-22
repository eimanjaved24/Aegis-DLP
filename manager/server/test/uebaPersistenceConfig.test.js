const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  PERSISTENCE_STATUS,
  OPEN_STATUSES,
  CLOSED_STATUSES,
  DEFAULT_PERSISTENCE_CONFIG,
  resolvePersistenceConfig,
  loadPersistenceConfigFromEnv,
  rulesFor,
} = require('../src/lib/ueba/persistenceConfig');

describe('persistence defaults', () => {
  test('documented defaults', () => {
    assert.deepEqual(
      { ...DEFAULT_PERSISTENCE_CONFIG.rules, countedLevels: [...DEFAULT_PERSISTENCE_CONFIG.rules.countedLevels] },
      {
        windowSeconds: 86400,
        minAnomalies: 3,
        countedLevels: ['ANOMALOUS'],
        recoveryNormalObservations: 3,
        periodSeconds: 3600,
        minDistinctPeriods: 1,
      },
    );
  });

  test('four states, two open and two closed', () => {
    assert.deepEqual(Object.values(PERSISTENCE_STATUS).sort(), ['EXPIRED', 'PERSISTENT', 'RECOVERED', 'TRACKING']);
    assert.deepEqual([...OPEN_STATUSES], ['TRACKING', 'PERSISTENT']);
    assert.deepEqual([...CLOSED_STATUSES], ['RECOVERED', 'EXPIRED']);
  });

  test('configs are frozen', () => {
    assert.ok(Object.isFrozen(DEFAULT_PERSISTENCE_CONFIG));
    assert.ok(Object.isFrozen(resolvePersistenceConfig({ rules: { minAnomalies: 4 } }).rules));
  });
});

describe('resolvePersistenceConfig', () => {
  test('overrides merge over defaults', () => {
    const cfg = resolvePersistenceConfig({ rules: { minAnomalies: 5, countedLevels: ['SUSPICIOUS', 'ANOMALOUS'] } });
    assert.equal(cfg.rules.minAnomalies, 5);
    assert.equal(cfg.rules.windowSeconds, 86400);
    assert.deepEqual([...cfg.rules.countedLevels], ['ANOMALOUS', 'SUSPICIOUS']);
  });

  test('a single anomaly can never be persistent: minAnomalies below 2 is refused', () => {
    assert.throws(() => resolvePersistenceConfig({ rules: { minAnomalies: 1 } }), /minAnomalies/);
    assert.throws(() => resolvePersistenceConfig({ rules: { minAnomalies: 0 } }), /minAnomalies/);
  });

  test('rejects non-integers, out-of-range values and unknown keys', () => {
    assert.throws(() => resolvePersistenceConfig({ rules: { windowSeconds: 1.5 } }), /windowSeconds/);
    assert.throws(() => resolvePersistenceConfig({ rules: { windowSeconds: 10 } }), /windowSeconds/);
    assert.throws(() => resolvePersistenceConfig({ rules: { windowSeconds: 99999999 } }), /windowSeconds/);
    assert.throws(() => resolvePersistenceConfig({ rules: { recoveryNormalObservations: 0 } }), /recoveryNormalObservations/);
    assert.throws(() => resolvePersistenceConfig({ rules: { bogus: 1 } }), /unknown rule/);
    assert.throws(() => resolvePersistenceConfig({ bogus: {} }), /unknown key/);
    assert.throws(() => resolvePersistenceConfig('x'), /object/);
  });

  test('only SUSPICIOUS and ANOMALOUS may be counted', () => {
    for (const bad of [['NORMAL'], ['INSUFFICIENT_DATA'], ['ZERO_VARIANCE'], ['INVALID_INPUT'], [], 'ANOMALOUS']) {
      assert.throws(() => resolvePersistenceConfig({ rules: { countedLevels: bad } }), /countedLevels/);
    }
  });

  test('a period rule the window cannot satisfy is refused', () => {
    assert.throws(
      () => resolvePersistenceConfig({ rules: { windowSeconds: 3600, periodSeconds: 3600, minDistinctPeriods: 5 } }),
      /can never be met/,
    );
    assert.doesNotThrow(() => resolvePersistenceConfig({ rules: { windowSeconds: 86400, periodSeconds: 3600, minDistinctPeriods: 5 } }));
  });

  test('activity overrides inherit the global rules and are validated', () => {
    const cfg = resolvePersistenceConfig({
      rules: { windowSeconds: 7200 },
      activityRules: { file_access: { minAnomalies: 6 } },
    });
    assert.equal(cfg.activityRules.file_access.minAnomalies, 6);
    assert.equal(cfg.activityRules.file_access.windowSeconds, 7200);
    assert.throws(() => resolvePersistenceConfig({ activityRules: { file_access: { minAnomalies: 1 } } }), /minAnomalies/);
    assert.throws(() => resolvePersistenceConfig({ activityRules: { '': { minAnomalies: 4 } } }), /activity_type/);
    assert.throws(() => resolvePersistenceConfig({ activityRules: [] }), /object/);
  });

  test('rulesFor picks the override and reports its source', () => {
    const cfg = resolvePersistenceConfig({ activityRules: { file_access: { minAnomalies: 6 } } });
    assert.equal(rulesFor(cfg, 'file_access').minAnomalies, 6);
    assert.equal(rulesFor(cfg, 'file_access').source, 'activity_override');
    assert.equal(rulesFor(cfg, 'clipboard_activity').minAnomalies, 3);
    assert.equal(rulesFor(cfg, 'clipboard_activity').source, 'default');
    assert.equal(rulesFor(cfg, 'constructor').source, 'default');
  });
});

describe('loadPersistenceConfigFromEnv', () => {
  test('empty environment gives the defaults', () => {
    const cfg = loadPersistenceConfigFromEnv({});
    assert.equal(cfg.rules.minAnomalies, 3);
    assert.equal(cfg.rules.windowSeconds, 86400);
  });

  test('reads every variable', () => {
    const cfg = loadPersistenceConfigFromEnv({
      UEBA_PERSISTENCE_WINDOW_SECONDS: '7200',
      UEBA_PERSISTENCE_MIN_ANOMALIES: '4',
      UEBA_PERSISTENCE_COUNT_SUSPICIOUS: 'true',
      UEBA_PERSISTENCE_RECOVERY_NORMALS: '5',
      UEBA_PERSISTENCE_PERIOD_SECONDS: '600',
      UEBA_PERSISTENCE_MIN_DISTINCT_PERIODS: '2',
      UEBA_PERSISTENCE_ACTIVITY_RULES: '{"file_access":{"minAnomalies":8}}',
    });
    assert.equal(cfg.rules.windowSeconds, 7200);
    assert.equal(cfg.rules.minAnomalies, 4);
    assert.deepEqual([...cfg.rules.countedLevels], ['ANOMALOUS', 'SUSPICIOUS']);
    assert.equal(cfg.rules.recoveryNormalObservations, 5);
    assert.equal(cfg.rules.periodSeconds, 600);
    assert.equal(cfg.rules.minDistinctPeriods, 2);
    assert.equal(cfg.activityRules.file_access.minAnomalies, 8);
  });

  test('invalid values throw instead of silently using defaults', () => {
    assert.throws(() => loadPersistenceConfigFromEnv({ UEBA_PERSISTENCE_MIN_ANOMALIES: 'abc' }), /integer/);
    assert.throws(() => loadPersistenceConfigFromEnv({ UEBA_PERSISTENCE_MIN_ANOMALIES: '2.5' }), /integer/);
    assert.throws(() => loadPersistenceConfigFromEnv({ UEBA_PERSISTENCE_MIN_ANOMALIES: '1' }), /minAnomalies/);
    assert.throws(() => loadPersistenceConfigFromEnv({ UEBA_PERSISTENCE_COUNT_SUSPICIOUS: 'maybe' }), /true, false/);
    assert.throws(() => loadPersistenceConfigFromEnv({ UEBA_PERSISTENCE_ACTIVITY_RULES: '{nope' }), /valid JSON/);
  });

  test('COUNT_SUSPICIOUS=false keeps only ANOMALOUS', () => {
    const cfg = loadPersistenceConfigFromEnv({ UEBA_PERSISTENCE_COUNT_SUSPICIOUS: '0' });
    assert.deepEqual([...cfg.rules.countedLevels], ['ANOMALOUS']);
  });
});
