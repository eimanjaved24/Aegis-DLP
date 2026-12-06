// UEBA behavioural alerts (Phase 3): the pure candidate rules. Inputs are the
// Phase 2 risk artefacts (state row + ueba_risk_inputs shape). Synthetic data.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { evaluateAlertCandidates } = require('../src/lib/ueba/alerts/alertRules');
const { resolveAlertConfig } = require('../src/lib/ueba/alerts/alertConfig');
const { makeRng } = require('../scripts/ueba-eval/metrics');
const { AS_OF, idFactory, flaggedRow, episode, inputs, daysBefore } = require('./helpers/uebaRiskFixtures');

const USER = 'acme\\alice';

function state(over = {}) {
  return {
    user_id: USER, status: 'scored', score: 57, risk_level: 'high', as_of: AS_OF,
    level_since: daysBefore(2), scoring_version: 1, config_hash: 'a'.repeat(64), latest_score_id: '00000000-0000-4000-8000-0000000000ff',
    ...over,
  };
}
const run = (over = {}) => evaluateAlertCandidates({ userId: USER, state: null, inputs: inputs(), ...over });
const of = (cands, trigger) => cands.filter((c) => c.trigger_type === trigger);

describe('risk_threshold: from the Phase 2 state and band', () => {
  test('high and critical qualify; severity is the level', () => {
    const high = of(run({ state: state() }), 'risk_threshold');
    assert.equal(high.length, 1);
    assert.equal(high[0].severity, 'high');
    assert.equal(high[0].risk_level, 'high');
    assert.equal(high[0].details.score, 57);
    assert.equal(high[0].details.config_hash, 'a'.repeat(64));
    const crit = of(run({ state: state({ score: 80, risk_level: 'critical' }) }), 'risk_threshold');
    assert.equal(crit[0].severity, 'critical');
  });

  test('low, medium, insufficient data, no state or no level_since do not qualify', () => {
    for (const s of [
      state({ score: 10, risk_level: 'low' }),
      state({ score: 49, risk_level: 'medium' }),
      state({ status: 'insufficient_data', score: null, risk_level: null, level_since: null }),
      state({ level_since: null }),
      null,
    ]) assert.deepEqual(of(run({ state: s }), 'risk_threshold'), [], JSON.stringify(s));
  });

  test('riskMinLevel critical suppresses high', () => {
    const config = { riskMinLevel: 'critical' };
    assert.deepEqual(of(run({ state: state(), config }), 'risk_threshold'), []);
    assert.equal(of(run({ state: state({ score: 90, risk_level: 'critical' }), config }), 'risk_threshold').length, 1);
  });
});

describe('persistent_anomaly: from the episodes that count at as_of', () => {
  test('one candidate per episode, default severity high, ids only', () => {
    const id = idFactory();
    const eps = [episode(id), episode(id, { activity_type: 'clipboard_activity' })];
    const c = of(run({ inputs: inputs({ episodes: eps }) }), 'persistent_anomaly');
    assert.equal(c.length, 2);
    assert.ok(c.every((x) => x.severity === 'high'));
    assert.deepEqual(c.map((x) => x.persistence_id).sort(), eps.map((e) => e.id).sort());
    assert.equal(c[0].details.reason, 'episode_persistent');
  });

  test('the same episode twice gives one candidate (case-insensitive id)', () => {
    const id = idFactory();
    const e = episode(id);
    const c = of(run({ inputs: inputs({ episodes: [e, { ...e, id: e.id.toUpperCase() }] }) }), 'persistent_anomaly');
    assert.equal(c.length, 1);
  });

  test('no episodes, no candidate; malformed episodes are ignored', () => {
    assert.deepEqual(of(run(), 'persistent_anomaly'), []);
    const c = run({ inputs: inputs({ episodes: [null, { id: 'nope', activity_type: 'x' }, { id: idFactory()(), activity_type: '' }] }) });
    assert.deepEqual(of(c, 'persistent_anomaly'), []);
  });
});

describe('extreme_anomaly: |score| >= extremeFactor x anomalous threshold', () => {
  test('the factor is an inclusive lower bound', () => {
    const id = idFactory();
    const at = flaggedRow(id, { absolute_score: 6, threshold_anomalous: 3 }); // exactly 2x
    const below = flaggedRow(id, { absolute_score: 5.99, threshold_anomalous: 3 });
    const c = of(run({ inputs: inputs({ flagged: [at, below] }) }), 'extreme_anomaly');
    assert.deepEqual(c.map((x) => x.anomaly_result_id), [at.id]);
    assert.equal(c[0].severity, 'medium');
    assert.equal(c[0].details.ratio, 2);
    assert.equal(c[0].details.extreme_factor, 2);
  });

  test('SUSPICIOUS rows never qualify, however large', () => {
    const id = idFactory();
    const c = run({ inputs: inputs({ flagged: [flaggedRow(id, { anomaly_level: 'SUSPICIOUS', absolute_score: 50 })] }) });
    assert.deepEqual(of(c, 'extreme_anomaly'), []);
  });

  test('a custom factor and severity apply', () => {
    const id = idFactory();
    const row = flaggedRow(id, { absolute_score: 6 });
    assert.deepEqual(of(run({ inputs: inputs({ flagged: [row] }), config: { extremeFactor: 2.5 } }), 'extreme_anomaly'), []);
    const c = of(run({ inputs: inputs({ flagged: [row] }), config: { extremeFactor: 1.5, extremeSeverity: 'high' } }), 'extreme_anomaly');
    assert.equal(c[0].severity, 'high');
  });

  test('rows without a usable score or threshold are ignored', () => {
    const id = idFactory();
    const bad = [
      flaggedRow(id, { absolute_score: null }), flaggedRow(id, { threshold_anomalous: 0 }),
      flaggedRow(id, { threshold_anomalous: null }), flaggedRow(id, { id: 'x' }), null,
    ];
    assert.deepEqual(of(run({ inputs: inputs({ flagged: bad }) }), 'extreme_anomaly'), []);
  });
});

describe('explanation: codes and numbers, never the person', () => {
  test('titles and summaries never contain the user id; bounded lengths', () => {
    const id = idFactory();
    const c = run({
      state: state({ score: 80, risk_level: 'critical' }),
      inputs: inputs({ flagged: [flaggedRow(id, { absolute_score: 9 })], episodes: [episode(id)] }),
    });
    assert.equal(c.length, 3);
    for (const x of c) {
      assert.ok(!x.title.includes('alice') && !x.summary.includes('alice'), x.title);
      assert.ok(x.title.length <= 200 && x.summary.length <= 1000);
      assert.ok(!JSON.stringify(x.details).includes('alice'));
      assert.equal(x.user_id, USER);
    }
  });

  test('a very long activity type is clipped, not rejected', () => {
    const id = idFactory();
    const long = `file_access:${'x'.repeat(115)}`;
    const c = run({ inputs: inputs({ episodes: [episode(id, { activity_type: long })] }) });
    assert.ok(c[0].title.length <= 200);
  });
});

describe('determinism and inputs', () => {
  test('same evidence in any order -> the same candidates in the same order', () => {
    const rng = makeRng(31337);
    for (let k = 0; k < 200; k += 1) {
      const id = idFactory(String(k % 10));
      const flagged = [];
      for (let i = 0; i < 1 + Math.floor(rng() * 12); i += 1) {
        flagged.push(flaggedRow(id, {
          activity_type: ['file_access', 'clipboard_activity', 'application_usage:app:x'][Math.floor(rng() * 3)],
          anomaly_level: rng() < 0.3 ? 'SUSPICIOUS' : 'ANOMALOUS',
          absolute_score: 3 + rng() * 6,
          occurred_at: daysBefore(rng() * 10),
        }));
      }
      const episodes = rng() < 0.5 ? [episode(id), episode(id, { activity_type: 'clipboard_activity' })] : [];
      const s = rng() < 0.5 ? state() : state({ score: 20, risk_level: 'low' });
      const a = run({ state: s, inputs: inputs({ flagged, episodes }) });
      const b = run({ state: s, inputs: inputs({ flagged: [...flagged].reverse(), episodes: [...episodes].reverse() }) });
      assert.deepEqual(a, b);
      // every extreme candidate really is >= 2x; every ANOMALOUS row >= 2x has one
      const want = flagged.filter((r) => r.anomaly_level === 'ANOMALOUS' && r.absolute_score / r.threshold_anomalous >= 2).length;
      assert.equal(of(a, 'extreme_anomaly').length, want);
    }
  });

  test('programmer errors throw', () => {
    assert.throws(() => evaluateAlertCandidates({ userId: '', inputs: inputs() }), TypeError);
    assert.throws(() => evaluateAlertCandidates({ userId: USER, inputs: null }), TypeError);
    assert.throws(() => evaluateAlertCandidates({ userId: USER, inputs: inputs({ user_id: 'acme\\bob' }) }), /another user/);
    assert.throws(() => evaluateAlertCandidates({ userId: USER, inputs: inputs(), state: state({ user_id: 'acme\\bob' }) }), /same user/);
    assert.throws(() => evaluateAlertCandidates({ userId: USER, inputs: inputs(), config: { extremeFactor: 0 } }), /extremeFactor/);
    assert.equal(resolveAlertConfig().extremeFactor, 2);
  });
});
