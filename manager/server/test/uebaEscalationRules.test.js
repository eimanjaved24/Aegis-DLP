// UEBA behavioural risk escalation (Phase 4): the pure rules. Every trigger
// qualifying and not, boundaries, first score, insufficient data, stale
// state, simultaneous triggers, no identity in the text. No database.

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { evaluateEscalationCandidates } = require('../src/lib/ueba/escalation/escalationRules');

const USER = 'acme\\alice';
const HASH = 'a'.repeat(64);
const DAY = 86400000;
const T0 = Date.parse('2026-10-10T00:00:00.000Z');
let n = 0;
const uuid = () => {
  n += 1;
  return `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
};
const levelOf = (score) => (score >= 75 ? 'critical' : score >= 50 ? 'high' : score >= 25 ? 'medium' : 'low');
function snap(score, dayOffset, over = {}) {
  const status = score === null ? 'insufficient_data' : 'scored';
  return {
    id: uuid(),
    user_id: USER,
    status,
    score,
    risk_level: score === null ? null : levelOf(score),
    as_of: new Date(T0 + dayOffset * DAY).toISOString(),
    config_hash: HASH,
    scoring_version: 1,
    ...over,
  };
}
function stateFor(to, levelSince) {
  return {
    user_id: USER,
    latest_score_id: to.id,
    status: to.status,
    score: to.score,
    risk_level: to.risk_level,
    as_of: to.as_of,
    level_since: levelSince,
  };
}
const run = (to, from = null, state = null, policy = undefined) => evaluateEscalationCandidates({ userId: USER, to, from, state, policy });
const triggers = (cands) => cands.map((c) => c.trigger_type);

describe('level_increase', () => {
  test('low -> medium escalates (policy minimum medium)', () => {
    const c = run(snap(30, 1), snap(15, 0)); // +15: not a jump
    assert.deepEqual(triggers(c), ['level_increase']);
    assert.equal(c[0].details.to_level, 'medium');
    assert.equal(c[0].details.from_level, 'low');
  });

  test('medium -> critical escalates once (not one per skipped level)', () => {
    const c = run(snap(80, 1), snap(30, 0));
    assert.deepEqual(triggers(c), ['level_increase', 'score_jump']);
  });

  test('below the policy minimum does not escalate', () => {
    assert.deepEqual(triggers(run(snap(30, 1), snap(15, 0), null, { minEscalationLevel: 'high' })), []);
    assert.deepEqual(triggers(run(snap(55, 1), snap(30, 0), null, { minEscalationLevel: 'high' })), ['level_increase', 'score_jump']);
  });

  test('same level, or a rise within a level, is not an increase', () => {
    assert.deepEqual(triggers(run(snap(40, 1), snap(30, 0))), []);
    assert.deepEqual(triggers(run(snap(49, 1), snap(25, 0))), ['score_jump']);
  });

  test('band boundaries: 24 -> 25 is low -> medium', () => {
    assert.deepEqual(triggers(run(snap(25, 1), snap(24, 0))), ['level_increase']);
    assert.deepEqual(triggers(run(snap(24, 1), snap(23, 0))), []);
  });

  test('first ever score counts as a rise from nothing (owner decision)', () => {
    assert.deepEqual(triggers(run(snap(60, 0))), ['level_increase']);
    assert.equal(run(snap(60, 0))[0].from_score_id, null);
    assert.deepEqual(triggers(run(snap(10, 0))), []); // low never escalates
  });

  test('from insufficient_data counts as no earlier level', () => {
    const c = run(snap(30, 1), snap(null, 0));
    assert.deepEqual(triggers(c), ['level_increase']);
    assert.match(c[0].summary, /from insufficient data to medium/);
  });

  test('to insufficient_data never escalates nor de-escalates', () => {
    assert.deepEqual(triggers(run(snap(null, 1), snap(80, 0))), []);
  });
});

describe('score_jump', () => {
  test('exactly jumpPoints within exactly jumpDays qualifies (both inclusive)', () => {
    const c = run(snap(40, 3), snap(20, 0));
    assert.deepEqual(triggers(c), ['level_increase', 'score_jump']);
    const jump = c.find((x) => x.trigger_type === 'score_jump');
    assert.equal(jump.details.delta, 20);
    assert.equal(jump.details.elapsed_days, 3);
  });

  test('one point short, or one millisecond too late, does not', () => {
    assert.deepEqual(triggers(run(snap(44, 1), snap(25, 0))), []);
    const late = snap(40, 3, { as_of: new Date(T0 + 3 * DAY + 1).toISOString() });
    assert.deepEqual(triggers(run(late, snap(20, 0))), ['level_increase']);
  });

  test('a fall is never a jump; no predecessor, no jump', () => {
    assert.deepEqual(triggers(run(snap(10, 1), snap(40, 0))), ['de_escalation']);
    assert.ok(!triggers(run(snap(90, 0))).includes('score_jump'));
  });

  test('a jump that stays low is still a jump (severity = to_level, owner decision)', () => {
    const c = run(snap(22, 1), snap(1, 0));
    assert.deepEqual(triggers(c), ['score_jump']);
    assert.equal(c[0].details.to_level, 'low');
  });

  test('policy jumpPoints / jumpDays are applied', () => {
    assert.deepEqual(triggers(run(snap(45, 2), snap(30, 0), null, { jumpPoints: 15, jumpDays: 2 })), ['score_jump']);
    assert.deepEqual(triggers(run(snap(45, 2), snap(30, 0), null, { jumpPoints: 15, jumpDays: 1.5 })), []);
  });
});

describe('sustained_critical', () => {
  test('critical for exactly sustainedDays of evidence time qualifies', () => {
    const to = snap(80, 3);
    const from = snap(82, 2);
    const c = run(to, from, stateFor(to, new Date(T0).toISOString()));
    assert.deepEqual(triggers(c), ['sustained_critical']);
    assert.equal(c[0].details.critical_days, 3);
  });

  test('one millisecond short does not', () => {
    const to = snap(80, 3);
    const c = run(to, snap(82, 2), stateFor(to, new Date(T0 + 1).toISOString()));
    assert.deepEqual(triggers(c), []);
  });

  test('stale state: evidence time does not grow, so no sustained escalation', () => {
    // the user stopped being observed one day into the critical period; the
    // state still says critical, but as_of never moves
    const to = snap(80, 1);
    const c = run(to, snap(81, 0), stateFor(to, new Date(T0).toISOString()));
    assert.deepEqual(triggers(c), []);
  });

  test('only for the current snapshot, and only when critical', () => {
    const to = snap(80, 5);
    const other = snap(80, 6);
    assert.deepEqual(triggers(run(to, null, stateFor(other, new Date(T0).toISOString()))), ['level_increase']);
    const high = snap(70, 5);
    assert.deepEqual(triggers(run(high, snap(70, 4), stateFor(high, new Date(T0).toISOString()))), []);
    assert.deepEqual(triggers(run(to, snap(80, 4), null)), []);
  });
});

describe('de_escalation', () => {
  test('each fall in level is recorded (history only)', () => {
    assert.deepEqual(triggers(run(snap(60, 1), snap(80, 0))), ['de_escalation']);
    assert.deepEqual(triggers(run(snap(5, 1), snap(30, 0))), ['de_escalation']);
  });
  test('a fall within a level, or from insufficient data, is not', () => {
    assert.deepEqual(triggers(run(snap(55, 1), snap(70, 0))), []);
    assert.deepEqual(triggers(run(snap(5, 1), snap(null, 0))), []);
  });
});

describe('simultaneous triggers, determinism, text', () => {
  test('several triggers of one transition come in a fixed order', () => {
    const to = snap(90, 3);
    const from = snap(40, 2);
    const state = stateFor(to, new Date(T0).toISOString());
    const c = run(to, from, state);
    assert.deepEqual(triggers(c), ['level_increase', 'score_jump', 'sustained_critical']);
    assert.deepEqual(c, run(to, from, state)); // deterministic
  });

  test('no user id in titles, summaries or details', () => {
    const to = snap(90, 3);
    const all = [
      ...run(to, snap(40, 2), stateFor(to, new Date(T0).toISOString())),
      ...run(snap(10, 1), snap(80, 0)),
    ];
    for (const c of all) {
      const text = JSON.stringify({ t: c.title, s: c.summary, d: c.details });
      assert.ok(!text.includes('alice'), text);
      assert.ok(c.title.length <= 200 && c.summary.length <= 1000);
    }
  });
});

describe('programmer errors', () => {
  test('bad arguments throw', () => {
    const to = snap(50, 1);
    assert.throws(() => evaluateEscalationCandidates({ userId: '', to }), /userId/);
    assert.throws(() => run({ ...to, user_id: 'acme\\bob' }), /another user/);
    assert.throws(() => run(to, { ...snap(10, 0), config_hash: 'b'.repeat(64) }), /same configuration/);
    assert.throws(() => run(to, snap(10, 2)), /earlier/);
    assert.throws(() => run({ ...to, score: null }), /no score/);
    assert.throws(() => run(to, null, null, { jumpPoints: 0 }), /jumpPoints/);
    assert.throws(() => run(to, null, { user_id: 'acme\\bob' }), /state/);
  });
});
