'use strict';
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { startRiskEscalationJob } = require('../src/lib/ueba/risk/escalationJob');

test('off unless enabled', () => {
  assert.strictEqual(startRiskEscalationJob({}, {}), null);
  assert.strictEqual(startRiskEscalationJob({}, { RISK_ESCALATION_JOB_ENABLED: 'yes' }), null);
});

test('a run never throws, and runs do not overlap', async () => {
  let calls = 0;
  let release;
  const slow = () => { calls += 1; return new Promise((r) => { release = () => r({ opened: 1 }); }); };
  const job = startRiskEscalationJob({}, { RISK_ESCALATION_JOB_ENABLED: 'true' }, slow);
  try {
    const first = job.runOnce();
    assert.deepStrictEqual(await job.runOnce(), { skipped: true });
    release();
    assert.deepStrictEqual(await first, { opened: 1 });
    assert.strictEqual(calls, 1);
  } finally { job.stop(); }
  const failing = startRiskEscalationJob({}, { RISK_ESCALATION_JOB_ENABLED: 'true' }, async () => { throw new Error('db down'); });
  try { assert.deepStrictEqual(await failing.runOnce(), { failed: true }); } finally { failing.stop(); }
});

test('retention: validated, runs once a day after a good evaluation, never deletes on a bad value', async () => {
  const { pruneRiskScores, retentionDays } = require('../src/lib/ueba/risk/riskRetention');
  assert.strictEqual(retentionDays({}), null);
  for (const bad of ['10', 'abc', '45.5']) assert.throws(() => retentionDays({ RISK_SCORE_RETENTION_DAYS: bad }), RangeError);
  assert.throws(() => startRiskEscalationJob({}, { RISK_ESCALATION_JOB_ENABLED: 'true', RISK_SCORE_RETENTION_DAYS: '5' }), RangeError);
  await assert.rejects(pruneRiskScores({}, 7), RangeError);

  let cutoff;
  const tables = [];
  const client = { from: (t) => ({ delete: () => ({ lt: async (col, v) => { tables.push(t); if (t === 'event_risk_scores') cutoff = [t, col, v]; return { error: null, count: 3 }; } }) }) };
  const out = await pruneRiskScores(client, 30, new Date('2026-02-01T00:00:00Z'));
  assert.deepStrictEqual([out.deleted, cutoff[0], cutoff[1], cutoff[2]], [3, 'event_risk_scores', 'occurred_at', '2026-01-02T00:00:00.000Z']);
  assert.deepStrictEqual(tables, ['event_risk_scores', 'risk_score_history']);

  let prunes = 0;
  const job = startRiskEscalationJob({}, { RISK_ESCALATION_JOB_ENABLED: 'true', RISK_SCORE_RETENTION_DAYS: '90' }, async () => ({}), async () => { prunes += 1; return {}; });
  try { await job.runOnce(); await job.runOnce(); assert.strictEqual(prunes, 1); } finally { job.stop(); }
  let failedPrunes = 0;
  const bad = startRiskEscalationJob({}, { RISK_ESCALATION_JOB_ENABLED: 'true', RISK_SCORE_RETENTION_DAYS: '90' }, async () => { throw new Error('x'); }, async () => { failedPrunes += 1; return {}; });
  try { await bad.runOnce(); assert.strictEqual(failedPrunes, 0); } finally { bad.stop(); }
});
