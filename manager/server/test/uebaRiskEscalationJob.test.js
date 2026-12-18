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
