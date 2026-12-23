'use strict';
// Behaviour thresholds: UEBA_RISK_LEVELS until an administrator saves them.
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const lib = require('../src/lib/ueba/risk/riskSettings');
const { loadPipelineConfig, loadPipelineConfigFromEnv, createRiskJob, readRiskJobSettings } = require('../src/lib/ueba/risk/scheduler');
const { configHash } = require('../src/lib/ueba/risk/riskConfig');
const { previewSettings } = require('../src/lib/ueba/risk/preview');

const ENV = { UEBA_RISK_LEVELS: '{"medium":30,"high":55,"critical":80}' };
const withEnv = async (value, fn) => {
  const old = process.env.UEBA_RISK_LEVELS;
  if (value === undefined) delete process.env.UEBA_RISK_LEVELS; else process.env.UEBA_RISK_LEVELS = value;
  lib.resetSettingsCache();
  try { return await fn(); } finally {
    if (old === undefined) delete process.env.UEBA_RISK_LEVELS; else process.env.UEBA_RISK_LEVELS = old;
    lib.resetSettingsCache();
  }
};
// A store holding settings versions and behaviour scores.
function store(settings, error = null) {
  const versions = settings ? [{ version: 1, settings }] : [];
  const client = { versions, reads: 0, from: (table) => {
    const b = { select: () => b, eq: () => b, order: () => b, gte: () => b, lte: () => b, in: () => b, limit: async () => {
      if (table === 'risk_settings_versions') { client.reads += 1; return error ? { data: null, error } : { data: versions.slice(-1), error: null }; }
      return { data: table === 'ueba_user_risk_state' ? [{ user_id: 'alice', status: 'scored', score: 78 }] : [], error: null };
    }, insert: async (row) => { versions.push(row); return { error: null }; } };
    return b;
  } };
  return client;
}

test('the environment applies until thresholds are saved; saved values then win', () => withEnv(ENV.UEBA_RISK_LEVELS, async () => {
  assert.deepStrictEqual({ ...lib.resolveSettings({}).behaviour }, { medium: 30, high: 55, critical: 80 });
  assert.strictEqual(lib.resolveSettings({}).user.critical, 75); // other thresholds do not follow
  assert.strictEqual(lib.behaviourSource({}), 'environment');
  assert.strictEqual(lib.behaviourSource({ behaviour: {} }), 'settings');
  const client = store();
  await lib.saveSettings(client, null, { behaviour: { critical: 90 } });
  assert.deepStrictEqual({ ...client.versions[0].settings.behaviour }, { medium: 30, high: 55, critical: 90 }); // all three are fixed
  process.env.UEBA_RISK_LEVELS = '{"medium":10,"high":20,"critical":95}';
  assert.deepStrictEqual({ ...(await loadPipelineConfig(client, process.env)).riskConfig.levels }, { medium: 30, high: 55, critical: 90 });
}));

test('without saved thresholds the configuration and its hash do not change', () => withEnv(undefined, async () => {
  for (const client of [store(), store({ user: { critical: 90 } })]) {
    lib.resetSettingsCache();
    const a = await loadPipelineConfig(client, ENV);
    assert.strictEqual(configHash(a.riskConfig), configHash(loadPipelineConfigFromEnv(ENV).riskConfig));
  }
}));

test('invalid thresholds are refused; an invalid environment does not block other settings', () => withEnv(undefined, async () => {
  for (const bad of [{ medium: 60 }, { high: 0 }, { nope: 1 }, { critical: 50.5 }, [], null]) {
    assert.throws(() => lib.resolveSettings({ behaviour: bad }), lib.SettingsError, JSON.stringify(bad));
  }
  process.env.UEBA_RISK_LEVELS = 'not json';
  assert.strictEqual(lib.resolveSettings({ user: { critical: 90 } }).user.critical, 90);
}));

test('a missing settings table falls back to the environment; unreadable settings do not', () => withEnv(undefined, async () => {
  assert.strictEqual((await loadPipelineConfig(store(null, { code: '42P01', message: 'no table' }), ENV)).riskConfig.levels.critical, 80);
  await assert.rejects(loadPipelineConfig(store(null, { code: '57014', message: 'timeout' }), ENV), /timeout/);
}));

test('the running job uses newly saved thresholds, and skips the cycle when they are unreadable', async () => {
  const seen = [];
  const calls = [];
  const client = { rpc: async (name, args) => { calls.push(JSON.stringify(args)); return { data: name.includes('lock') ? true : { users: [], more: false, checkpoint: '2026-01-10T00:00:00Z' }, error: null }; },
    from: () => { throw new Error('unused'); } };
  const base = loadPipelineConfigFromEnv({});
  let next = base;
  const job = createRiskJob(client, readRiskJobSettings({}), base, { log: (_l, event, f) => seen.push([event, f]),
    loadConfig: async () => { if (!next) throw new Error('timeout'); return next; } });
  assert.strictEqual((await job.runOnce()).status, 'completed');
  next = await loadPipelineConfig(store({ behaviour: { medium: 30, high: 55, critical: 90 } }), {});
  lib.resetSettingsCache();
  const [oldHash, newHash] = [configHash(base.riskConfig), configHash(next.riskConfig)];
  assert.notStrictEqual(oldHash, newHash);
  assert.ok(calls.some((c) => c.includes(oldHash)) && !calls.some((c) => c.includes(newHash)));
  calls.length = 0;
  assert.strictEqual((await job.runOnce()).status, 'completed'); // same job, no restart
  assert.ok(calls.some((c) => c.includes(newHash)) && !calls.some((c) => c.includes(oldHash)));
  next = null;
  const r = await job.runOnce();
  assert.deepStrictEqual([r.status, r.reason], ['failed', 'settings_unavailable']);
  assert.strictEqual(job.state.consecutiveFailures, 1); // retried with back-off
});

test('settings read with "now" are not cached forever', () => withEnv(undefined, async () => {
  const client = store();
  await lib.getActiveSettings(client, Infinity);
  await lib.getActiveSettings(client, Date.now() + 60000);
  assert.strictEqual(client.reads, 2);
}));

test('the preview shows users whose behaviour level would change', () => withEnv(undefined, async () => {
  const { changes } = await previewSettings(store(), { behaviour: { critical: 90 } });
  assert.deepStrictEqual(changes.map((c) => [c.kind, c.id, c.from.level, c.to.level]), [['behaviour', 'alice', 'critical', 'high']]);
}));
