'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
const express = require('express');
const jwt = require('jsonwebtoken');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { supabase } = require('../src/lib/supabaseClient');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const ctx = require('../src/lib/ueba/risk/deviceContext');
const { getDeviceRisk } = require('../src/lib/ueba/risk/deviceService');
const { getRanking } = require('../src/lib/ueba/risk/rankingService');
const { explainRisk } = require('../src/lib/ueba/risk/explain');
const { previewSettings } = require('../src/lib/ueba/risk/preview');
const router = require('../src/routes/uebaRisk');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const NOW = new Date('2026-01-10T10:00:00Z');
const resolved = settingsLib.resolveSettings({});
const scored = (score) => ({ status: 'scored', score, level: 'x' });

test('criticality raises a score, never creates or lowers one, and is capped', () => {
  const at = (score, c) => ctx.applyCriticality(scored(score), c, resolved);
  assert.deepStrictEqual([at(70, 'critical').score, at(70, 'critical').level], [84, 'critical']);
  assert.strictEqual(at(70, 'high').score, 77);
  for (const c of [null, undefined, 'low', 'medium']) assert.strictEqual(at(70, c).score, 70);
  assert.strictEqual(at(95, 'critical').score, 100);
  const none = ctx.applyCriticality({ status: 'insufficient_data', score: null, level: null }, 'critical', resolved);
  assert.deepStrictEqual([none.status, none.score, none.level], ['insufficient_data', null, null]);
});

test('criticality settings are validated and are part of the device config hash only', () => {
  for (const bad of [{ high: 0.9 }, { critical: 2 }, { high: 1.4, critical: 1.2 }, { low: 1 }, [], 'x']) {
    assert.throws(() => settingsLib.resolveSettings({ deviceCriticality: bad }), settingsLib.SettingsError);
  }
  const other = settingsLib.resolveSettings({ deviceCriticality: { critical: 1.3 } });
  assert.notStrictEqual(ctx.deviceConfigHash(other), ctx.deviceConfigHash(resolved));
  assert.deepStrictEqual(other.user, resolved.user);
});

test('ownership confidence', () => {
  const rows = (...users) => users.map((user_id, i) => ({ user_id, key: `k${i}` }));
  const c = (owner, r) => { const o = ctx.ownershipConfidence(owner, r); return [o.confidence, o.reason]; };
  assert.deepStrictEqual(c('LAB\\Alice', rows('lab\\alice')), ['high', 'owner_is_main_user']);
  assert.deepStrictEqual(c('alice', rows('lab\\alice')), ['high', 'owner_is_main_user']);
  assert.deepStrictEqual(c('Bob', rows('lab\\alice')), ['low', 'owner_not_matched_to_main_user']);
  assert.deepStrictEqual(c('Bob', []), ['medium', 'owner_recorded_no_user_activity']);
  assert.deepStrictEqual(c(null, rows('a', 'a', 'a', 'a', 'a')), ['medium', 'inferred_from_activity']);
  assert.deepStrictEqual(c(null, rows('a', 'a', 'a', 'b', 'b')), ['low', 'too_little_or_shared_activity']);
  assert.deepStrictEqual(c(null, rows(null)), ['unknown', 'no_owner_and_no_user']);
  // one activity reported many times is one piece of evidence
  assert.strictEqual(c(null, Array.from({ length: 9 }, (_, i) => ({ user_id: 'a', key: `${i}`, group_key: 'g' })))[0], 'low');
});

test('a missing table means no context; any other read error is not ignored', async () => {
  const client = (error) => ({ from: () => ({ select: () => ({ in: async () => ({ data: null, error }) }) }) });
  assert.strictEqual((await ctx.loadAssetContext(client({ code: 'PGRST205', message: 'x' }), ['a'])).size, 0);
  await assert.rejects(ctx.loadAssetContext(client({ code: '57014', message: 'timeout' }), ['a']), /timeout/);
});

test('device page, ranking, explanation, preview and the admin route agree', async () => {
  const { db } = await createMigratedDb();
  const base = supabaseOverDb(db);
  // the shared test client has no plain insert or updating upsert: run them as the server would
  const write = async (table, row, conflict) => {
    const cols = Object.keys(row);
    const vals = cols.map((c) => (row[c] && typeof row[c] === 'object' ? JSON.stringify(row[c]) : row[c]));
    try {
      await db.query(`insert into public.${table} (${cols}) values (${cols.map((_, i) => `$${i + 1}`)})${conflict
        ? ` on conflict (${conflict}) do update set ${cols.map((c) => `${c} = excluded.${c}`)}` : ''}`, vals);
      return { error: null };
    } catch (err) { return { error: { code: err.code, message: err.message } }; }
  };
  const client = { rpc: base.rpc, from: (t) => ({ ...base.from(t), select: (...a) => base.from(t).select(...a),
    ...(t === 'endpoint_asset_context' ? { upsert: (row, o) => write(t, row, o.onConflict) } : {}),
    ...(t === 'audit_logs' ? { insert: (row) => write(t, row) } : {}) }) };
  const original = { auth: supabase.auth, from: supabase.from };
  settingsLib.resetSettingsCache();
  const people = {};
  for (const role of ['admin', 'auditor', 'read_only']) people[role] = (await db.query('insert into auth.users (email) values ($1) returning id', [`${role}.ctx@example.test`])).rows[0].id;
  const roleOf = Object.fromEntries(Object.entries(people).map(([r, id]) => [id, r]));
  supabase.auth = { getUser: async (t) => ({ data: { user: { id: jwt.decode(t).sub, email: 'synthetic@example.test' } }, error: null }) };
  supabase.from = (table) => {
    if (table !== 'profiles') return client.from(table);
    let id;
    const c = { select: () => c, eq: (_k, v) => { id = v; return c; }, maybeSingle: async () => ({ data: { role: roleOf[id] }, error: null }) };
    return c;
  };
  const app = express();
  app.use(express.json());
  app.use('/api', router);
  const server = app.listen(0);
  try {
    const device = await createEndpoint(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id) values ('usb','e1',$1,$2,'scored',70,'high',2,'h','i','[]','[]','lab\\alice')`, [device, NOW.toISOString()]);
    const before = await getDeviceRisk(client, device, NOW);
    assert.deepStrictEqual([before.score, before.criticality, before.criticality_multiplier], [70, null, 1]);

    const put = (who, body, id = device, aal = 'aal2') => fetch(`http://127.0.0.1:${server.address().port}/api/ueba/risk/devices/${id}/context`, {
      method: 'PUT', body: JSON.stringify(body),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${jwt.sign({ sub: people[who], aal }, 'test')}` } });
    const mark = { criticality: 'critical', owner_name: 'LAB\\Alice' };
    for (const who of ['auditor', 'read_only']) assert.strictEqual((await put(who, mark)).status, 403);
    assert.strictEqual((await put('admin', mark, device, 'aal1')).status, 403);
    for (const bad of [{}, { criticality: 'huge' }, { owner: 'x' }, { owner_name: 5 }, { department: 'x'.repeat(101) }]) {
      assert.strictEqual((await put('admin', bad)).status, 400, JSON.stringify(bad));
    }
    assert.strictEqual((await put('admin', mark, '99999999-9999-4999-8999-999999999999')).status, 404);
    assert.strictEqual((await db.query('select count(*)::int n from public.endpoint_asset_context')).rows[0].n, 0);

    const ok = await put('admin', mark);
    assert.deepStrictEqual([ok.status, (await ok.json()).audited], [200, true]);
    assert.strictEqual((await put('admin', { department: 'Finance' })).status, 200); // other fields are kept
    const log = (await db.query("select actor_id, old_value, new_value from public.audit_logs where action = 'endpoint.context_update' order by created_at")).rows;
    assert.strictEqual(log.length, 2);
    assert.deepStrictEqual([log[0].actor_id, log[0].old_value.criticality, log[0].new_value.criticality], [people.admin, null, 'critical']);
    assert.strictEqual(log[1].new_value.criticality, 'critical');

    const after = await getDeviceRisk(client, device, NOW);
    assert.deepStrictEqual([after.base_score, after.score, after.level, after.department], [70, 84, 'critical', 'Finance']);
    assert.strictEqual(after.ownership.confidence, 'high');
    assert.notStrictEqual(after.config_hash, undefined);
    const [ranked] = (await getRanking(client, { kind: 'devices', min_score: 80 }, NOW)).items; // filter uses the final score
    assert.deepStrictEqual([ranked.score, ranked.criticality], [84, 'critical']);
    assert.strictEqual((await getRanking(client, { kind: 'users' }, NOW)).items[0].score, 70); // user risk is unaffected
    const x = await explainRisk(client, 'devices', device, undefined, NOW);
    assert.ok(x.narrative.points.some((p) => p.includes('raises the score from 70 to 84')));
    assert.ok(x.narrative.points.some((p) => p.includes('ownership is well supported')));
    const change = (await previewSettings(client, { deviceCriticality: { critical: 1.1 } }, NOW)).changes;
    assert.deepStrictEqual(change.map((c) => [c.kind, c.from.score, c.to.score]), [['devices', 84, 77]]);

    assert.strictEqual((await put('admin', { criticality: '' })).status, 200); // clearing it restores the score
    assert.strictEqual((await getDeviceRisk(client, device, NOW)).score, 70);
  } finally {
    server.close();
    Object.assign(supabase, original);
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
