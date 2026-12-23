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
const router = require('../src/routes/uebaRisk');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

test('validation rejects unsafe settings', () => {
  const bad = [{ nope: {} }, { event: { sourceWeights: { usb: 5 } } }, { user: { medium: 80 } }, { device: { windowDays: 0 } }, []];
  for (const s of bad) assert.throws(() => settingsLib.resolveSettings(s), settingsLib.SettingsError);
  assert.ok(settingsLib.resolveSettings({ user: { critical: 90 } }).user.critical === 90);
});

test('settings are versioned, role-protected and change only what they name', async () => {
  const { db } = await createMigratedDb();
  const client = supabaseOverDb(db);
  const people = {};
  for (const role of ['admin', 'auditor', 'read_only']) {
    people[role] = (await db.query('insert into auth.users (email) values ($1) returning id', [`${role}.risk@example.test`])).rows[0].id;
  }
  const roleOf = Object.fromEntries(Object.entries(people).map(([r, id]) => [id, r]));
  const original = { auth: supabase.auth, from: supabase.from };
  supabase.auth = { getUser: async (t) => ({ data: { user: { id: jwt.decode(t).sub } }, error: null }) };
  supabase.from = (table) => {
    if (table === 'risk_settings_versions') {
      // the shared test client has no insert(); run it as the server would
      const base = client.from(table);
      return { ...base, select: (...a) => base.select(...a), insert: async (row) => {
        const cols = Object.keys(row);
        try {
          await db.query(`insert into public.risk_settings_versions (${cols}) values (${cols.map((_, i) => `$${i + 1}`)})`,
            cols.map((c) => (typeof row[c] === 'object' && row[c] !== null ? JSON.stringify(row[c]) : row[c])));
          return { error: null };
        } catch (err) { return { error: { code: err.code, message: err.message } }; }
      } };
    }
    if (table !== 'profiles') return client.from(table);
    let id;
    const c = { select: () => c, eq: (_k, v) => { id = v; return c; }, maybeSingle: async () => ({ data: { role: roleOf[id] }, error: null }) };
    return c;
  };
  settingsLib.resetSettingsCache();
  const app = express();
  app.use(express.json());
  app.use('/api', router);
  const server = app.listen(0);
  const url = `http://127.0.0.1:${server.address().port}/api/ueba/risk/settings`;
  const call = (who, method, body, aal = 'aal2') => fetch(url, { method, body: body && JSON.stringify(body),
    headers: { 'content-type': 'application/json', authorization: `Bearer ${jwt.sign({ sub: people[who], aal }, 'test')}` } });
  try {
    const first = await call('auditor', 'PUT', { settings: {} }); assert.strictEqual(first.status, 403, await first.clone().text());
    assert.strictEqual((await call('admin', 'PUT', { settings: {} }, 'aal1')).status, 403);
    assert.strictEqual((await call('admin', 'PUT', { settings: { user: { medium: 90 } } })).status, 400);
    assert.strictEqual((await call('admin', 'PUT', { settings: { user: { critical: 90 } }, note: 'raise user critical' })).status, 200);
    const read = await (await call('auditor', 'GET')).json();
    assert.strictEqual(read.version, 1);
    assert.deepStrictEqual([read.effective.user.critical, read.effective.device.critical], [90, 75]);
    assert.strictEqual(read.versions[0].note, 'raise user critical');
    await assert.rejects(db.query('update public.risk_settings_versions set note = null'), /immutable/);

    // a user score of 80 is critical by default, but not with user.critical = 90; devices are unaffected
    const endpoint = await createEndpoint(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id)
      values ('usb','s1',$1,now(),'scored',80,'critical',2,'h','i','[]','[]','bob')`, [endpoint]);
    const user = await (await fetch(url.replace('settings', 'users/bob/composite'),
      { headers: { authorization: `Bearer ${jwt.sign({ sub: people.admin, aal: 'aal2' }, 'test')}` } })).json();
    const device = await (await fetch(url.replace('settings', `devices/${endpoint}`),
      { headers: { authorization: `Bearer ${jwt.sign({ sub: people.admin, aal: 'aal2' }, 'test')}` } })).json();
    assert.deepStrictEqual([user.score, user.level, user.settings_version], [80, 'high', 1]);
    assert.deepStrictEqual([device.score, device.level], [80, 'critical']);
  } finally {
    server.close();
    Object.assign(supabase, original);
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
