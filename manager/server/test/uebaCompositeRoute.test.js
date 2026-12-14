'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
const express = require('express');
const jwt = require('jsonwebtoken');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { supabase } = require('../src/lib/supabaseClient');
const router = require('../src/routes/uebaRisk');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

test('composite route: auth, roles, MFA and real event rows', async () => {
  const { db } = await createMigratedDb();
  const client = supabaseOverDb(db);
  const original = { auth: supabase.auth, from: supabase.from };
  supabase.auth = { getUser: async (t) => ({ data: { user: { id: jwt.decode(t).sub } }, error: null }) };
  supabase.from = (table) => {
    if (table !== 'profiles') return client.from(table);
    let id;
    const c = { select: () => c, eq: (_k, v) => { id = v; return c; }, maybeSingle: async () => ({ data: { role: id }, error: null }) };
    return c;
  };
  const app = express();
  app.use('/api', router);
  const server = app.listen(0);
  try {
    const endpoint = await createEndpoint(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id)
      values ('usb','synthetic-1',$1,now(),'scored',78,'critical',2,'h','i','[]','[]','alice')`, [endpoint]);
    const get = (role, aal = 'aal2', user = 'Alice') => fetch(`http://127.0.0.1:${server.address().port}/api/ueba/risk/users/${user}/composite`,
      role ? { headers: { authorization: `Bearer ${jwt.sign({ sub: role, aal }, 'test')}` } } : {});
    assert.strictEqual((await get()).status, 401);
    assert.strictEqual((await get('read_only')).status, 403);
    assert.strictEqual((await get('admin', 'aal1')).status, 403);
    const body = await (await get('auditor')).json();
    assert.deepStrictEqual([body.score, body.level, body.behaviour_status], [78, 'critical', 'insufficient_data']);
    const none = await (await get('admin', 'aal2', 'nobody')).json();
    assert.deepStrictEqual([none.status, none.score], ['insufficient_data', null]);
    const device = (id, role = 'admin') => fetch(`http://127.0.0.1:${server.address().port}/api/ueba/risk/devices/${id}`,
      { headers: { authorization: `Bearer ${jwt.sign({ sub: role, aal: 'aal2' }, 'test')}` } });
    const d = await (await device(endpoint)).json();
    assert.deepStrictEqual([d.score, d.level, d.attributed_users], [78, 'critical', ['alice']]);
    const quiet = await (await device(await createEndpoint(db))).json();
    assert.deepStrictEqual([quiet.status, quiet.score], ['insufficient_data', null]);
    assert.strictEqual((await device(endpoint, 'read_only')).status, 403);
    assert.strictEqual((await device('nope')).status, 400);
    assert.strictEqual((await device('00000000-0000-4000-8000-000000000000')).status, 404);
  } finally {
    server.close();
    Object.assign(supabase, original);
    await db.close();
  }
});
