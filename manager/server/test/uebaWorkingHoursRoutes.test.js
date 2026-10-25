// Working-hours API (src/routes/uebaWorkingHours.js) and the Round 3 shape of
// the baseline API: authentication, role + MFA authorization, validation,
// audit logging, and the module information in baseline responses. The real
// routers, middleware, services and SQL functions run.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const hoursRouter = require('../src/routes/uebaWorkingHours');
const baselinesRouter = require('../src/routes/uebaBaselines');

const ROLES = { 'u-admin': 'admin', 'u-auditor': 'auditor', 'u-super': 'super_admin', 'u-readonly': 'read_only' };
const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');
const H = (sub, aal) => ({ authorization: `Bearer ${token(sub, aal)}`, 'content-type': 'application/json' });

let db; let server; let root; let restore; let endpoint; let audits;
const enc = encodeURIComponent;
const call = (method, path, sub = 'u-admin', body, aal) => fetch(`${root}${path}`, {
  method, headers: H(sub, aal), body: body === undefined ? undefined : JSON.stringify(body),
});
const GOOD = { tz: 'Asia/Karachi', workdays: [1, 2, 3, 4, 5], start: '09:00', end: '18:00' };

before(async () => {
  ({ db } = await createMigratedDb());
  endpoint = await createEndpoint(db);
  const rpc = makeRpcClient(db);
  const original = { auth: supabase.auth, from: supabase.from, rpc: supabase.rpc };
  supabase.rpc = rpc.rpc.bind(rpc);
  supabase.auth = {
    getUser: async (t) => {
      const p = jwt.decode(t);
      return p?.sub ? { data: { user: { id: p.sub, email: `${p.sub}@x.test` } }, error: null } : { data: {}, error: { message: 'bad token' } };
    },
  };
  supabase.from = (table) => {
    if (table === 'audit_logs') return { insert: async (row) => { audits.push(row); return { error: null }; } };
    assert.equal(table, 'profiles');
    let id;
    const c = {
      select: () => c,
      eq: (_c, v) => { id = v; return c; },
      maybeSingle: async () => (ROLES[id] ? { data: { role: ROLES[id] }, error: null } : { data: null, error: null }),
    };
    return c;
  };
  restore = () => Object.assign(supabase, original);
  const app = express();
  app.use(express.json());
  app.use('/api', hoursRouter);
  app.use('/api', baselinesRouter);
  await new Promise((r) => { server = app.listen(0, r); });
  root = `http://127.0.0.1:${server.address().port}/api/ueba`;
});
after(async () => {
  restore();
  await new Promise((r) => server.close(r));
  await db.close();
});
beforeEach(async () => {
  audits = [];
  await db.exec('delete from public.ueba_working_hours');
});

const paths = () => [
  '/working-hours/org',
  `/working-hours/users/${enc('acme\\alice')}`,
  `/working-hours/endpoints/${endpoint}`,
];

describe('working-hours authentication and authorization', () => {
  test('no token -> 401; unknown account -> 403, on every verb and route', async () => {
    for (const p of paths()) {
      for (const m of ['GET', 'PUT', 'DELETE']) {
        assert.equal((await fetch(`${root}${p}`, { method: m })).status, 401, `${m} ${p}`);
        assert.equal((await call(m, p, 'u-ghost', m === 'PUT' ? GOOD : undefined)).status, 403, `${m} ${p}`);
      }
    }
  });

  test('read_only can do nothing; auditor can read but not write; admin/super_admin write', async () => {
    for (const p of paths()) {
      assert.equal((await call('GET', p, 'u-readonly')).status, 403);
      assert.equal((await call('PUT', p, 'u-readonly', GOOD)).status, 403);
      assert.equal((await call('PUT', p, 'u-auditor', GOOD)).status, 403);
      assert.equal((await call('DELETE', p, 'u-auditor')).status, 403);
      assert.equal((await call('PUT', p, 'u-admin', GOOD)).status, 200, p);
      assert.equal((await call('GET', p, 'u-auditor')).status, 200, p);
      assert.equal((await call('PUT', p, 'u-super', { ...GOOD, start: '08:00' })).status, 200, p);
      assert.equal((await call('DELETE', p, 'u-super')).status, 204, p);
    }
  });

  test('admin roles need MFA (aal2) for reads and writes', async () => {
    assert.equal((await call('GET', '/working-hours/org', 'u-admin', undefined, 'aal1')).status, 403);
    assert.equal((await call('PUT', '/working-hours/org', 'u-admin', GOOD, 'aal1')).status, 403);
    assert.equal(await db.query('select count(*) n from public.ueba_working_hours').then((r) => Number(r.rows[0].n)), 0);
  });
});

describe('working-hours behaviour', () => {
  test('PUT returns the stored schedule; GET reads it back; 404 when none', async () => {
    assert.equal((await call('GET', '/working-hours/org')).status, 404);
    const put = await call('PUT', '/working-hours/org', 'u-admin', { ...GOOD, workdays: [5, 1, 1, 2] });
    assert.equal(put.status, 200);
    const body = await put.json();
    assert.deepEqual([body.scope, body.tz, body.start, body.end], ['org', 'Asia/Karachi', '09:00', '18:00']);
    assert.deepEqual(body.workdays, [1, 2, 5]);
    assert.deepEqual(await (await call('GET', '/working-hours/org', 'u-auditor')).json(), body);
  });

  test('users are matched case-insensitively and are independent of each other', async () => {
    await call('PUT', `/working-hours/users/${enc('ACME\\Alice')}`, 'u-admin', GOOD);
    assert.equal((await call('GET', `/working-hours/users/${enc('acme\\alice')}`)).status, 200);
    assert.equal((await call('GET', `/working-hours/users/${enc('acme\\bob')}`)).status, 404);
  });

  test('validation: 400 with a message, nothing stored', async () => {
    const bad = [
      undefined, [], {}, { ...GOOD, tz: '' }, { ...GOOD, tz: 'Not/AZone' }, { ...GOOD, tz: 'x'.repeat(65) },
      { ...GOOD, workdays: [] }, { ...GOOD, workdays: [0] }, { ...GOOD, workdays: [8] }, { ...GOOD, workdays: ['1'] },
      { ...GOOD, start: '9:00' }, { ...GOOD, end: '24:00' }, { ...GOOD, end: GOOD.start }, { ...GOOD, extra: 1 },
    ];
    for (const b of bad) {
      const r = await call('PUT', '/working-hours/org', 'u-admin', b);
      assert.equal(r.status, 400, JSON.stringify(b));
      assert.ok((await r.json()).error);
    }
    assert.equal((await call('PUT', '/working-hours/endpoints/not-a-uuid', 'u-admin', GOOD)).status, 400);
    assert.equal((await call('PUT', '/working-hours/endpoints/00000000-0000-4000-8000-000000000000', 'u-admin', GOOD)).status, 400);
    assert.equal(Number((await db.query('select count(*) n from public.ueba_working_hours')).rows[0].n), 0);
  });

  test('DELETE: 204 then 404', async () => {
    await call('PUT', '/working-hours/org', 'u-admin', GOOD);
    assert.equal((await call('DELETE', '/working-hours/org')).status, 204);
    assert.equal((await call('DELETE', '/working-hours/org')).status, 404);
  });

  test('every change is audit-logged with the actor, before and after; failures are not', async () => {
    await call('PUT', '/working-hours/org', 'u-admin', GOOD);
    await call('PUT', '/working-hours/org', 'u-super', { ...GOOD, start: '08:00' });
    await call('DELETE', '/working-hours/org', 'u-admin');
    await call('PUT', '/working-hours/org', 'u-admin', {});
    await call('PUT', '/working-hours/org', 'u-auditor', GOOD);
    assert.deepEqual(audits.map((a) => a.action), ['ueba.working_hours_set', 'ueba.working_hours_set', 'ueba.working_hours_delete']);
    assert.equal(audits[0].actor_email, 'u-admin@x.test');
    assert.equal(audits[0].old_value, null);
    assert.equal(audits[1].old_value.start, '09:00');
    assert.equal(audits[1].new_value.start, '08:00');
    assert.equal(audits[2].new_value, null);
    assert.equal(audits[0].target_type, 'ueba_working_hours');
  });
});

describe('baseline API (Round 3 shape)', () => {
  test('a baseline response lists the four modules; statistics carry data quality', async () => {
    await db.query(
      `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id, file_category, file_extension, device_id)
       select 'acme\\carol', 'event', 'file.create', 'file_access',
              date_trunc('day', now()) - make_interval(days => d) + interval '10 hours' + make_interval(mins => g),
              'file_events', 'wh-' || d || '-' || g, 'desktop', 'docx', $1
       from generate_series(2, 13) d, generate_series(1, 8) g`, [endpoint]);
    const created = await call('POST', `/baselines/${enc('acme\\carol')}`, 'u-admin', {});
    assert.equal(created.status, 201);
    const b = await created.json();
    assert.deepEqual(b.modules.map((m) => m.module), ['after_hours', 'clipboard_frequency', 'customer_profile_access', 'daily_activity']);
    assert.equal(b.modules.find((m) => m.module === 'after_hours').status, 'unconfigured');
    assert.equal(b.modules.find((m) => m.module === 'customer_profile_access').telemetry_status, 'no_source');

    const stats = await (await call('GET', `/baselines/${enc('acme\\carol')}/statistics?activity_type=daily_activity`, 'u-auditor')).json();
    assert.ok(stats.statistics.length > 0);
    assert.ok(stats.statistics.every((s) => s.activity_type === 'daily_activity' && s.data_quality.module === 'daily_activity'));
    assert.deepEqual(stats.modules.map((m) => m.module), ['daily_activity']);
    // read_only still cannot see any behavioural data
    assert.equal((await call('GET', `/baselines/${enc('acme\\carol')}`, 'u-readonly')).status, 403);
  });

  test('the new activity types are accepted as filters; unknown ones are still 400', async () => {
    for (const t of ['clipboard_activity', 'customer_profile_access', 'after_hours_activity', 'daily_activity']) {
      const r = await call('GET', `/baselines/${enc('acme\\carol')}/statistics?activity_type=${t}`, 'u-auditor');
      assert.ok([200, 404].includes(r.status), `${t} -> ${r.status}`);
    }
    assert.equal((await call('GET', `/baselines/${enc('acme\\carol')}/statistics?activity_type=bogus`, 'u-auditor')).status, 400);
  });
});
