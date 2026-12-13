// GET /api/ueba/sessions (routes/userSessions.js, migration 0058):
// authentication, role + MFA authorisation, validation, filters, keyset
// pagination and response projection. Real router, middleware and SQL on
// PGlite; Supabase Auth and the profiles lookup are stubbed as in the other
// UEBA route tests. Synthetic users only.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { fixtures } = require('./helpers/uebaPipelineFixtures');
const sessionsRouter = require('../src/routes/userSessions');

let db; let server; let base; let restore; let ep;
const ids = {};
const roles = {};
const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');
const get = (path, who = 'admin', aal) => fetch(`${base}${path}`, {
  headers: who ? { authorization: `Bearer ${token(ids[who] || who, aal)}` } : {},
});

async function logon(user, at, windowsSessionId = 2) {
  await db.query(
    `insert into public.user_activity_events (endpoint_id, event_id, schema_version, event_type, occurred_at, session_key, windows_session_id,
       user_name, user_resolution, account_scope, session_kind, source, confidence)
     values ($1, gen_random_uuid(), 1, 'session.logon', $2, gen_random_uuid(), $3, $4, 'session_query', 'domain', 'console', 'scm', 'confirmed')`,
    [ep, at, windowsSessionId, user],
  );
}

before(async () => {
  ({ db } = await createMigratedDb());
  const client = supabaseOverDb(db);
  const f = fixtures(db, client);
  for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) {
    ids[role] = await f.createActor(role);
    roles[ids[role]] = role;
  }
  ep = await createEndpoint(db);
  for (let i = 0; i < 5; i++) await logon('ACME\\Alice', `2026-12-0${i + 1}T08:00:00Z`, i + 1);
  await logon('ACME\\Bob', '2026-12-03T09:00:00Z', 9);

  const original = { auth: supabase.auth, from: supabase.from, rpc: supabase.rpc };
  supabase.rpc = client.rpc.bind(client);
  supabase.auth = {
    getUser: async (t) => {
      const p = jwt.decode(t);
      return p?.sub ? { data: { user: { id: p.sub, email: `${p.sub}@example.test` } }, error: null } : { data: {}, error: { message: 'bad token' } };
    },
  };
  supabase.from = (table) => {
    if (table !== 'profiles') return client.from(table);
    let id;
    const c = {
      select: () => c,
      eq: (_c, v) => { id = v; return c; },
      maybeSingle: async () => (roles[id] ? { data: { role: roles[id] }, error: null } : { data: null, error: null }),
    };
    return c;
  };
  restore = () => Object.assign(supabase, original);
  const app = express();
  app.use(express.json());
  app.use('/api', sessionsRouter);
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
  restore();
  await new Promise((r) => server.close(r));
  await db.close();
});

const W = 'from=2026-11-25T00:00:00Z&to=2026-12-10T00:00:00Z';

describe('GET /api/ueba/sessions', () => {
  test('401 without a token; 403 for read_only and unknown accounts', async () => {
    assert.equal((await get(`/ueba/sessions?${W}`, null)).status, 401);
    assert.equal((await get(`/ueba/sessions?${W}`, 'read_only')).status, 403);
    assert.equal((await get(`/ueba/sessions?${W}`, '00000000-0000-4000-8000-00000000dead')).status, 403);
  });

  test('admin without MFA is refused; auditor and super_admin read', async () => {
    assert.equal((await get(`/ueba/sessions?${W}`, 'admin', 'aal1')).status, 403);
    for (const who of ['admin', 'auditor', 'super_admin']) assert.equal((await get(`/ueba/sessions?${W}`, who)).status, 200, who);
  });

  test('user filter is case-insensitive on the canonical id; keyset pages cover everything once', async () => {
    const seen = [];
    let cursor = null;
    for (let i = 0; i < 5; i++) {
      const r = await (await get(`/ueba/sessions?${W}&user_id=${encodeURIComponent('acme\\ALICE')}&limit=2${cursor ? `&cursor=${cursor}` : ''}`)).json();
      seen.push(...r.data);
      cursor = r.next_cursor;
      if (!cursor) break;
    }
    assert.equal(seen.length, 5);
    assert.equal(new Set(seen.map((s) => s.session_key)).size, 5);
    assert.ok(seen.every((s) => s.user_name === 'ACME\\Alice'));
    const times = seen.map((s) => s.first_seen_at);
    assert.deepEqual([...times].sort().reverse(), times, 'newest first');
  });

  test('device filter and projection', async () => {
    const r = await (await get(`/ueba/sessions?${W}&device_id=${ep}`)).json();
    assert.equal(r.data.length, 6);
    assert.deepEqual(Object.keys(r.data[0]).sort(), [
      'app_foreground_seconds', 'disconnect_count', 'duration_seconds', 'end_reason', 'end_status', 'ended_at', 'endpoint_id',
      'first_seen_at', 'idle_seconds', 'last_event_at', 'lock_count', 'reconnect_count', 'session_key', 'session_kind',
      'start_confidence', 'started_at', 'state', 'state_at', 'unlock_count', 'user_name', 'user_sid', 'windows_session_id',
    ]);
    const other = await (await get(`/ueba/sessions?${W}&device_id=${randomUUID()}`)).json();
    assert.equal(other.data.length, 0);
  });

  test('validation errors are 400, never 500', async () => {
    for (const q of ['from=nope', 'from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z', 'limit=0', 'limit=201',
      'device_id=x', 'cursor=%%%', `cursor=${Buffer.from('{"t":"x","k":"y"}').toString('base64url')}`]) {
      assert.equal((await get(`/ueba/sessions?${q}`)).status, 400, q);
    }
  });
});
