// UEBA foundation API (src/routes/ueba.js): authentication, authorization
// (role + MFA), input validation, response shape and pagination. The real
// router, middleware and repository run; Supabase Auth/profiles are stubbed
// (same approach as the other route tests) and the SQL functions run on the
// migrated PGlite schema.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { syncAll } = require('../src/lib/ueba/sync');
const uebaRouter = require('../src/routes/ueba');

const ROLES = { 'u-admin': 'admin', 'u-auditor': 'auditor', 'u-super': 'super_admin', 'u-readonly': 'read_only' };
const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');

let db; let server; let base; let restore;

before(async () => {
  ({ db } = await createMigratedDb());
  const endpoint = await createEndpoint(db);
  for (let i = 0; i < 5; i += 1) {
    await db.query(
      `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, user_name)
       values ($1, 'create', 'C:\\x', 'x', 'docx', 'desktop', $2, 'ACME\\Alice')`, [endpoint, `2026-10-05T0${i}:00:00Z`]);
  }
  await db.query(
    `insert into public.clipboard_events (endpoint_id, event_type, finding_kind, content_kind, detection_type, masked_value, confidence, risk_score, user_name, occurred_at)
     values ($1, 'copy', 'pii', 'text', 'card_number', '4111********1111', 0.9, 80, 'ACME\\Alice', '2026-10-05T06:00:00Z')`, [endpoint]);
  const rpc = makeRpcClient(db);
  await syncAll({ client: rpc, now: new Date('2026-10-06T12:00:00Z') });

  // Stub only what the auth middleware and the repository's default client touch.
  const original = { auth: supabase.auth, from: supabase.from, rpc: supabase.rpc };
  supabase.rpc = rpc.rpc.bind(rpc);
  supabase.auth = {
    getUser: async (t) => {
      const p = jwt.decode(t);
      return p?.sub ? { data: { user: { id: p.sub, email: `${p.sub}@x.test` } }, error: null } : { data: {}, error: { message: 'bad token' } };
    },
  };
  supabase.from = (table) => {
    assert.equal(table, 'profiles', 'the UEBA routes must not query anything but profiles directly');
    let id;
    const c = {
      select: () => c,
      eq: (_col, v) => { id = v; return c; },
      maybeSingle: async () => (ROLES[id] ? { data: { role: ROLES[id] }, error: null } : { data: null, error: null }),
    };
    return c;
  };
  restore = () => Object.assign(supabase, original);

  const app = express();
  app.use('/api', uebaRouter);
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
  restore();
  await new Promise((r) => server.close(r));
  await db.close();
});

const get = (path, t) => fetch(base + path, { headers: t ? { authorization: `Bearer ${t}` } : {} });
const WIN = 'from=2026-10-01T00:00:00Z&to=2026-10-07T00:00:00Z';

describe('authentication and authorization', () => {
  const paths = [`/ueba/events?${WIN}`, `/ueba/events/acme%5Calice?${WIN}`, `/ueba/activity/acme%5Calice?${WIN}`];

  test('no token -> 401 on every route', async () => {
    for (const p of paths) assert.equal((await get(p)).status, 401, p);
  });

  test('an invalid token -> 401', async () => {
    for (const p of paths) assert.equal((await get(p, 'garbage')).status, 401, p);
  });

  test('a valid account with no profile -> 403', async () => {
    assert.equal((await get(paths[0], token('u-nobody'))).status, 403);
  });

  test('the read_only role is refused: behavioural data is admin/auditor only', async () => {
    for (const p of paths) assert.equal((await get(p, token('u-readonly'))).status, 403, p);
  });

  test('admin and super_admin without MFA (aal1) are refused', async () => {
    assert.equal((await get(paths[0], token('u-admin', 'aal1'))).status, 403);
    assert.equal((await get(paths[0], token('u-super', 'aal1'))).status, 403);
  });

  test('admin (MFA), super_admin (MFA) and auditor can read', async () => {
    for (const sub of ['u-admin', 'u-super', 'u-auditor']) {
      assert.equal((await get(paths[0], token(sub))).status, 200, sub);
    }
  });
});

describe('GET /api/ueba/events', () => {
  test('returns events for all users with the documented envelope', async () => {
    const res = await get(`/ueba/events?${WIN}`, token('u-admin'));
    const body = await res.json();
    assert.equal(res.status, 200);
    assert.equal(body.data.length, 6);
    assert.deepEqual(Object.keys(body).sort(), ['data', 'from', 'limit', 'next_cursor', 'to']);
    assert.equal(body.limit, 100);
    assert.equal(body.next_cursor, null);
    const e = body.data[0];
    for (const k of ['event_id', 'user_id', 'device_id', 'event_type', 'activity_category', 'occurred_at', 'source', 'application_name', 'success', 'metadata', 'quality_flags', 'created_at']) {
      assert.ok(k in e, `missing ${k}`);
    }
  });

  test('defaults to the last 7 days when no window is given', async () => {
    const body = await (await get('/ueba/events', token('u-admin'))).json();
    const span = new Date(body.to) - new Date(body.from);
    assert.equal(span, 7 * 86400000);
  });

  test('filters: user_id, category, event_type', async () => {
    const t = token('u-auditor');
    assert.equal((await (await get(`/ueba/events?${WIN}&user_id=ACME%5CALICE`, t)).json()).data.length, 6);
    assert.equal((await (await get(`/ueba/events?${WIN}&user_id=acme%5Cnobody`, t)).json()).data.length, 0);
    assert.equal((await (await get(`/ueba/events?${WIN}&category=clipboard_activity`, t)).json()).data.length, 1);
    assert.equal((await (await get(`/ueba/events?${WIN}&event_type=file.create`, t)).json()).data.length, 5);
  });

  test('keyset pagination via limit + next_cursor', async () => {
    const t = token('u-admin');
    const seen = [];
    let cursor = '';
    for (let i = 0; i < 5; i += 1) {
      const body = await (await get(`/ueba/events?${WIN}&limit=4${cursor}`, t)).json();
      seen.push(...body.data.map((e) => e.event_id));
      if (!body.next_cursor) break;
      cursor = `&cursor=${encodeURIComponent(body.next_cursor)}`;
    }
    assert.equal(seen.length, 6);
    assert.equal(new Set(seen).size, 6);
  });

  test('timestamps are UTC ISO-8601 and an offset in the request is honoured', async () => {
    const body = await (await get('/ueba/events?from=2026-10-05T05:30:00%2B05:30&to=2026-10-05T07:00:00Z', token('u-admin'))).json();
    assert.equal(body.from, '2026-10-05T00:00:00.000Z');
    assert.equal(body.data.length, 6);
  });

  test('bad input -> 400 with a message, not 500', async () => {
    const t = token('u-admin');
    const bad = [
      'from=nonsense&to=2026-10-07', 'from=2026-01-01&to=2026-10-07', 'from=2026-10-07&to=2026-10-01',
      `${WIN}&category=bogus`, `${WIN}&limit=-3`, `${WIN}&limit=abc`, `${WIN}&cursor=@@@`, `${WIN}&device_id=1`,
      `${WIN}&event_type=DROP%20TABLE`,
    ];
    for (const q of bad) {
      const res = await get(`/ueba/events?${q}`, t);
      assert.equal(res.status, 400, q);
      assert.ok((await res.json()).error);
    }
  });
});

describe('GET /api/ueba/events/:userId', () => {
  test('returns only that user; the path accepts a url-encoded DOMAIN\\user', async () => {
    const body = await (await get(`/ueba/events/ACME%5CAlice?${WIN}`, token('u-admin'))).json();
    assert.equal(body.data.length, 6);
    assert.ok(body.data.every((e) => e.user_id === 'acme\\alice'));
    assert.equal((await (await get(`/ueba/events/acme%5Cbob?${WIN}`, token('u-admin'))).json()).data.length, 0);
  });

  test('an unusable user id -> 400', async () => {
    assert.equal((await get(`/ueba/events/%20?${WIN}`, token('u-admin'))).status, 400);
  });
});

describe('GET /api/ueba/activity/:userId', () => {
  test('returns hour buckets by default and day buckets on request', async () => {
    const t = token('u-admin');
    const hourly = await (await get(`/ueba/activity/acme%5Calice?${WIN}`, t)).json();
    assert.equal(hourly.bucket, 'hour');
    assert.equal(hourly.tz, 'UTC');
    assert.equal(hourly.data.reduce((n, b) => n + b.event_count, 0), 6);
    assert.ok(hourly.data.every((b) => typeof b.event_count === 'number' && b.bucket_start && b.activity_category));

    const daily = await (await get(`/ueba/activity/acme%5Calice?${WIN}&bucket=day&category=file_access`, t)).json();
    assert.deepEqual(daily.data, [{ bucket_start: '2026-10-05T00:00:00.000Z', activity_category: 'file_access', event_count: 5 }]);
  });

  test('bad bucket / zone / oversize hourly window -> 400', async () => {
    const t = token('u-admin');
    for (const q of [`${WIN}&bucket=week`, `${WIN}&tz=Mars/Olympus`, 'from=2026-07-01&to=2026-10-01&bucket=hour']) {
      assert.equal((await get(`/ueba/activity/acme%5Calice?${q}`, t)).status, 400, q);
    }
  });
});

describe('response safety', () => {
  test('responses carry no paths, file names, masked values or URLs', async () => {
    const text = await (await get(`/ueba/events?${WIN}`, token('u-admin'))).text();
    for (const leaked of ['C:\\\\x', '4111', '********']) assert.ok(!text.includes(leaked), leaked);
  });

  test('there are no write routes', async () => {
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const res = await fetch(`${base}/ueba/events`, { method, headers: { authorization: `Bearer ${token('u-admin')}` } });
      assert.equal(res.status, 404, method);
    }
  });
});
