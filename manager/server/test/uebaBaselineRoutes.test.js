// UEBA baseline API (src/routes/uebaBaselines.js): authentication, role + MFA
// authorization, read vs write permissions, validation, status codes, response
// shape and safety. The real router, middleware, service and SQL functions
// run; Supabase Auth/profiles are stubbed like the other route tests.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const router = require('../src/routes/uebaBaselines');

const ROLES = { 'u-admin': 'admin', 'u-auditor': 'auditor', 'u-super': 'super_admin', 'u-readonly': 'read_only' };
const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');
const H = (sub, aal) => ({ authorization: `Bearer ${token(sub, aal)}`, 'content-type': 'application/json' });

let db; let server; let base; let restore;
const enc = encodeURIComponent;
const get = (path, sub = 'u-admin') => fetch(`${base}${path}`, { headers: H(sub) });
const post = (path, body, sub = 'u-admin') => fetch(`${base}${path}`, {
  method: 'POST', headers: H(sub), body: body === undefined ? undefined : JSON.stringify(body),
});

// Ten active days ending 2 days ago, 10 events a day, for a user -- relative to
// the real clock, because the routes use the real clock.
async function seedUser(user, perDay = 10, days = 10) {
  await db.query(
    `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id, application_name, file_category, file_extension)
     select $1, 'event', 'file.create', 'file_access',
            date_trunc('day', now()) - make_interval(days => d) + interval '10 hours' + make_interval(mins => g),
            'file_events', 'rt-' || $1 || '-' || d || '-' || g, null, 'desktop', 'docx'
     from generate_series(2, $3::int + 1) d, generate_series(1, $2::int) g`, [user, perDay, days]);
}

before(async () => {
  ({ db } = await createMigratedDb());
  process.env.UEBA_BASELINE_MIN_RECALC_SECONDS = '60';
  await seedUser('acme\\alice');
  await seedUser('acme\\bob', 3, 4); // too little data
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
    assert.equal(table, 'profiles', 'the baseline routes must not query anything but profiles directly');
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
  app.use('/api', router);
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}/api/ueba/baselines`;
});

after(async () => {
  restore();
  await new Promise((r) => server.close(r));
  await db.close();
});

describe('authentication and authorization', () => {
  const targets = [
    ['GET', `/${enc('acme\\alice')}`],
    ['GET', `/${enc('acme\\alice')}/statistics`],
    ['POST', `/${enc('acme\\alice')}`],
    ['POST', `/${enc('acme\\alice')}/recalculate`],
  ];

  test('no token -> 401 on every route', async () => {
    for (const [method, path] of targets) {
      const r = await fetch(`${base}${path}`, { method });
      assert.equal(r.status, 401, `${method} ${path}`);
    }
  });

  test('a token for an account with no profile -> 403', async () => {
    for (const [method, path] of targets) {
      const r = await fetch(`${base}${path}`, { method, headers: H('u-ghost') });
      assert.equal(r.status, 403, `${method} ${path}`);
    }
  });

  test('read_only is refused everywhere', async () => {
    for (const [method, path] of targets) {
      const r = await fetch(`${base}${path}`, { method, headers: H('u-readonly') });
      assert.equal(r.status, 403, `${method} ${path}`);
    }
  });

  test('admin roles without MFA (aal1) are refused', async () => {
    for (const sub of ['u-admin', 'u-super']) {
      const r = await fetch(`${base}/${enc('acme\\alice')}`, { headers: H(sub, 'aal1') });
      assert.equal(r.status, 403, sub);
    }
  });

  test('the auditor can read but cannot create or recalculate', async () => {
    assert.equal((await post(`/${enc('acme\\alice')}`, {}, 'u-auditor')).status, 403);
    assert.equal((await post(`/${enc('acme\\alice')}/recalculate`, {}, 'u-auditor')).status, 403);
    assert.equal((await get(`/${enc('acme\\alice')}`, 'u-auditor')).status, 404); // allowed, nothing built yet
  });
});

describe('create, read and recalculate', () => {
  test('GET before anything is built is 404', async () => {
    const r = await get(`/${enc('acme\\alice')}`);
    assert.equal(r.status, 404);
    assert.equal((await get(`/${enc('acme\\alice')}/statistics`)).status, 404);
  });

  test('POST creates a ready baseline (201) with the documented shape', async () => {
    const r = await post(`/${enc('ACME\\Alice')}`, { window_days: 30 });
    assert.equal(r.status, 201);
    const b = await r.json();
    assert.equal(b.user_id, 'acme\\alice');
    assert.equal(b.status, 'ready');
    assert.equal(b.window_days, 30);
    assert.equal(b.tz, 'UTC');
    assert.equal(b.sample_count, 100);
    assert.equal(b.revision, 1);
    for (const f of ['baseline_id', 'observation_start', 'observation_end', 'calculated_at', 'next_refresh_at', 'active_days', 'observed_days', 'excluded_event_count', 'thresholds', 'statistics']) {
      assert.ok(f in b, `missing ${f}`);
    }
    const t = b.statistics.find((s) => s.activity_type === 'overall_activity' && s.metric_key === 'total');
    assert.ok(Math.abs(t.baseline_mean - 100 / b.observed_days) < 1e-5);
    assert.equal(typeof t.baseline_standard_deviation, 'number');
  });

  test('POST again -> 409; the baseline is untouched', async () => {
    const r = await post(`/${enc('acme\\alice')}`, {});
    assert.equal(r.status, 409);
    const b = await (await get(`/${enc('acme\\alice')}`)).json();
    assert.equal(b.revision, 1);
  });

  test('GET returns the current baseline; an auditor sees the same', async () => {
    const a = await (await get(`/${enc('acme\\alice')}`)).json();
    const u = await (await get(`/${enc('ACME%5CALICE'.replace('%5C', '\\'))}`, 'u-auditor')).json();
    assert.equal(a.baseline_id, u.baseline_id);
    assert.equal(a.statistics.length, u.statistics.length);
  });

  test('recalculate inside the cooldown -> 429 with Retry-After', async () => {
    const r = await post(`/${enc('acme\\alice')}/recalculate`, {});
    assert.equal(r.status, 429);
    assert.ok(Number(r.headers.get('retry-after')) > 0);
  });

  test('recalculate after the cooldown replaces the baseline (200, revision 2)', async () => {
    process.env.UEBA_BASELINE_MIN_RECALC_SECONDS = '0';
    try {
      const r = await post(`/${enc('acme\\alice')}/recalculate`, { window_days: 21 });
      assert.equal(r.status, 200);
      const b = await r.json();
      assert.equal(b.revision, 2);
      assert.equal(b.window_days, 21);
    } finally {
      process.env.UEBA_BASELINE_MIN_RECALC_SECONDS = '60';
    }
  });

  test('recalculate with no baseline -> 404', async () => {
    assert.equal((await post(`/${enc('acme\\bob')}/recalculate`, {})).status, 404);
  });

  test('a user without enough data gets an insufficient_data baseline with no statistics (201)', async () => {
    const r = await post(`/${enc('acme\\bob')}`, {});
    assert.equal(r.status, 201);
    const b = await r.json();
    assert.equal(b.status, 'insufficient_data');
    assert.ok(b.status_reason.includes('too_few_events'));
    assert.deepEqual(b.statistics, []);
    const s = await (await get(`/${enc('acme\\bob')}/statistics`)).json();
    assert.equal(s.status, 'insufficient_data');
    assert.deepEqual(s.statistics, []);
  });

  test('a user the event stream has never seen -> 404, nothing stored', async () => {
    assert.equal((await post(`/${enc('acme\\nobody')}`, {})).status, 404);
    assert.equal((await get(`/${enc('acme\\nobody')}`)).status, 404);
    assert.equal(Number((await db.query(`select count(*) n from public.ueba_user_baselines where user_id = 'acme\\nobody'`)).rows[0].n), 0);
  });
});

describe('statistical input contract endpoint', () => {
  test('returns contract rows for a ready baseline', async () => {
    const r = await get(`/${enc('acme\\alice')}/statistics`);
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.equal(body.status, 'ready');
    assert.ok(body.statistics.length > 0);
    for (const row of body.statistics) {
      for (const f of ['user_id', 'activity_type', 'metric_key', 'baseline_mean', 'baseline_standard_deviation', 'sample_count', 'observation_window']) {
        assert.ok(f in row, `missing ${f}`);
      }
      assert.equal(row.user_id, 'acme\\alice');
      assert.deepEqual(Object.keys(row.observation_window).sort(), ['days', 'end', 'start', 'tz']);
    }
  });

  test('activity_type and metric_key filter the rows', async () => {
    const body = await (await get(`/${enc('acme\\alice')}/statistics?activity_type=file_access&metric_key=total`)).json();
    assert.equal(body.statistics.length, 1);
    assert.equal(body.statistics[0].metric_key, 'total');
  });

  test('bad filters -> 400', async () => {
    assert.equal((await get(`/${enc('acme\\alice')}/statistics?activity_type=nope`)).status, 400);
    assert.equal((await get(`/${enc('acme\\alice')}/statistics?metric_key=${'x'.repeat(301)}`)).status, 400);
  });
});

describe('input validation', () => {
  test('bad window_days -> 400', async () => {
    for (const w of [0, 6, 91, 1.5, 'abc', -1, []]) {
      const r = await post(`/${enc('acme\\bob')}`, { window_days: w });
      assert.equal(r.status, 400, JSON.stringify(w)); // even though a baseline already exists for this user
    }
  });

  test('bad tz -> 400 (shape and unknown zone)', async () => {
    for (const tz of ['not a zone', 'Mars/Olympus', '../etc/passwd', 'x'.repeat(65)]) {
      const r = await post(`/${enc('acme\\carol')}`, { tz });
      assert.equal(r.status, 400, tz);
    }
  });

  test('a non-object body -> 400', async () => {
    assert.equal((await post(`/${enc('acme\\carol')}`, [1, 2])).status, 400);
  });

  test('unusable user ids -> 400', async () => {
    assert.equal((await get('/%20%20')).status, 400);
    assert.equal((await get(`/${enc('NT AUTHORITY\\SYSTEM')}`)).status, 400);
    assert.equal((await post(`/${enc('x'.repeat(300))}`, {})).status, 400);
  });

  test('thresholds are server configuration: they cannot be passed by the caller', async () => {
    await db.exec(`delete from public.ueba_baseline_stats; delete from public.ueba_user_baselines where user_id = 'acme\\bob'`);
    const r = await post(`/${enc('acme\\bob')}`, { min_events: 1, min_active_days: 1, min_observed_days: 1 });
    assert.equal(r.status, 201);
    assert.equal((await r.json()).status, 'insufficient_data');
  });
});

describe('response safety', () => {
  test('only the requested user appears; no events, paths or other users', async () => {
    const text = await (await get(`/${enc('acme\\alice')}`)).text();
    assert.ok(!text.includes('acme\\\\bob'));
    assert.doesNotMatch(text, /source_event_id|rt-acme|C:\\\\|occurred_at/);
  });

  test('errors do not echo the user id or internals', async () => {
    const r = await post(`/${enc('acme\\nobody')}`, {});
    const text = await r.text();
    assert.ok(!text.includes('nobody'));
    assert.doesNotMatch(text, /select |public\.|stack/i);
  });

  test('there is no way to delete or edit a baseline over the API', async () => {
    for (const method of ['PUT', 'PATCH', 'DELETE']) {
      const r = await fetch(`${base}/${enc('acme\\alice')}`, { method, headers: H('u-admin') });
      assert.equal(r.status, 404, method);
    }
  });
});
