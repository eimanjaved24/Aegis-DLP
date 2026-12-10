// UEBA completion Phase 5 API (routes/uebaRisk.js, routes/uebaAlerts.js):
// authentication, role + MFA authorisation per route, read vs triage
// permissions, validation, pagination over HTTP, 404s, the alert lifecycle
// with its audit rows, and response safety. The real routers, middleware,
// read model, engines and SQL run on PGlite; Supabase Auth and the profiles
// lookup are stubbed as in the other route tests. Synthetic users only.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { ALICE, BOB, dayEnd, at, fixtures } = require('./helpers/uebaPipelineFixtures');
const { runUserRiskPipeline } = require('../src/lib/ueba/pipeline');
const riskRouter = require('../src/routes/uebaRisk');
const alertsRouter = require('../src/routes/uebaAlerts');

let db; let server; let base; let restore; let f;
const ids = {};
const roles = {};
const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');
const headers = (who, aal) => (who ? { authorization: `Bearer ${token(ids[who] || who, aal)}`, 'content-type': 'application/json' } : { 'content-type': 'application/json' });
const get = (path, who = 'admin', aal) => fetch(`${base}${path}`, { headers: headers(who, aal) });
const post = (path, body, who = 'admin', aal) => fetch(`${base}${path}`, {
  method: 'POST', headers: headers(who, aal), body: body === undefined ? undefined : JSON.stringify(body),
});
const enc = encodeURIComponent;

const READ_ROUTES = [
  '/ueba/risk/overview', '/ueba/risk/users', `/ueba/risk/users/${enc(ALICE)}`, `/ueba/risk/users/${enc(ALICE)}/history`,
  '/ueba/risk/config', '/ueba/anomalies', '/ueba/persistent-anomalies', '/ueba/escalations',
  `/ueba/users/${enc(ALICE)}/summary`, '/ueba/alerts',
];

before(async () => {
  ({ db } = await createMigratedDb());
  const client = supabaseOverDb(db);
  f = fixtures(db, client);
  for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) {
    // eslint-disable-next-line no-await-in-loop
    ids[role] = await f.createActor(role);
    roles[ids[role]] = role;
  }
  // Evidence: Alice escalates over three days, scored by the real pipeline.
  for (const d of [3, 4, 5]) {
    // eslint-disable-next-line no-await-in-loop
    await f.anomalousDay(ALICE, 'file_access', d);
    // eslint-disable-next-line no-await-in-loop
    if (d === 4) await f.anomalousDay(ALICE, 'clipboard_activity', d, 7);
    // eslint-disable-next-line no-await-in-loop
    assert.equal((await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(d), 3) })).ok, true);
  }
  await f.normalDay(BOB, 'file_access', 5);
  assert.equal((await runUserRiskPipeline(client, BOB, { now: at(dayEnd(5), 3) })).ok, true);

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
  app.set('trust proxy', true);
  app.use(express.json());
  app.use('/api', riskRouter);
  app.use('/api', alertsRouter);
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}/api`;
});

after(async () => {
  restore();
  await new Promise((r) => server.close(r));
  await db.close();
});

const openAlertId = async () => (await f.q("select id from public.ueba_behavioral_alerts where status = 'open' order by created_at limit 1"))[0].id;

describe('authentication and authorisation', () => {
  test('no token: 401 on every route', async () => {
    for (const path of READ_ROUTES) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await get(path, null)).status, 401, path);
    }
    assert.equal((await post(`/ueba/alerts/${await openAlertId()}/acknowledge`, {}, null)).status, 401);
  });

  test('read_only and an account without a profile: 403 on every route', async () => {
    const alertId = await openAlertId();
    for (const who of ['read_only', '00000000-0000-4000-8000-00000000dead']) {
      for (const path of [...READ_ROUTES, `/ueba/alerts/${alertId}`]) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal((await get(path, who)).status, 403, `${who} ${path}`);
      }
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await post(`/ueba/alerts/${alertId}/acknowledge`, {}, who)).status, 403);
    }
  });

  test('admin and super_admin need MFA (aal2) to read and to triage', async () => {
    const alertId = await openAlertId();
    for (const who of ['admin', 'super_admin']) {
      for (const path of READ_ROUTES) {
        // eslint-disable-next-line no-await-in-loop
        const res = await get(path, who, 'aal1');
        assert.equal(res.status, 403, `${who} ${path}`);
        // eslint-disable-next-line no-await-in-loop
        assert.match((await res.json()).error, /MFA/);
      }
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await post(`/ueba/alerts/${alertId}/acknowledge`, {}, who, 'aal1')).status, 403);
    }
  });

  test('auditor reads everything but cannot change an alert', async () => {
    for (const path of READ_ROUTES) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await get(path, 'auditor', 'aal1')).status, 200, path);
    }
    const alertId = await openAlertId();
    for (const action of ['acknowledge', 'resolve', 'dismiss', 'reopen']) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await post(`/ueba/alerts/${alertId}/${action}`, {}, 'auditor')).status, 403, action);
    }
    const [row] = await f.q('select status from public.ueba_behavioral_alerts where id = $1', [alertId]);
    assert.equal(row.status, 'open');
  });
});

describe('risk, anomaly and escalation reads', () => {
  test('overview, leaderboard with keyset pagination, user state and history', async () => {
    const overview = await (await get('/ueba/risk/overview?trend_days=7')).json();
    assert.equal(overview.users.total, 2);
    assert.equal(overview.trend.length, 7);
    assert.match(overview.config_hash, /^[0-9a-f]{64}$/);

    const p1 = await (await get('/ueba/risk/users?limit=1')).json();
    assert.equal(p1.data.length, 1);
    assert.equal(p1.data[0].user_id, ALICE, 'highest score first');
    const p2 = await (await get(`/ueba/risk/users?limit=1&cursor=${enc(p1.next_cursor)}`)).json();
    assert.equal(p2.data[0].user_id, BOB);
    const p3 = await (await get(`/ueba/risk/users?limit=1&cursor=${enc(p2.next_cursor)}`)).json();
    assert.deepEqual(p3.data, []);
    assert.equal(p3.next_cursor, null);

    const user = await (await get(`/ueba/risk/users/${enc('ACME\\Alice')}`)).json();
    assert.equal(user.user_id, ALICE, 'path ids are canonicalised');
    assert.equal(user.state.latest_score_id, user.snapshot.id);
    assert.equal(typeof user.snapshot.components, 'object');

    const history = await (await get(`/ueba/risk/users/${enc(ALICE)}/history?from=2026-10-01T00:00:00Z&to=2026-10-10T00:00:00Z`)).json();
    assert.equal(history.data.length, 3);
    assert.ok(Date.parse(history.data[0].as_of) > Date.parse(history.data[2].as_of), 'newest first');
  });

  test('config: the effective engine settings and hashes, nothing else', async () => {
    const body = await (await get('/ueba/risk/config')).json();
    assert.deepEqual(Object.keys(body).sort(), ['alerts', 'escalation', 'risk']);
    assert.match(body.risk.config_hash, /^[0-9a-f]{64}$/);
    assert.match(body.escalation.hash, /^[0-9a-f]{64}$/);
    assert.ok(!JSON.stringify(body).includes(process.env.SUPABASE_SERVICE_ROLE_KEY));
  });

  test('an invalid engine configuration in the environment: 500 without detail', async () => {
    process.env.UEBA_RISK_CURVE_K = 'abc';
    try {
      const res = await get('/ueba/risk/config');
      assert.equal(res.status, 500);
      assert.deepEqual(await res.json(), { error: 'internal error' });
    } finally {
      delete process.env.UEBA_RISK_CURVE_K;
    }
  });

  test('anomalies, episodes, escalations and the investigation summary', async () => {
    const window = 'from=2026-10-01T00:00:00Z&to=2026-10-10T00:00:00Z';
    const anomalies = await (await get(`/ueba/anomalies?${window}&user_id=${enc(ALICE)}`)).json();
    assert.ok(anomalies.data.length >= 4);
    assert.ok(anomalies.data.every((r) => r.user_id === ALICE && !('source_event_id' in r)));
    const episodes = await (await get('/ueba/persistent-anomalies?status=PERSISTENT')).json();
    assert.ok(episodes.data.length >= 1);
    const escalations = await (await get(`/ueba/escalations?${window}`)).json();
    assert.ok(escalations.data.length >= 1);
    // the window is on created_at, the evaluation time (here the injected October clock), so it is given explicitly
    assert.deepEqual((await (await get('/ueba/escalations?from=2026-11-01T00:00:00Z&to=2026-11-02T00:00:00Z')).json()).data, []);

    const summary = await (await get(`/ueba/users/${enc(ALICE)}/summary`)).json();
    assert.equal(summary.user_id, ALICE);
    assert.ok(summary.risk.state);
    assert.ok(summary.open_alerts.length >= 1);
    assert.ok(summary.active_episodes.length >= 1);
    assert.ok(summary.recent_escalations.length >= 1);
    assert.equal(summary.baseline, null, 'no baseline row exists for this synthetic user');
  });

  test('invalid input: 400 with a message, never a stack trace', async () => {
    for (const path of [
      '/ueba/risk/users?limit=0', '/ueba/risk/users?limit=abc', '/ueba/risk/users?level=severe', '/ueba/risk/users?min_score=-1',
      '/ueba/risk/users?cursor=not-a-cursor', `/ueba/risk/users/${enc('   ')}`, `/ueba/risk/users/${enc('x'.repeat(300))}/history`,
      `/ueba/risk/users/${enc(ALICE)}/history?from=2020-01-01T00:00:00Z`, '/ueba/risk/overview?trend_days=0',
      '/ueba/anomalies?from=2026-01-01T00:00:00Z&to=2026-10-10T00:00:00Z', '/ueba/anomalies?level=NORMAL', '/ueba/anomalies?family=Bad-Family',
      '/ueba/persistent-anomalies?status=OPEN', '/ueba/escalations?trigger=up', '/ueba/alerts?status=closed', '/ueba/alerts/not-a-uuid',
    ]) {
      // eslint-disable-next-line no-await-in-loop
      const res = await get(path);
      assert.equal(res.status, 400, path);
      // eslint-disable-next-line no-await-in-loop
      const body = await res.json();
      assert.equal(typeof body.error, 'string');
      assert.ok(!/\bat \w+ \(/.test(body.error), 'no stack trace');
    }
  });

  test('unknown user or alert: 404', async () => {
    assert.equal((await get(`/ueba/risk/users/${enc('acme\\nobody')}`)).status, 404);
    assert.equal((await get(`/ueba/users/${enc('acme\\nobody')}/summary`)).status, 404);
    assert.equal((await get('/ueba/alerts/00000000-0000-4000-8000-000000000000')).status, 404);
    assert.equal((await post('/ueba/alerts/00000000-0000-4000-8000-000000000000/acknowledge', {})).status, 404);
  });
});

describe('alert triage', () => {
  const auditRows = (alertId) => f.q("select action, actor_id, ip_address, old_value, new_value from public.audit_logs where target_type = 'ueba_behavioral_alert' and target_id = $1 order by created_at", [alertId]);

  test('detail includes the occurrences (evidence references)', async () => {
    const alertId = await openAlertId();
    const body = await (await get(`/ueba/alerts/${alertId}`, 'auditor')).json();
    assert.equal(body.alert.id, alertId);
    assert.ok(body.occurrences.length >= 1);
    assert.ok(body.occurrences.every((o) => o.alert_id === alertId));
  });

  test('acknowledge -> resolve -> reopen -> dismiss, one audit row per real change, actor = the verified caller', async () => {
    const alertId = await openAlertId();
    const ack = await post(`/ueba/alerts/${alertId}/acknowledge`, {});
    assert.equal(ack.status, 200);
    const ackBody = await ack.json();
    assert.equal(ackBody.changed, true);
    assert.equal(ackBody.alert.status, 'acknowledged');
    assert.equal(ackBody.alert.acknowledged_by, ids.admin);

    const again = await (await post(`/ueba/alerts/${alertId}/acknowledge`)).json();
    assert.equal(again.changed, false, 'a repeated change is a no-op');
    assert.equal((await auditRows(alertId)).length, 1);

    assert.equal((await post(`/ueba/alerts/${alertId}/resolve`, {})).status, 400, 'resolution required');
    assert.equal((await post(`/ueba/alerts/${alertId}/resolve`, { resolution: 'maybe' })).status, 400);
    const resolved = await post(`/ueba/alerts/${alertId}/resolve`, { resolution: 'true_positive', note: 'confirmed with HR' }, 'super_admin');
    assert.equal(resolved.status, 200);
    assert.equal((await resolved.json()).alert.resolution, 'true_positive');

    assert.equal((await post(`/ueba/alerts/${alertId}/acknowledge`, {})).status, 409, 'resolved cannot be acknowledged');
    assert.equal((await post(`/ueba/alerts/${alertId}/reopen`, {})).status, 200);
    assert.equal((await post(`/ueba/alerts/${alertId}/dismiss`, { note: 'duplicate case' })).status, 200);

    const audit = await auditRows(alertId);
    assert.deepEqual(audit.map((a) => a.action), ['ueba.alert_acknowledge', 'ueba.alert_resolve', 'ueba.alert_reopen', 'ueba.alert_dismiss']);
    assert.deepEqual(audit.map((a) => a.actor_id), [ids.admin, ids.super_admin, ids.admin, ids.admin]);
    assert.ok(audit.every((a) => a.ip_address));
    assert.ok(!JSON.stringify(audit).includes('alice'), 'the audit trail does not name the subject');
  });

  test('the body cannot name an actor or carry unknown fields', async () => {
    const alertId = (await f.q("select id from public.ueba_behavioral_alerts where status = 'open' order by created_at desc limit 1"))[0].id;
    for (const body of [{ actor: { id: ids.super_admin } }, { actor_id: ids.super_admin }, { resolution: 'benign' }, ['x']]) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await post(`/ueba/alerts/${alertId}/acknowledge`, body)).status, 400, JSON.stringify(body));
    }
    assert.equal((await post(`/ueba/alerts/${alertId}/dismiss`, { note: '' })).status, 400);
    assert.equal((await post(`/ueba/alerts/${alertId}/dismiss`, { note: 'x'.repeat(2001) })).status, 400);
    assert.equal((await auditRows(alertId)).length, 0);
  });

  test('no endpoint incident is created by any of this', async () => {
    assert.equal((await f.q('select count(*)::int n from public.incidents'))[0].n, 0);
  });
});
