// Webcam security (migration 0067): the agent event contract, the policy, the
// ingest and console routes, incident correlation, risk, retention and access.
// Real routes and the real migrated schema (PGlite). Every event is synthetic.
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { supabase } = require('../src/lib/supabaseClient');
const { policyContentHash } = require('../src/lib/policyHash');
const { pruneWebcamEvents, retentionDays } = require('../src/lib/webcamRetention');
const { validateWebcamEventItem, validateWebcamConfig, parseWebcamQuery, EVENT_KEYS, EVENT_TYPES } = require('../src/lib/webcamSecurity');

const FILE = '0067_webcam_security.sql';
const uuid = () => crypto.randomUUID();
const NOW = Date.now();
const at = (secondsAgo = 60) => new Date(NOW - secondsAgo * 1000).toISOString();
const USER = 'CORP\\alice';
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';

function detection(over = {}) {
  const t = over.occurred_at || at();
  return {
    event_id: uuid(), schema_version: 1, event_type: 'phone_detected', occurred_at: t, windows_session_id: 2, user_name: USER, user_sid: SID,
    user_attribution: 'console_session', webcam_device_id: 'camera-0', detection_class: 'phone', confidence: 0.61, model_name: 'webcam-detector-pretrained',
    model_version: 'pretrained-6ac2849833dc', supported_classes: null, detection_source: 'webcam_model', status_reason: null, recurrence_count: 1,
    first_seen_at: t, last_seen_at: t, mode: 'log_only', policy_id: null, policy_version: null, policy_content_hash: null, policy_decision_id: null, ...over,
  };
}
function status(type, reason = null, over = {}) {
  return detection({ event_type: type, status_reason: reason, detection_class: null, confidence: null, recurrence_count: null, first_seen_at: null,
    last_seen_at: null, detection_source: 'agent', supported_classes: type === 'webcam_monitoring_started' ? ['phone'] : null, ...over });
}

describe('event contract', () => {
  const ok = (e) => assert.equal(validateWebcamEventItem(e, 0), null);
  const bad = (e, re) => assert.match(String(validateWebcamEventItem(e, 0)), re);

  test('every event type is accepted in its own shape', () => {
    ok(detection());
    ok(detection({ event_type: 'camera_device_detected', detection_class: 'camera' }));
    ok(status('webcam_monitoring_started'));
    ok(status('webcam_monitoring_stopped', 'session_locked'));
    ok(status('webcam_unavailable', 'camera_not_opened'));
    ok(status('webcam_detection_error', 'model_unavailable'));
    ok(detection({ user_attribution: 'unresolved', user_name: null, user_sid: null }));
    assert.equal(EVENT_TYPES.length, 6);
  });

  test('nothing but the documented metadata is accepted', () => {
    for (const k of ['image', 'frame', 'thumbnail', 'bounding_box', 'video_url', 'window_title']) bad({ ...detection(), [k]: 'aGk=' }, /not an accepted field/);
    bad(detection({ mode: 'enforce' }), /log_only or blackout/);
    bad(detection({ mode: undefined }), /log_only or blackout/);
    // blackout mode (0071): screen_blackout only on a detection in blackout mode
    ok(detection({ mode: 'blackout', screen_blackout: true }));
    ok(detection({ mode: 'blackout' }));
    ok(status('webcam_monitoring_started', null, { mode: 'blackout' }));
    bad(detection({ mode: 'log_only', screen_blackout: true }), /only for detections in blackout mode/);
    bad(status('webcam_monitoring_started', null, { mode: 'blackout', screen_blackout: false }), /only for detections in blackout mode/);
    bad(detection({ mode: 'blackout', screen_blackout: 'yes' }), /true or false/);
    for (const e of [null, [], 'x']) bad(e, /must be an object/);
  });

  test('timestamps, confidence, ids and model names are checked', () => {
    bad(detection({ occurred_at: new Date(NOW + 3600_000).toISOString() }), /future/);
    bad(detection({ occurred_at: 'yesterday' }), /valid timestamp/);
    bad(detection({ first_seen_at: at(10), last_seen_at: at(20) }), /first_seen_at/);
    for (const c of [-0.01, 1.01, '0.5', null, NaN]) bad(detection({ confidence: c }), /confidence/);
    bad(detection({ event_id: '1' }), /event_id/);
    bad(detection({ schema_version: 2 }), /schema_version/);
    bad(detection({ event_type: 'person_detected' }), /event_type/);
    bad(detection({ webcam_device_id: 'camera-16' }), /webcam_device_id/);
    bad(detection({ model_name: 'C:\\model.onnx' }), /model_name/);
    bad(detection({ model_version: null }), /model_version/);
    bad(detection({ recurrence_count: 0 }), /recurrence_count/);
    bad(detection({ policy_version: 1 }), /policy_decision_id/);
  });

  test('a detection and a status event cannot be mixed up, and a user is never half known', () => {
    bad(detection({ detection_class: 'camera' }), /detection_class/);
    bad(detection({ detection_source: 'agent' }), /detection_source/);
    bad(detection({ status_reason: 'worker_crashed' }), /status_reason/);
    bad(status('webcam_monitoring_started', 'policy_disabled'), /status_reason/);
    bad(status('webcam_monitoring_stopped', 'camera_not_opened'), /status_reason/);
    bad(status('webcam_unavailable', null), /status_reason/);
    bad(status('webcam_monitoring_started', null, { confidence: 0.4 }), /only for detections/);
    bad(status('webcam_monitoring_started', null, { supported_classes: ['laptop'] }), /supported_classes/);
    bad(detection({ user_attribution: 'unresolved' }), /unresolved user/);
    bad(detection({ user_name: null }), /user_name/);
    bad(detection({ user_sid: 'S-1-5-18' }), /service or system account/);
    bad(detection({ windows_session_id: 0 }), /session 0/);
  });

  test('the fields are exactly the ones the agent sends', () => {
    const source = fs.readFileSync(path.join(__dirname, '../../../agent/Models/WebcamModels.cs'), 'utf8');
    const item = source.slice(source.indexOf('record WebcamEventItem'), source.indexOf('record WebcamEventBatch'));
    const sent = [...item.matchAll(/JsonPropertyName\("([a-z_]+)"\)/g)].map((m) => m[1]);
    assert.deepEqual(sent.sort(), [...EVENT_KEYS, 'policy_version', 'policy_content_hash', 'policy_decision_id'].sort());
  });

  test('policy settings and console queries are checked', () => {
    assert.deepEqual(validateWebcamConfig(null), { value: null });
    assert.deepEqual(validateWebcamConfig({ confidence_threshold: null }), { value: {} });
    assert.deepEqual(validateWebcamConfig({ mode: 'blackout', blackout_seconds: 45 }), { value: { mode: 'blackout', blackout_seconds: 45 } });
    for (const c of [{ mode: 'enforce' }, { blackout_seconds: 4 }, { blackout_seconds: 601 }, { camera_id: 16 }, { capture_fps: 30 }, { confidence_threshold: 0.05 }, { incident_severity: 'high' },
      { raise_incidents: 'yes' }, { excluded_users: 'bob' }, { blackout: true }, [], 'x']) assert.ok(validateWebcamConfig(c).error, JSON.stringify(c));
    for (const q of [{ endpoint_id: 'x' }, { user_name: 'a,b' }, { event_type: 'x' }, { from: 'x' }, { from: '2026-12-02', to: '2026-12-01' }, { min_confidence: '2' },
      { min_confidence: '0.9', max_confidence: '0.1' }, { sort: 'user_sid' }, { order: 'up' }]) assert.ok(parseWebcamQuery(q).error, JSON.stringify(q));
    assert.equal(parseWebcamQuery({ pageSize: '9999' }).value.pageSize, 200);
  });
});

describe('manager', () => {
  let db; let server; let base; let endpointId; let token; let otherEndpoint; let otherToken;
  let policy;
  const users = {};
  const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
  const q = async (sql, p) => (await db.query(sql, p)).rows;
  const call = async (method, route, body, bearer) => {
    const res = await fetch(`${base}${route}`, { method, headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  const send = (events, t = token) => call('POST', '/api/agents/webcam-events', { events }, t);
  const get = (route, role = 'admin') => call('GET', route, undefined, users[role]);
  const incidents = () => q("select i.*, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id where i.source = 'webcam' order by i.created_at");
  const clear = async () => { await q('delete from public.webcam_events'); await q("delete from public.incidents where source = 'webcam'"); };

  before(async () => {
    ({ db } = await createMigratedDb());
    const ids = {};
    for (const role of ['admin', 'auditor', 'read_only']) {
      ids[role] = (await q('insert into auth.users (email) values ($1) returning id', [`${role}@example.test`]))[0].id;
      await q(`insert into public.profiles (id, email, role) values ($1, $2, $3) on conflict (id) do update set role = $3`, [ids[role], `${role}@example.test`, role]);
      users[role] = jwt.sign({ sub: ids[role], aal: role === 'admin' ? 'aal2' : 'aal1' }, 'test');
    }
    users.admin_no_mfa = jwt.sign({ sub: ids.admin, aal: 'aal1' }, 'test');
    const client = postgrestOverDb(db);
    supabase.from = client.from;
    supabase.rpc = makeRpcClient(db).rpc;
    supabase.auth.getUser = async (t) => {
      const { sub } = jwt.decode(t);
      return { data: { user: { id: sub, email: 'x@example.test' } }, error: null };
    };
    const app = express();
    app.use(express.json({ limit: '2mb' }));
    app.use('/api/agents', require('../src/routes/agents').router);
    for (const r of ['policies', 'incidents', 'webcamEvents']) app.use('/api', require(`../src/routes/${r}`)); // eslint-disable-line global-require
    server = app.listen(0);
    base = `http://127.0.0.1:${server.address().port}`;

    await q("insert into public.enrollment_codes (code) values ('A'), ('B')");
    const enrol = async (hostname, code) => (await call('POST', '/api/agents/register',
      { hostname, os_version: 'Windows 10', agent_version: '1.0.0', device_guid: uuid(), enrollment_code: code })).body;
    ({ endpoint_id: endpointId, token } = await enrol('WS-1', 'A'));
    ({ endpoint_id: otherEndpoint, token: otherToken } = await enrol('WS-2', 'B'));
    assert.ok(token && otherToken);
  });
  after(async () => {
    Object.assign(supabase, { from: original.from, rpc: original.rpc });
    supabase.auth.getUser = original.getUser;
    server?.closeAllConnections();
    server?.close();
    await db?.close();
  });

  test('the migration can be applied again', async () => {
    assert.ok(migrationFiles().includes(FILE));
    await db.exec(fs.readFileSync(path.join(__dirname, '../../supabase/migrations', FILE), 'utf8'));
    // and the later ones that restate its functions (0071 blackout mode), as a real re-run in order would
    for (const later of migrationFiles().filter((f) => f > FILE)) {
      await db.exec(fs.readFileSync(path.join(__dirname, '../../supabase/migrations', later), 'utf8'));
    }
  });

  test('policy: created, versioned, hashed like the database, delivered, acknowledged, audited, rolled back', async () => {
    const refused = await call('POST', '/api/policies', { name: 'w', type: 'monitor_webcam', enabled: true, target_type: 'all', webcam_config: { mode: 'enforce' } }, users.admin);
    assert.equal(refused.status, 400);
    assert.equal((await call('POST', '/api/policies', { name: 'w', type: 'monitor_network', enabled: true, target_type: 'all', webcam_config: {} }, users.admin)).status, 400);

    const made = await call('POST', '/api/policies', { name: 'Webcam', type: 'monitor_webcam', enabled: true, target_type: 'all', webcam_config: { confidence_threshold: 0.5 } }, users.admin);
    assert.equal(made.status, 201, JSON.stringify(made.body));
    const changed = await call('PATCH', `/api/policies/${made.body.id}`, { webcam_config: { confidence_threshold: 0.4, throttle_seconds: 30 } }, users.admin);
    assert.equal(changed.status, 200, JSON.stringify(changed.body));
    [policy] = await q('select * from public.policies where id = $1', [made.body.id]);
    assert.equal(policy.version, 2);
    assert.equal(policyContentHash(policy), policy.content_hash);

    const polled = await call('GET', '/api/agents/policy', undefined, token);
    assert.deepEqual(polled.body.policies[0].webcam_config, { confidence_threshold: 0.4, throttle_seconds: 30 });
    assert.equal((await call('POST', '/api/agents/policy/ack', { policy_ids: [policy.id], resolved_hash: polled.body.resolved_hash }, token)).status, 200);

    const back = await call('POST', `/api/policies/${policy.id}/rollback`, { version: 1 }, users.admin);
    assert.equal(back.status, 200, JSON.stringify(back.body));
    [policy] = await q('select * from public.policies where id = $1', [policy.id]);
    assert.deepEqual([policy.version, policy.webcam_config], [3, { confidence_threshold: 0.5 }]);

    const audit = await q('select action from public.audit_logs order by created_at');
    assert.ok(audit.length >= 3, JSON.stringify(audit));
    // Only monitor_webcam may carry the config, and leaving the type clears it.
    const net = (await call('POST', '/api/policies', { name: 'n', type: 'monitor_webcam', enabled: false, target_type: 'device', target_id: otherEndpoint, webcam_config: { camera_id: 1 } }, users.admin)).body;
    await call('PATCH', `/api/policies/${net.id}`, { type: 'monitor_network' }, users.admin);
    assert.equal((await q('select webcam_config from public.policies where id = $1', [net.id]))[0].webcam_config, null);
    assert.equal((await call('PATCH', `/api/policies/${net.id}`, { webcam_config: { camera_id: 1 } }, users.admin)).status, 400);
    await q('delete from public.policies where id = $1', [net.id]);
  });

  test('a policy without webcam_config keeps the hash it had before this migration', async () => {
    const older = await createMigratedDb((f) => f < FILE);
    try {
      const sql = "insert into public.policies (id, name, type, enabled, target_type) values ('00000000-0000-4000-8000-000000000001', 'u', 'monitor_usb_devices', true, 'all') returning *";
      const [was] = (await older.db.query(sql)).rows;
      await older.db.exec(fs.readFileSync(path.join(__dirname, '../../supabase/migrations', FILE), 'utf8'));
      const [is] = (await older.db.query('select *, public.policy_content_hash(p) as recomputed from public.policies p')).rows;
      assert.deepEqual([is.version, is.content_hash, is.recomputed], [was.version, was.content_hash, was.content_hash]);
      assert.equal(policyContentHash(is), was.content_hash);
    } finally {
      await older.db.close();
    }
  });

  test('the database itself refuses any other mode', async () => {
    await assert.rejects(q("update public.policies set webcam_config = '{\"mode\":\"enforce\"}' where id = $1", [policy.id]), /policies_webcam_config_shape/);
    await assert.rejects(q("update public.policies set webcam_config = '{\"mode\":\"blackout\",\"blackout_seconds\":2}' where id = $1", [policy.id]), /policies_webcam_config_shape/);
    await assert.rejects(q(`insert into public.webcam_events (event_id, endpoint_id, event_type, occurred_at, user_attribution, detection_source, mode)
      values ($1, $2, 'webcam_monitoring_started', now(), 'unresolved', 'agent', 'enforce')`, [uuid(), endpointId]), /mode/);
    // 0071: blackout is a mode; screen_blackout only on a detection in that mode
    await q(`insert into public.webcam_events (event_id, endpoint_id, event_type, occurred_at, user_attribution, detection_source, mode)
      values ($1, $2, 'webcam_monitoring_started', now(), 'unresolved', 'agent', 'blackout')`, [uuid(), endpointId]);
    await assert.rejects(q(`insert into public.webcam_events (event_id, endpoint_id, event_type, occurred_at, user_attribution, detection_source, mode, screen_blackout)
      values ($1, $2, 'webcam_monitoring_started', now(), 'unresolved', 'agent', 'blackout', true)`, [uuid(), endpointId]), /webcam_events_screen_blackout/);
    await q('delete from public.webcam_events');
    const [tmp] = await q(`insert into public.policies (name, type, enabled, target_type, webcam_config)
      values ('b', 'monitor_webcam', false, 'all', '{"mode":"blackout","blackout_seconds":45}') returning id`);
    await q('delete from public.policies where id = $1', [tmp.id]);
    const columns = await q("select column_name, data_type from information_schema.columns where table_name = 'webcam_events'");
    assert.ok(!columns.some((c) => c.data_type === 'bytea' || /image|frame|picture|video|thumb|box/.test(c.column_name)));
  });

  test('ingest: agent token, shape, batch size, and the endpoint always comes from the token', async () => {
    assert.equal((await call('POST', '/api/agents/webcam-events', { events: [detection()] })).status, 401);
    assert.equal((await send([detection()], 'wrong-token')).status, 401);
    assert.equal((await send('x')).status, 400);
    assert.deepEqual((await send([])).body, { ok: true, inserted: 0 });
    assert.equal((await send(Array.from({ length: 501 }, () => detection()))).status, 400);
    assert.equal((await send([detection(), detection({ confidence: 7 })])).status, 400);
    assert.equal((await send([detection({ endpoint_id: otherEndpoint })])).status, 400);
    assert.equal((await q('select count(*)::int as n from public.webcam_events'))[0].n, 0, 'a refused batch stores nothing');
  });

  test('a re-sent batch changes nothing', async () => {
    const batch = [status('webcam_monitoring_started'), detection()];
    for (let i = 0; i < 3; i++) assert.equal((await send(batch)).status, 200);
    assert.equal((await q('select count(*)::int as n from public.webcam_events'))[0].n, 2);
    assert.equal((await incidents()).length, 1);
    assert.equal((await q("select count(*)::int as n from public.event_risk_scores where source = 'webcam'"))[0].n, 1);
    await clear();
  });

  test('blackout mode: a detection whose screen was covered raises a blocked incident that says so', async () => {
    await send([detection({ occurred_at: at(100), mode: 'blackout', screen_blackout: true })]);
    const [one] = await incidents();
    assert.deepEqual([one.action_taken, one.summary], ['blocked', 'Phone seen by the webcam (61% model confidence); screen blacked out']);
    assert.equal((await q('select screen_blackout from public.webcam_events'))[0].screen_blackout, true);
    await clear();
  });

  test('detections in one window share one incident; another class, session, endpoint or window opens its own', async () => {
    const phone = (ago, over = {}) => detection({ occurred_at: at(ago), policy_id: policy.id, policy_version: 3, policy_content_hash: policy.content_hash, policy_decision_id: uuid(), ...over });
    await send([phone(600), phone(540, { recurrence_count: 40, first_seen_at: at(599), last_seen_at: at(540) }), phone(480)]);
    let all = await incidents();
    assert.equal(all.length, 1);
    assert.deepEqual([all[0].policy_id, all[0].action_taken, all[0].severity, all[0].summary], [policy.id, 'logged', 'warning', 'Phone seen by the webcam (61% model confidence)']);
    assert.equal((await q('select count(distinct incident_id)::int as n, count(incident_id)::int as linked from public.webcam_events'))[0].linked, 3);

    await send([phone(470, { event_type: 'camera_device_detected', detection_class: 'camera' })]);
    await send([phone(460, { windows_session_id: 3, user_name: 'CORP\\bob', user_sid: null })]);
    await send([phone(450)], otherToken);
    await send([phone(3000)]); // queued while offline: long before the first window
    all = await incidents();
    assert.equal(all.length, 5);
    assert.ok(all.every((i) => !/alice|bob/i.test(i.summary)), 'incidents are readable by every role, so they name nobody');
    await clear();
  });

  test('severity, window and whether to raise incidents come from the stored policy', async () => {
    const set = (c) => q('update public.policies set webcam_config = $2 where id = $1', [policy.id, JSON.stringify(c)]);
    await set({ incident_severity: 'critical', incident_window_minutes: 1 });
    await send([detection({ occurred_at: at(300), policy_id: policy.id }), detection({ occurred_at: at(200), policy_id: policy.id })]);
    assert.deepEqual((await incidents()).map((i) => i.severity), ['critical', 'critical']);
    await clear();
    await set({ raise_incidents: false });
    await send([detection({ policy_id: policy.id })]);
    assert.equal((await incidents()).length, 0);
    assert.equal((await q('select count(*)::int as n from public.webcam_events'))[0].n, 1, 'the event is still stored');
    await set({});
    await clear();
  });

  test('monitoring status never raises an incident or a risk score', async () => {
    await q("delete from public.event_risk_scores where source = 'webcam'");
    await send([status('webcam_monitoring_started'), status('webcam_unavailable', 'camera_disconnected'), status('webcam_detection_error', 'worker_crashed'),
      status('webcam_monitoring_stopped', 'policy_disabled')]);
    assert.equal((await incidents()).length, 0);
    assert.equal((await q("select count(*)::int as n from public.event_risk_scores where source = 'webcam'"))[0].n, 0);
    await clear();
  });

  test('risk: one medium-severity score per detection, attributed only when the user is known', async () => {
    await send([detection({ confidence: 0.9 }), detection({ confidence: 0.3 }), detection({ user_attribution: 'unresolved', user_name: null, user_sid: null })]);
    const rows = await q("select user_id, identity_source, windows_session_id, group_key, score, factors from public.event_risk_scores where source = 'webcam' order by score desc");
    assert.equal(rows.length, 3);
    assert.ok(rows[0].score > rows[2].score, 'a confident detection scores higher');
    assert.ok(rows.every((r) => JSON.stringify(r.factors).includes('severity:medium') && r.windows_session_id === 2));
    assert.deepEqual(rows.map((r) => [r.user_id, r.identity_source]).sort(), [['corp\\alice', 'inferred'], ['corp\\alice', 'inferred'], [null, null]].sort());
    assert.equal(new Set(rows.map((r) => r.group_key)).size, 1);
    await clear();
  });

  test('console: list with filters, sorting and paging', async () => {
    await send([detection({ occurred_at: at(500), confidence: 0.4 }), detection({ occurred_at: at(400), confidence: 0.9 }), status('webcam_monitoring_started', null, { occurred_at: at(600) })]);
    await send([detection({ occurred_at: at(300), user_name: 'CORP\\bob', user_sid: null })], otherToken);
    const list = async (query) => (await get(`/api/webcam-events?${query}`)).body.data;
    const all = await list('');
    assert.deepEqual(all.map((e) => e.confidence), [0.61, 0.9, 0.4, null]);
    assert.equal((await list(`endpoint_id=${otherEndpoint}`)).length, 1);
    assert.equal((await list('user_name=ALICE')).length, 3);
    assert.equal((await list('user_name=CORP%5Cbob')).length, 1);
    assert.equal((await list('event_type=phone_detected')).length, 3);
    assert.equal((await list('min_confidence=0.6')).length, 2);
    assert.equal((await list(`from=${at(450)}&to=${at(350)}`)).length, 1);
    assert.deepEqual((await list('sort=confidence&order=desc')).map((e) => e.confidence), [0.9, 0.61, 0.4, null]);
    const pages = [...await list('sort=event_type&pageSize=2&page=1'), ...await list('sort=event_type&pageSize=2&page=2')];
    assert.equal(new Set(pages.map((e) => e.id)).size, 4);
    assert.equal((await get('/api/webcam-events?event_type=x')).status, 400);
    assert.equal((await get('/api/incidents?source=webcam')).body.data?.length, 2);
  });

  test('console: one event with its incident, alert and risk', async () => {
    const [row] = await q("select id, event_id from public.webcam_events where confidence = 0.9");
    const { status: code, body } = await get(`/api/webcam-events/${row.id}`);
    assert.equal(code, 200, JSON.stringify(body));
    assert.equal(body.event.event_id, row.event_id);
    assert.equal(body.incident.id, body.event.incident_id);
    assert.equal(body.alerts[0].severity, 'warning');
    assert.ok(body.risk.score > 0);
    assert.equal((await get('/api/webcam-events/nope')).status, 400);
    assert.equal((await get(`/api/webcam-events/${uuid()}`)).status, 404);
  });

  test('console: status shows stored counts, the effective policy and the last reported state', async () => {
    const { body } = await get('/api/webcam-security/status');
    assert.deepEqual([body.events, body.detections, body.sightings, body.endpoints_reporting, body.by_type],
      [4, 3, 3, 2, { phone_detected: 3, webcam_monitoring_started: 1 }]);
    const one = body.endpoints.find((e) => e.endpoint_id === endpointId);
    assert.deepEqual([one.state, one.policy.enabled, one.policy.settings.mode, one.last_report.supported_classes], ['monitoring', true, 'log_only', ['phone']]);
    assert.ok(one.policy.acknowledged_at);
    const two = body.endpoints.find((e) => e.endpoint_id === otherEndpoint);
    assert.deepEqual([two.state, two.policy.acknowledged_at], ['not_reported', null]);
    await send([status('webcam_monitoring_stopped', 'settings_changed', { occurred_at: at(50) }), status('webcam_monitoring_started', null, { occurred_at: at(50) })]);
    assert.equal((await get('/api/webcam-security/status')).body.endpoints.find((e) => e.endpoint_id === endpointId).state, 'monitoring');
    await send([status('webcam_monitoring_stopped', 'session_locked', { occurred_at: at(40) })]);
    assert.equal((await get('/api/webcam-security/status')).body.endpoints.find((e) => e.endpoint_id === endpointId).state, 'stopped');
  });

  test('access: auditor reads, read_only and an admin without MFA do not, and nobody signed in writes', async () => {
    const [{ id }] = await q('select id from public.webcam_events limit 1');
    for (const route of ['/api/webcam-events', `/api/webcam-events/${id}`, '/api/webcam-security/status']) {
      assert.equal((await get(route, 'auditor')).status, 200, route);
      assert.equal((await get(route, 'read_only')).status, 403, route);
      assert.equal((await get(route, 'admin_no_mfa')).status, 403, route);
      assert.equal((await call('GET', route)).status, 401, route);
    }
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    const as = async (role, sql) => {
      await db.exec(`set test.uid = '${jwt.decode(users[role]).sub}'`);
      await db.exec('set role authenticated');
      try {
        return await q(sql);
      } finally {
        await db.exec('reset role');
      }
    };
    try {
      assert.equal((await as('read_only', 'select count(*)::int as n from public.webcam_events'))[0].n, 0);
      assert.equal((await as('admin', 'select count(*)::int as n from public.webcam_events'))[0].n, 0, 'an admin session without MFA');
      assert.ok((await as('auditor', 'select count(*)::int as n from public.webcam_events'))[0].n > 0);
      for (const sql of ['delete from public.webcam_events', "update public.webcam_events set confidence = 0", 'truncate public.webcam_events',
        'select public.prune_webcam_events(30)', 'select public.webcam_security_overview(now(), now())']) {
        await assert.rejects(as('auditor', sql), /permission denied/, sql);
      }
    } finally {
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
    }
  });

  test('retention deletes old events and keeps their incidents', async () => {
    await clear();
    await send([detection({ occurred_at: at(100 * 86400) }), detection({ occurred_at: at(60) })]);
    assert.equal(await pruneWebcamEvents(supabase, {}), 1);
    assert.equal((await q('select count(*)::int as n from public.webcam_events'))[0].n, 1);
    assert.equal((await incidents()).length, 2);
    assert.equal(retentionDays({ WEBCAM_RETENTION_DAYS: '30' }), 30);
    for (const v of ['1', 'x', '9999']) assert.throws(() => retentionDays({ WEBCAM_RETENTION_DAYS: v }));
    await assert.rejects(q('select public.prune_webcam_events(1)'), /between 7 and 3650/);
  });
});
