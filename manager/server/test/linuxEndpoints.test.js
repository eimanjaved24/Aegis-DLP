// Windows and Linux endpoints on one manager: the platform report, the
// Linux event sources and policies an endpoint's platform cannot carry out,
// through the real routes on the migrated schema (PGlite).
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createMigratedDb } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { supabase } = require('../src/lib/supabaseClient');

const uuid = () => crypto.randomUUID();
const AT = new Date(Date.now() - 60_000).toISOString();
const LINUX = {
  platform: 'linux', os_name: 'Ubuntu 22.04.5 LTS', architecture: 'x64', kernel_version: '6.8.0-45-generic',
  capabilities: { file_activity: { monitoring: 'supported', enforcement: 'unsupported', detail: 'inotify' }, webcam: { monitoring: 'unsupported', enforcement: 'unsupported', detail: null } },
};
const session = (over = {}) => ({
  event_id: uuid(), schema_version: 1, event_type: 'session.logon', occurred_at: AT, session_key: uuid(), windows_session_id: 7, user_sid: null, user_name: 'ubuntu1\\alice',
  user_resolution: 'session_query', account_scope: 'unknown', session_kind: 'remote', source: 'logind', confidence: 'confirmed', ...over,
});

function harness(include) {
  const h = {};
  const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
  h.q = async (sql, p) => (await h.db.query(sql, p)).rows;
  h.start = async () => {
    ({ db: h.db } = await createMigratedDb(include));
    supabase.from = postgrestOverDb(h.db).from;
    supabase.rpc = makeRpcClient(h.db).rpc;
    supabase.auth.getUser = async (t) => ({ data: { user: { id: jwt.decode(t).sub, email: 'x@example.test' } }, error: null });
    [{ id: h.adminId }] = await h.q("insert into auth.users (email) values ('admin@example.test') returning id");
    await h.q("insert into public.profiles (id, email, role) values ($1, 'admin@example.test', 'admin') on conflict (id) do update set role = 'admin'", [h.adminId]);
    h.admin = jwt.sign({ sub: h.adminId, aal: 'aal2' }, 'test', { expiresIn: '1h' });
    const app = express();
    app.use(express.json({ limit: '2mb' }));
    app.use('/api/agents', require('../src/routes/agents').router);
    app.use('/api', require('../src/routes/endpoints'));
    app.use('/api', require('../src/routes/policies'));
    h.server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
    h.call = async (method, route, body, token) => {
      const r = await fetch(`http://127.0.0.1:${h.server.address().port}/api${route}`, {
        method, headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: body && JSON.stringify(body) });
      return { status: r.status, body: await r.json() };
    };
    h.enrol = async (hostname, extra = {}) => {
      const code = crypto.randomBytes(4).toString('hex').toUpperCase();
      await h.q("insert into public.enrollment_codes (code, expires_at) values ($1, now() + interval '1 hour')", [code]);
      const r = await h.call('POST', '/agents/register', { hostname, os_version: 'os', agent_version: '1.0.0', device_guid: uuid(), enrollment_code: code, ...extra }, 'x');
      assert.equal(r.status, 200, JSON.stringify(r.body));
      return { id: r.body.endpoint_id, token: r.body.token };
    };
    h.row = async (id) => (await h.q('select * from public.endpoints where id = $1', [id]))[0];
  };
  h.stop = async () => { Object.assign(supabase, { from: original.from, rpc: original.rpc }); supabase.auth.getUser = original.getUser; h.server?.close(); await h.db?.close(); };
  return h;
}

describe('Windows and Linux endpoints together', () => {
  const h = harness();
  let linux; let windows; let old;
  before(async () => {
    await h.start();
    linux = await h.enrol('ubuntu1', LINUX);
    windows = await h.enrol('PC1', { platform: 'windows', os_name: 'Windows', architecture: 'x64' });
    old = await h.enrol('PC-OLD');
  });
  after(() => h.stop());

  test('each endpoint keeps what its agent reported; an old agent reports nothing', async () => {
    const l = await h.row(linux.id);
    assert.deepEqual([l.platform, l.os_name, l.architecture, l.kernel_version, l.capabilities.file_activity.monitoring, l.capabilities.webcam.monitoring],
      ['linux', 'Ubuntu 22.04.5 LTS', 'x64', '6.8.0-45-generic', 'supported', 'unsupported']);
    assert.deepEqual([(await h.row(windows.id)).platform, (await h.row(windows.id)).capabilities], ['windows', null]);
    assert.equal((await h.row(old.id)).platform, null);
    const list = await h.call('GET', '/endpoints', undefined, h.admin);
    assert.deepEqual(list.body.map((e) => [e.hostname, e.platform]).sort(), [['PC-OLD', null], ['PC1', 'windows'], ['ubuntu1', 'linux']]);
  });

  test('a heartbeat updates capabilities; invalid ones are dropped, never stored, and never refuse the heartbeat', async () => {
    const beat = (body) => h.call('POST', '/agents/heartbeat', { hostname: 'ubuntu1', ...body }, linux.token);
    assert.equal((await beat({ ...LINUX, capabilities: { usb: { monitoring: 'error', enforcement: 'unsupported', detail: 'no\u0007 bus' }, 'x;drop': { monitoring: 'supported', enforcement: 'supported' }, print: { monitoring: 'great', enforcement: 'supported' } } })).status, 200);
    assert.deepEqual((await h.row(linux.id)).capabilities, { usb: { monitoring: 'error', enforcement: 'unsupported', detail: 'no  bus' } });
    assert.equal((await beat({ platform: 'solaris', capabilities: 'x' })).status, 200);
    assert.equal((await h.row(linux.id)).platform, 'linux');
    assert.equal((await beat({})).status, 200);
    await assert.rejects(h.q("update public.endpoints set platform = 'solaris' where id = $1", [linux.id]), /endpoints_platform_report_check/);
  });

  test('a policy the platform cannot carry out is shown as unsupported there and synced elsewhere', async () => {
    const make = async (type) => { const r = await h.call('POST', '/policies', { name: type, type, enabled: true, target_type: 'all' }, h.admin); assert.equal(r.status, 201, JSON.stringify(r.body)); return (r.body.policy || r.body).id; };
    const usb = await make('monitor_usb_devices');
    const clip = await make('monitor_clipboard');
    const hash = async (t) => (await h.call('GET', '/agents/policy', undefined, t)).body.resolved_hash;
    const bogus = { policy_id: uuid(), type: 'x', reason: 'not effective' };
    const ack = await h.call('POST', '/agents/policy/ack', { policy_ids: [usb], resolved_hash: await hash(linux.token), unsupported_policies: [{ policy_id: clip, type: 'spoofed', reason: 'not implemented on Linux' }, bogus] }, linux.token);
    assert.deepEqual([ack.status, ack.body.acknowledged], [200, 1]);
    assert.deepEqual((await h.row(linux.id)).unsupported_policies, [{ policy_id: clip, type: 'monitor_clipboard', reason: 'not implemented on Linux' }]);
    await h.call('POST', '/agents/policy/ack', { policy_ids: [usb, clip], resolved_hash: await hash(windows.token) }, windows.token);
    const status = async (id) => Object.fromEntries((await h.call('GET', `/policies/${id}/sync-status`, undefined, h.admin)).body.endpoints.map((e) => [e.hostname, e.status]));
    assert.deepEqual(await status(clip), { ubuntu1: 'unsupported', PC1: 'synced', 'PC-OLD': 'never_synced' });
    assert.deepEqual(await status(usb), { ubuntu1: 'synced', PC1: 'synced', 'PC-OLD': 'never_synced' });
    const all = Object.fromEntries((await h.call('GET', '/endpoints/sync-status', undefined, h.admin)).body.map((e) => [e.endpoint_id, e.status]));
    assert.deepEqual([all[linux.id], all[windows.id], all[old.id]], ['partly_unsupported', 'synced', 'never_synced']);
    // Everything unsupported: nothing acknowledged, still recorded.
    const none = await h.call('POST', '/agents/policy/ack', { policy_ids: [], resolved_hash: 'h', unsupported_policies: [{ policy_id: clip }, { policy_id: usb }] }, linux.token);
    assert.deepEqual([none.status, none.body.acknowledged, (await h.row(linux.id)).unsupported_policies.length], [200, 0, 2]);
  });

  test('sessions from logind are stored under the rules the Windows sources have', async () => {
    const send = (e) => h.call('POST', '/agents/user-activity-events', { events: [e] }, linux.token);
    const first = await send(session());
    assert.equal(first.status, 200, JSON.stringify(first.body));
    assert.equal((await send(session({ event_type: 'session.observed', source: 'logind_reconcile', confidence: 'inferred' }))).status, 200);
    assert.equal((await send(session({ confidence: 'inferred' }))).status, 400);
    assert.equal((await send(session({ source: 'logind_reconcile' }))).status, 400);
    assert.equal((await send(session({ source: 'pam' }))).status, 400);
    assert.equal((await send(session({ source: 'scm' }))).status, 200);
    assert.deepEqual((await h.q('select source from public.user_activity_events order by source')).map((r) => r.source), ['logind', 'logind_reconcile', 'scm']);
  });

  test('kill_process takes an absolute Linux path, and still no relative one', () => {
    const { validateEnforcementCommand } = require('../src/lib/enforcement');
    const ok = (image) => !validateEnforcementCommand('kill_process', { parameters: { pid: '500', image_path: image }, confirm_target: `500:${image}` }).error;
    assert.deepEqual(['/usr/bin/sleep', 'C:\\x\\a.exe', '/usr/../bin/x', 'usr/bin/x', '//host/x', '/'].map(ok), [true, true, false, false, false, false]);
  });
});

describe('a database without migration 0091', () => {
  const h = harness((f) => f < '0091');
  before(() => h.start());
  after(() => h.stop());
  test('registration, heartbeat, ack and sync status all keep working', async () => {
    const e = await h.enrol('ubuntu1', LINUX);
    assert.equal((await h.call('POST', '/agents/heartbeat', { hostname: 'ubuntu1', ...LINUX }, e.token)).status, 200);
    assert.equal((await h.row(e.id)).status, 'online');
    assert.equal((await h.call('POST', '/agents/policy/ack', { policy_ids: [], resolved_hash: 'h', unsupported_policies: [] }, e.token)).status, 200);
    assert.equal((await h.call('GET', '/endpoints/sync-status', undefined, h.admin)).status, 200);
    assert.equal((await h.call('GET', '/endpoints', undefined, h.admin)).body.length, 1);
  });
});

describe('how the console describes platforms', () => {
  let ui;
  before(async () => {
    // The frontend is an ES module without a package "type"; load it as data.
    const src = fs.readFileSync(path.join(__dirname, '../../frontend/src/lib/endpointPlatform.js'));
    ui = await import(`data:text/javascript;base64,${src.toString('base64')}`);
  });
  test('an agent without a platform report is told by its OS text', () => {
    assert.deepEqual([{ platform: 'linux' }, { os_version: 'Microsoft Windows 10.0.19045' }, { os_version: 'Ubuntu 22.04.5 LTS' }, {}].map(ui.platformOf), ['linux', 'windows', 'linux', 'unknown']);
  });
  test('only "supported" is green, and a malformed entry is never shown as supported', () => {
    assert.deepEqual(Object.entries(ui.CAPABILITY_CLASSES).filter(([, c]) => c.includes('green')).map(([k]) => k), ['supported']);
    const rows = ui.capabilityRows({ capabilities: { webcam: { monitoring: 'yes' }, file_activity: { monitoring: 'supported', enforcement: 'unsupported' } } });
    assert.deepEqual(rows.map((r) => [r.module, r.monitoring, r.enforcement]), [['file_activity', 'supported', 'unsupported'], ['webcam', 'error', 'error']]);
  });
  test('Linux endpoints offer only the commands their agent carries out', () => {
    const types = ['force_scan', 'refresh_policy', 'restart_agent', 'lock_workstation', 'shutdown_endpoint'];
    assert.deepEqual(types.filter((t) => ui.commandSupported({ platform: 'linux' }, t)), ['force_scan', 'refresh_policy']);
    assert.equal(types.filter((t) => ui.commandSupported({ os_version: 'Windows 11' }, t)).length, types.length);
  });
});
