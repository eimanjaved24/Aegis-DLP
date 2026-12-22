// Central Enforcement Engine -- manager side (0061, lib/enforcement.js,
// routes/agents.js commands + enforcement-results, routes/endpoints.js
// commands, routes/enforcement.js). PGlite with every migration applied and
// the real routes over a PostgREST stand-in: real SQL, real triggers, real
// RLS-relevant grants (the service role is the test's superuser).
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const {
  commandMac, commandCanonical, validateEnforcementResult, validateEnforcementCommand,
} = require('../src/lib/enforcement');

let db;
const q = async (sql, p = []) => (await db.query(sql, p)).rows;
const one = async (sql, p = []) => (await q(sql, p))[0];
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

const TOKEN_A = 'edlp_enforcement_test_a';
const TOKEN_B = 'edlp_enforcement_test_b';

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});

// One hour ago, so results always fall inside the console summary window.
const RECENT_BASE = new Date(Date.now() - 3600000);

function result(over = {}) {
  return {
    result_id: crypto.randomUUID(),
    request_id: crypto.randomUUID(),
    origin: 'local_policy',
    source_module: 'usb',
    action: 'disable_device',
    target_type: 'usb_device_node',
    target_id: 'USB\\VID_0781&PID_5581\\123',
    status: 'succeeded',
    attempted: true,
    verified: true,
    result_code: 'disabled_confirmed',
    explanation: 'device node disabled',
    failure_reason: null,
    decision_id: 'dec-1',
    policy_id: null,
    policy_version: 3,
    policy_content_hash: 'a'.repeat(64),
    reason_code: 'blocked_class',
    remote_command_id: null,
    user_sid: null,
    adapter_name: 'usb-device-node',
    adapter_version: '1',
    // Relative to now: the console summary only counts the last 7 days.
    requested_at: RECENT_BASE.toISOString(),
    started_at: RECENT_BASE.toISOString(),
    completed_at: new Date(RECENT_BASE.getTime() + 120).toISOString(),
    duration_ms: 120,
    metadata: { device_key: 'dev-1' },
    ...over,
  };
}

describe('integrity code (shared vector with the agent)', () => {
  test('canonical form and HMAC match the agent test vector', () => {
    const c = {
      id: '11111111-2222-3333-4444-555555555555', endpoint_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee', command_type: 'kill_process',
      expires_at: '2026-12-15T10:15:00.000Z', idempotency_key: 'k-1',
      parameters: { pid: '4242', image_path: 'C:\\Users\\x\\tool.exe', reason: 'Zed é' },
    };
    assert.equal(commandCanonical(c),
      'aegis.command.v1\n11111111-2222-3333-4444-555555555555\naaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\nkill_process\n1797329700\nk-1\nimage_path=C:\\Users\\x\\tool.exe\npid=4242\nreason=Zed é\n');
    // Same value is asserted in EndpointDlp.Agent.Tests/RemoteEnforcementTests.cs.
    assert.equal(commandMac(c, sha('edlp_test_token_vector')), 'de90b6678c6bdd7916ba1732b894cd3b29cf0e3f1b6c3c958f96a9e45de3b151');
    // Any change breaks it.
    assert.notEqual(commandMac({ ...c, parameters: { ...c.parameters, pid: '4243' } }, sha('edlp_test_token_vector')),
      commandMac(c, sha('edlp_test_token_vector')));
  });
});

describe('validation', () => {
  test('results: verified needs attempted; provenance pairs; remote needs command', () => {
    assert.equal(validateEnforcementResult(result()), null);
    assert.match(validateEnforcementResult(result({ attempted: false })), /verified/);
    assert.match(validateEnforcementResult(result({ policy_content_hash: null })), /together/);
    assert.match(validateEnforcementResult(result({ origin: 'remote_command' })), /names its command/);
    assert.match(validateEnforcementResult(result({ action: 'format_disk' })), /unknown action/);
    assert.match(validateEnforcementResult(result({ metadata: { content: 'x'.repeat(300) } })), /metadata/);
  });

  test('commands: exact targets, confirmation, bounded expiry', () => {
    const now = new Date('2026-12-15T10:00:00.400Z');
    const ok = validateEnforcementCommand('kill_process',
      { parameters: { pid: '4242', image_path: 'C:\\Users\\x\\tool.exe' }, confirm_target: '4242:C:\\Users\\x\\tool.exe' }, now);
    assert.equal(ok.error, undefined);
    assert.equal(ok.expiresAt.toISOString(), '2026-12-15T10:15:00.000Z');
    assert.equal(validateEnforcementCommand('kill_process', { parameters: { pid: '4242', image_path: 'C:\\Users\\x\\tool.exe' } }).code,
      'confirmation_required');
    assert.match(validateEnforcementCommand('kill_process', { parameters: { pid: '4242' }, confirm_target: 'x' }).error, /image_path/);
    assert.match(validateEnforcementCommand('kill_process', { parameters: { pid: '4', image_path: 'C:\\x.exe' } }).error, /pid/);
    assert.match(validateEnforcementCommand('quarantine_file', { parameters: { path: '\\\\server\\share\\x' }, confirm_target: '\\\\server\\share\\x' }).error, /local/);
    assert.match(validateEnforcementCommand('quarantine_file', { parameters: { path: 'C:\\a\\..\\b.txt' }, confirm_target: 'C:\\a\\..\\b.txt' }).error, /relative/);
    assert.match(validateEnforcementCommand('disable_device', { parameters: { device_family: 'bluetooth', instance_id: 'BTHENUM\\x' }, confirm_target: 'BTHENUM\\x' }).error, /usb/);
    assert.match(validateEnforcementCommand('notify_user', { parameters: { title: 't', message: 'm', extra: 'x' } }).error, /unknown parameter/);
    assert.match(validateEnforcementCommand('notify_user', { parameters: { title: 't', message: 'm' }, expires_in_minutes: 100000 }).error, /expires_in_minutes/);
    assert.equal(validateEnforcementCommand('notify_user', { parameters: { title: 't', message: 'line 1\nline 2' } }).error, undefined);
  });
});

describe('0061 schema: results immutable, command lifecycle guarded, history append-only', () => {
  let ep;
  before(async () => {
    ep = await createEndpoint(db);
  });

  test('an enforcement_results row cannot be updated', async () => {
    const r = result();
    await q(`insert into public.enforcement_results (id, request_id, endpoint_id, origin, source_module, action, target_type, target_id,
      status, attempted, verified, result_code, explanation, requested_at, completed_at, duration_ms)
      values ($1, 'r', $2, 'local_policy', 'usb', 'block', 'usb_device_node', 't', 'succeeded', true, true, 'x', 'y', now(), now(), 1)`, [r.result_id, ep]);
    await assert.rejects(() => q("update public.enforcement_results set status = 'failed' where id = $1", [r.result_id]), /immutable/);
  });

  test('a verified result that was never attempted is refused by the database too', async () => {
    await assert.rejects(() => q(`insert into public.enforcement_results (id, request_id, endpoint_id, origin, source_module, action, target_type, target_id,
      status, attempted, verified, result_code, explanation, requested_at, completed_at, duration_ms)
      values (gen_random_uuid(), 'r', $1, 'local_policy', 'usb', 'block', 'usb_device_node', 't', 'succeeded', false, true, 'x', 'y', now(), now(), 1)`, [ep]),
    /check/);
  });

  test('status transitions follow the lifecycle; finished commands never change; history is recorded', async () => {
    const c = await one("insert into public.remote_commands (endpoint_id, command_type) values ($1, 'refresh_policy') returning *", [ep]);
    await assert.rejects(() => q("update public.remote_commands set status = 'completed' where id = $1", [c.id]), /cannot change/);
    await q("update public.remote_commands set status = 'acknowledged' where id = $1", [c.id]);
    await q("update public.remote_commands set status = 'acknowledged' where id = $1", [c.id]); // idempotent
    await q("update public.remote_commands set status = 'completed', result = 'ok' where id = $1", [c.id]);
    await assert.rejects(() => q("update public.remote_commands set status = 'failed' where id = $1", [c.id]), /cannot change/);
    await assert.rejects(() => q("update public.remote_commands set result = 'rewritten' where id = $1", [c.id]), /finished/);
    const events = await q('select event from public.remote_command_events where command_id = $1 order by id', [c.id]);
    assert.deepEqual(events.map((e) => e.event), ['created', 'acknowledged', 'completed']);
    await assert.rejects(() => q('delete from public.remote_command_events where command_id = $1', [c.id]), /append-only/);
    await assert.rejects(() => q('update public.remote_command_events set event = $2 where command_id = $1', [c.id, 'failed']), /append-only/);
  });

  test('a command target cannot be edited after creation', async () => {
    const c = await one("insert into public.remote_commands (endpoint_id, command_type) values ($1, 'refresh_policy') returning *", [ep]);
    await assert.rejects(() => q("update public.remote_commands set command_type = 'shutdown_endpoint' where id = $1", [c.id]), /cannot change/);
  });

  test('enforcement commands must carry expiry and integrity code', async () => {
    await assert.rejects(() => q("insert into public.remote_commands (endpoint_id, command_type) values ($1, 'kill_process')", [ep]), /check/);
  });

  test('authenticated users cannot write results or history directly', async () => {
    const grants = await q(`select privilege_type from information_schema.role_table_grants
      where grantee = 'authenticated' and table_name in ('enforcement_results', 'remote_command_events')`);
    assert.deepEqual([...new Set(grants.map((g) => g.privilege_type))], ['SELECT']);
  });
});

describe('API: remote enforcement commands end to end (agent and console)', () => {
  let server; let base; let restore; let epA; let epB;
  const users = {};
  const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');
  const call = async (method, path, who = 'admin', body, aal) => {
    const auth = who === 'agentA' ? `Bearer ${TOKEN_A}` : who === 'agentB' ? `Bearer ${TOKEN_B}` : who ? `Bearer ${token(users[who], aal)}` : null;
    const r = await fetch(`${base}${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...(auth ? { authorization: auth } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, body: r.status === 204 ? null : await r.json() };
  };
  const kill = { command_type: 'kill_process', parameters: { pid: '4242', image_path: 'C:\\Users\\x\\tool.exe' }, confirm_target: '4242:C:\\Users\\x\\tool.exe' };

  before(async () => {
    for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) {
      users[role] = (await one('insert into auth.users (email) values ($1) returning id', [`${role}-enf@example.test`])).id;
      await q('update public.profiles set role = $1 where id = $2', [role, users[role]]);
    }
    epA = await createEndpoint(db);
    epB = await createEndpoint(db);
    await q('insert into public.endpoint_secrets (endpoint_id, api_token_hash) values ($1, $2), ($3, $4)', [epA, sha(TOKEN_A), epB, sha(TOKEN_B)]);
    const client = postgrestOverDb(db);
    const original = { auth: supabase.auth, from: supabase.from, rpc: supabase.rpc };
    supabase.from = client.from;
    supabase.rpc = client.rpc;
    supabase.auth = {
      getUser: async (t) => {
        const p = jwt.decode(t);
        return p?.sub ? { data: { user: { id: p.sub, email: `${p.sub}@example.test` } }, error: null } : { data: {}, error: { message: 'bad' } };
      },
    };
    restore = () => Object.assign(supabase, original);
    const app = express();
    app.use(express.json());
    app.use('/api/agents', require('../src/routes/agents').router);
    app.use('/api', require('../src/routes/endpoints'));
    app.use('/api', require('../src/routes/enforcement'));
    await new Promise((r) => { server = app.listen(0, '127.0.0.1', r); });
    base = `http://127.0.0.1:${server.address().port}/api`;
  });
  after(() => {
    restore();
    server.close();
  });

  test('authorization: admin with MFA only; auditor, read-only and aal1 are refused', async () => {
    assert.equal((await call('POST', `/endpoints/${epA}/commands`, 'auditor', kill)).status, 403);
    assert.equal((await call('POST', `/endpoints/${epA}/commands`, 'read_only', kill)).status, 403);
    assert.equal((await call('POST', `/endpoints/${epA}/commands`, 'admin', kill, 'aal1')).status, 403);
    assert.equal((await call('POST', `/endpoints/${epA}/commands`, null, kill)).status, 401);
  });

  test('destructive commands need the target repeated', async () => {
    const r = await call('POST', `/endpoints/${epA}/commands`, 'admin', { ...kill, confirm_target: '4242' });
    assert.equal(r.status, 428);
  });

  test('full lifecycle: created with expiry + integrity, delivered, acknowledged, executed, structured completion', async () => {
    const created = await call('POST', `/endpoints/${epA}/commands`, 'admin', { ...kill, reason: 'malware triage' });
    assert.equal(created.status, 201);
    const c = created.body;
    assert.equal(c.status, 'pending');
    assert.ok(c.expires_at);
    assert.equal(c.requested_role, 'admin');
    // The integrity code verifies with the endpoint's own token hash.
    assert.equal(c.integrity_mac, commandMac(c, sha(TOKEN_A)));
    assert.notEqual(c.integrity_mac, commandMac(c, sha(TOKEN_B)));

    // Only endpoint A receives it.
    assert.ok((await call('GET', '/agents/commands', 'agentA')).body.commands.some((x) => x.id === c.id));
    assert.ok(!(await call('GET', '/agents/commands', 'agentB')).body.commands.some((x) => x.id === c.id));
    // Endpoint B cannot report on it.
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentB', { status: 'acknowledged' })).status, 404);

    for (const s of ['acknowledged', 'accepted', 'executing']) {
      assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: s })).status, 200, s);
    }
    // Acknowledged is not success.
    assert.equal((await one('select status from public.remote_commands where id = $1', [c.id])).status, 'executing');

    const er = result({
      origin: 'remote_command', source_module: 'remote_command', action: 'kill_process', target_type: 'process', target_id: '4242',
      result_code: 'terminated', remote_command_id: c.id, decision_id: null, policy_version: null, policy_content_hash: null,
      adapter_name: 'process-termination', metadata: { process_name: 'tool.exe' },
    });
    const done = await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'completed', result: 'terminated', enforcement_result: er });
    assert.equal(done.status, 200);
    assert.equal(done.body.enforcement_result_id, er.result_id);
    assert.equal(done.body.result_code, 'terminated');
    // Repeating the final report changes nothing; contradicting it is refused.
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'completed', enforcement_result: er })).status, 200);
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'failed' })).status, 409);

    const events = await q('select event, actor_id from public.remote_command_events where command_id = $1 order by id', [c.id]);
    assert.deepEqual(events.map((e) => e.event), ['created', 'acknowledged', 'accepted', 'executing', 'completed']);
    assert.equal(events[0].actor_id, users.admin);

    // Console: the result, its command and history; auditors may read, read-only may not.
    const detail = await call('GET', `/enforcement/results/${er.result_id}`, 'auditor');
    assert.equal(detail.status, 200);
    assert.equal(detail.body.command.id, c.id);
    assert.equal(detail.body.command.integrity_mac, undefined);
    assert.equal(detail.body.history.length, 5);
    assert.equal((await call('GET', `/enforcement/results/${er.result_id}`, 'read_only')).status, 403);
  });

  test('a structured result of another command is refused; a result must come with a final status', async () => {
    const c = (await call('POST', `/endpoints/${epA}/commands`, 'admin', { command_type: 'notify_user', parameters: { title: 'Hi', message: 'Msg' } })).body;
    await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'acknowledged' });
    const er = result({ origin: 'remote_command', remote_command_id: crypto.randomUUID(), decision_id: null, policy_version: null, policy_content_hash: null });
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'failed', enforcement_result: er })).status, 400);
    const own = { ...er, remote_command_id: c.id };
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'executing', enforcement_result: own })).status, 400);
  });

  test('idempotency: the same key returns the same command; a different command under it is refused', async () => {
    const body = { command_type: 'notify_user', parameters: { title: 'Policy', message: 'Hello' }, idempotency_key: 'notify-1' };
    const a = await call('POST', `/endpoints/${epA}/commands`, 'admin', body);
    const b = await call('POST', `/endpoints/${epA}/commands`, 'admin', body);
    assert.equal(a.status, 201);
    assert.equal(b.status, 200);
    assert.equal(a.body.id, b.body.id);
    const c = await call('POST', `/endpoints/${epA}/commands`, 'admin', { ...body, parameters: { title: 'Other', message: 'x' } });
    assert.equal(c.status, 409);
  });

  test('expired commands are never delivered and are marked expired', async () => {
    const c = (await call('POST', `/endpoints/${epA}/commands`, 'admin', { command_type: 'notify_user', parameters: { title: 'Old', message: 'x' } })).body;
    // Simulate time passing: rewrite the expiry directly is refused by the guard, so insert an already-expired row.
    const old = { ...c, id: crypto.randomUUID(), expires_at: new Date(Date.now() - 60000).toISOString(), idempotency_key: null };
    old.integrity_mac = commandMac(old, sha(TOKEN_A));
    await q(`insert into public.remote_commands (id, endpoint_id, command_type, requested_by, parameters, expires_at, integrity_mac)
      values ($1, $2, 'notify_user', $3, $4, $5, $6)`, [old.id, epA, users.admin, JSON.stringify(old.parameters), old.expires_at, old.integrity_mac]);
    const delivered = (await call('GET', '/agents/commands', 'agentA')).body.commands.map((x) => x.id);
    assert.ok(!delivered.includes(old.id));
    assert.ok(delivered.includes(c.id));
    assert.equal((await one('select status from public.remote_commands where id = $1', [old.id])).status, 'expired');
  });

  test('cancel: only a pending command, by an admin', async () => {
    const c = (await call('POST', `/endpoints/${epA}/commands`, 'admin', { command_type: 'notify_user', parameters: { title: 'C', message: 'x' } })).body;
    assert.equal((await call('POST', `/endpoints/${epA}/commands/${c.id}/cancel`, 'auditor')).status, 403);
    const r = await call('POST', `/endpoints/${epA}/commands/${c.id}/cancel`, 'admin');
    assert.equal(r.status, 200);
    assert.equal(r.body.status, 'cancelled');
    assert.equal(r.body.cancelled_by, users.admin);
    assert.equal((await call('POST', `/endpoints/${epA}/commands/${c.id}/cancel`, 'admin')).status, 409);
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'acknowledged' })).status, 409);
  });

  test('an endpoint without enrolled credentials cannot be sent enforcement commands', async () => {
    const epC = await createEndpoint(db);
    assert.equal((await call('POST', `/endpoints/${epC}/commands`, 'admin', kill)).status, 409);
  });

  test('the original admin commands are unchanged (no expiry, no integrity code)', async () => {
    const r = await call('POST', `/endpoints/${epA}/commands`, 'admin', { command_type: 'refresh_policy' });
    assert.equal(r.status, 201);
    assert.equal(r.body.expires_at, null);
    assert.equal(r.body.integrity_mac, null);
  });

  test('result ingest: idempotent, endpoint-scoped, validated; console lists and summarises', async () => {
    const r1 = result();
    const r2 = result({ status: 'failed', attempted: true, verified: false, result_code: 'disable_failed', failure_reason: 'CR_ACCESS_DENIED' });
    const first = await call('POST', '/agents/enforcement-results', 'agentA', { results: [r1, r2] });
    assert.equal(first.status, 200);
    assert.equal(first.body.inserted, 2);
    const again = await call('POST', '/agents/enforcement-results', 'agentA', { results: [r1] });
    assert.equal(again.body.inserted, 0);
    const bad = await call('POST', '/agents/enforcement-results', 'agentA', { results: [{ ...result(), verified: true, attempted: false }] });
    assert.equal(bad.status, 400);
    // A result naming endpoint A's command, sent by endpoint B, is refused.
    const cmd = await one("select id from public.remote_commands where endpoint_id = $1 and command_type = 'kill_process' limit 1", [epA]);
    const foreign = result({ origin: 'remote_command', remote_command_id: cmd.id });
    assert.equal((await call('POST', '/agents/enforcement-results', 'agentB', { results: [foreign] })).status, 400);

    const list = await call('GET', `/enforcement/results?endpoint_id=${epA}&status=failed`, 'admin');
    assert.equal(list.status, 200);
    assert.ok(list.body.results.some((x) => x.id === r2.result_id));
    assert.ok(list.body.results.every((x) => x.status === 'failed'));
    const summary = await call('GET', '/enforcement/summary', 'auditor');
    assert.equal(summary.status, 200);
    assert.ok(summary.body.by_status.failed >= 1);
    assert.ok(summary.body.by_status.succeeded >= 1);
    assert.equal((await call('GET', '/enforcement/summary', 'read_only')).status, 403);
    assert.equal((await call('GET', '/enforcement/results?status=bogus', 'admin')).status, 400);
  });

  test('older agents keep working: acknowledged -> completed with free text', async () => {
    const c = (await call('POST', `/endpoints/${epA}/commands`, 'admin', { command_type: 'collect_logs' })).body;
    assert.equal((await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'acknowledged', result: null })).status, 200);
    const done = await call('POST', `/agents/commands/${c.id}/ack`, 'agentA', { status: 'completed', result: 'Logs collected' });
    assert.equal(done.status, 200);
    assert.equal(done.body.status, 'completed');
  });
});
