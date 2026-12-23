// Outbound email DLP (migrations 0074, 0083): config and event contracts, the
// schema, incidents, the agent ingest route, the policy route and the console
// list. PGlite with every real migration applied. Synthetic data only.
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { test, describe, before, after, beforeEach } = require('node:test');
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
const { policyContentHash } = require('../src/lib/policyHash');
const { validateEmailDlpConfig, validateEmailDlpEventItem, toEmailDlpRow, parseEmailDlpQuery } = require('../src/lib/emailDlp');

const SQL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0074_email_dlp.sql'), 'utf8');
const SQL_WEBMAIL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0083_email_dlp_webmail.sql'), 'utf8');
const uuid = () => crypto.randomUUID();
const HASH = 'a'.repeat(64);
const at = (secondsAgo = 60) => new Date(Date.now() - secondsAgo * 1000).toISOString();

function quarantined(over = {}) {
  return {
    event_id: uuid(), occurred_at: at(), decision: 'quarantined', decision_reason: 'untrusted_recipient',
    sender_domain: 'corp.example', recipient_count: 2, recipient_domains: ['corp.example', 'mail.test'],
    untrusted_domains: ['mail.test'], findings: [{ type: 'card_number', count: 2, sample: '************1111' }],
    attachment_count: 1, message_hash: HASH, quarantine_id: '20261222T101500Z-aaaaaaaa.eml', sender_notified: true,
    policy_id: null, ...over,
  };
}
const released = (over = {}) => quarantined({ decision: 'released', decision_reason: 'trusted_recipients', untrusted_domains: [],
  quarantine_id: null, sender_notified: false, ...over });
const blocked = (over = {}) => quarantined({ decision: 'blocked', quarantine_id: null, sender_notified: false, sender_domain: null,
  channel: 'gmail_web', ...over });

describe('config contract', () => {
  test('accepts and normalises a full config', () => {
    const r = validateEmailDlpConfig({ action: 'alert', trusted_domains: ['Partner.Example', '@bank.test', 'partner.example'],
      internal_domains: ['corp.example'], learn_trusted_after: 0, notify_sender: false, detection_types: ['iban', 'iban'],
      min_confidence: 0.5, incident_severity: 'critical' });
    assert.deepEqual(r.value.trusted_domains, ['partner.example', 'bank.test']);
    assert.deepEqual(r.value.detection_types, ['iban']);
    assert.equal(validateEmailDlpConfig(null).value, null);
  });

  test('refuses unknown keys and bad values', () => {
    for (const [cfg, re] of [
      [{ nope: 1 }, /not a known setting/], [{ action: 'delete' }, /quarantine or alert/],
      [{ trusted_domains: ['not a domain'] }, /domain names/], [{ learn_trusted_after: 101 }, /0\.\.100/],
      [{ detection_types: [] }, /non-empty/], [{ detection_types: ['password'] }, /non-empty/],
      [{ min_confidence: 2 }, /0 to 1/], [{ notify_sender: 'yes' }, /true or false/],
    ]) assert.match(validateEmailDlpConfig(cfg).error, re);
  });
});

describe('event contract', () => {
  const ok = (e) => assert.equal(validateEmailDlpEventItem(e, 0), null);
  const bad = (e, re) => assert.match(String(validateEmailDlpEventItem(e, 0)), re);

  test('the three decisions in their own shapes', () => {
    ok(quarantined());
    ok(released());
    ok(quarantined({ decision: 'alerted', quarantine_id: null }));
    ok(blocked());
    ok(released({ channel: 'gmail_web' }));
  });

  test('a block comes only from a webmail check and names an untrusted domain', () => {
    bad(blocked({ channel: undefined }), /only a webmail check can block/);
    bad(blocked({ channel: 'pickup_folder' }), /only a webmail check can block/);
    bad(blocked({ channel: 'outlook' }), /channel must be one of/);
    bad(blocked({ quarantine_id: 'x.eml' }), /quarantine_id is required for, and only for/);
    bad(blocked({ untrusted_domains: [] }), /at least one/);
    assert.equal(toEmailDlpRow('ep', blocked()).channel, 'gmail_web');
    assert.equal(toEmailDlpRow('ep', quarantined()).channel, 'pickup_folder');
  });

  test('only a webmail check may name a user, and only consistently', () => {
    const user = { user_attribution: 'process_token', user_name: 'CORP\\alice', user_sid: 'S-1-5-21-1-2-3-1001', windows_session_id: 2 };
    ok(blocked(user));
    ok(blocked({ user_attribution: 'unresolved' }));
    bad(quarantined(user), /only a webmail check names a user/);
    bad(blocked({ user_name: 'CORP\\alice' }), /need user_attribution/);
    bad(blocked({ ...user, user_sid: 'S-1-5-18' }), /not a person|Windows SID/);
    const row = toEmailDlpRow('ep', blocked(user));
    assert.deepEqual([row.user_attribution, row.user_name, row.user_sid, row.windows_session_id], Object.values(user));
    assert.equal(toEmailDlpRow('ep', quarantined()).user_attribution, null);
  });

  test('refuses content-bearing fields and inconsistent decisions', () => {
    bad({ ...quarantined(), subject: 'hello' }, /subject is not an accepted field/);
    bad({ ...quarantined(), recipients: ['bob@mail.test'] }, /recipients is not an accepted field/);
    bad(quarantined({ findings: [{ type: 'card_number', count: 1, value: '4111111111111111' }] }), /value is not an accepted field/);
    bad(quarantined({ quarantine_id: null }), /quarantine_id is required/);
    bad(released({ untrusted_domains: ['mail.test'] }), /release names no untrusted domain/);
    bad(quarantined({ untrusted_domains: [] }), /at least one/);
    bad(quarantined({ untrusted_domains: ['other.test'] }), /must be recipient domains/);
    bad(quarantined({ decision_reason: 'trusted_recipients' }), /untrusted_recipient/);
    bad(quarantined({ findings: [{ type: 'iban', count: 1 }, { type: 'iban', count: 1 }] }), /distinct/);
    bad(quarantined({ message_hash: 'xyz' }), /SHA-256/);
    bad(quarantined({ occurred_at: new Date(Date.now() + 3600000).toISOString() }), /future/);
  });

  test('a row sums and lists the findings', () => {
    const row = toEmailDlpRow('ep', quarantined({ findings: [{ type: 'card_number', count: 2 }, { type: 'iban', count: 3, sample: 'GB**' }] }));
    assert.deepEqual(row.detection_types, ['card_number', 'iban']);
    assert.equal(row.finding_count, 5);
    assert.deepEqual(row.findings[0], { type: 'card_number', count: 2 });
  });

  test('console query', () => {
    assert.equal(parseEmailDlpQuery({ decision: 'x' }).error.includes('decision'), true);
    assert.equal(parseEmailDlpQuery({ channel: 'x' }).error.includes('channel'), true);
    assert.equal(parseEmailDlpQuery({ decision: 'blocked', channel: 'gmail_web' }).value.channel, 'gmail_web');
    assert.equal(parseEmailDlpQuery({ domain: 'Mail.Test' }).value.domain, 'mail.test');
  });
});

describe('manager', () => {
  let db; let server; let base; let token; let endpointId; let adminJwt; let readOnlyJwt;
  const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
  const q = async (sql, p) => (await db.query(sql, p)).rows;
  const call = async (method, route, body, bearer) => {
    const res = await fetch(`${base}${route}`, { method, headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json().catch(() => null) };
  };
  const send = (events) => call('POST', '/api/agents/email-dlp-events', { events }, token);

  before(async () => {
    ({ db } = await createMigratedDb());
    const ids = {};
    for (const role of ['admin', 'read_only']) {
      ids[role] = (await q('insert into auth.users (email) values ($1) returning id', [`${role}@example.test`]))[0].id;
      await q('insert into public.profiles (id, email, role) values ($1, $2, $3) on conflict (id) do update set role = $3', [ids[role], `${role}@example.test`, role]);
    }
    adminJwt = jwt.sign({ sub: ids.admin, aal: 'aal2' }, 'test');
    readOnlyJwt = jwt.sign({ sub: ids.read_only, aal: 'aal1' }, 'test');
    const client = postgrestOverDb(db);
    supabase.from = client.from;
    supabase.rpc = makeRpcClient(db).rpc;
    supabase.auth.getUser = async (t) => ({ data: { user: { id: jwt.decode(t).sub, email: 'x@example.test' } }, error: null });
    const app = express();
    app.use(express.json({ limit: '2mb' }));
    app.use('/api/agents', require('../src/routes/agents').router);
    for (const r of ['policies', 'emailDlpEvents']) app.use('/api', require(`../src/routes/${r}`)); // eslint-disable-line global-require
    server = app.listen(0);
    base = `http://127.0.0.1:${server.address().port}`;
    await q("insert into public.enrollment_codes (code) values ('EMAILDLP')");
    ({ endpoint_id: endpointId, token } = (await call('POST', '/api/agents/register',
      { hostname: 'WS-MAIL', os_version: 'Windows 10', agent_version: '1.0.0', device_guid: uuid(), enrollment_code: 'EMAILDLP' })).body);
    assert.ok(token);
  });
  after(async () => {
    Object.assign(supabase, { from: original.from, rpc: original.rpc });
    supabase.auth.getUser = original.getUser;
    server?.closeAllConnections();
    server?.close();
    await db?.close();
  });
  beforeEach(async () => {
    await q('delete from public.email_dlp_events');
    await q("delete from public.incidents where source = 'email_dlp'");
  });

  test('the migrations can be applied again', async () => {
    await db.exec(SQL);
    await db.exec(SQL_WEBMAIL);
  });

  test('a Gmail block raises a blocked incident and a critical alert', async () => {
    const r = await send([blocked()]);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const [row] = await q("select i.action_taken, i.summary, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id where i.source = 'email_dlp'");
    assert.equal(row.action_taken, 'blocked');
    assert.equal(row.severity, 'critical');
    assert.equal(row.summary, 'Gmail message with card number (2 findings) to untrusted domain mail.test blocked before sending');
    const [ev] = await q('select decision, channel, incident_id from public.email_dlp_events');
    assert.deepEqual([ev.decision, ev.channel, ev.incident_id !== null], ['blocked', 'gmail_web', true]);
  });

  test('older agents (no channel) are stored as the pickup folder; the database refuses an inconsistent block', async () => {
    await send([quarantined()]);
    assert.equal((await q('select channel from public.email_dlp_events'))[0].channel, 'pickup_folder');
    const row = toEmailDlpRow(endpointId, blocked());
    const insert = (over) => q(`insert into public.email_dlp_events (event_id, endpoint_id, occurred_at, decision, decision_reason, recipient_count,
      recipient_domains, untrusted_domains, detection_types, finding_count, findings, message_hash, quarantine_id, channel)
      values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, Object.values({ ...{ a: row.event_id, b: row.endpoint_id, c: row.occurred_at,
      d: row.decision, e: row.decision_reason, f: row.recipient_count, g: row.recipient_domains, h: row.untrusted_domains, i: row.detection_types,
      j: row.finding_count, k: JSON.stringify(row.findings), l: row.message_hash, m: row.quarantine_id, n: row.channel }, ...over }));
    await assert.rejects(() => insert({ a: uuid(), m: 'x.eml' }));
    await assert.rejects(() => insert({ a: uuid(), h: [] }));
    await assert.rejects(() => insert({ a: uuid(), n: 'outlook' }));
  });

  test('a quarantine raises a blocked incident and a critical alert; a trusted release raises nothing', async () => {
    const r = await send([quarantined(), released()]);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const incidents = await q("select i.action_taken, i.summary, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id where i.source = 'email_dlp'");
    assert.equal(incidents.length, 1);
    assert.equal(incidents[0].action_taken, 'blocked');
    assert.equal(incidents[0].severity, 'critical');
    assert.equal(incidents[0].summary, 'Outbound email with card number (2 findings) to untrusted domain mail.test quarantined');
    const rows = await q('select decision, incident_id from public.email_dlp_events order by decision');
    assert.deepEqual(rows.map((x) => [x.decision, x.incident_id !== null]), [['quarantined', true], ['released', false]]);
  });

  test('an alert-only decision is logged at the policy severity', async () => {
    const policy = (await call('POST', '/api/policies', { name: 'Email DLP', type: 'email_dlp', enabled: true, target_type: 'all',
      email_dlp_config: { action: 'alert', incident_severity: 'info' } }, adminJwt)).body;
    assert.ok(policy.id, JSON.stringify(policy));
    await send([quarantined({ decision: 'alerted', quarantine_id: null, policy_id: policy.id })]);
    const [row] = await q("select i.action_taken, i.policy_id, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id where i.source = 'email_dlp'");
    assert.deepEqual([row.action_taken, row.policy_id, row.severity], ['logged', policy.id, 'info']);
    await call('DELETE', `/api/policies/${policy.id}`, undefined, adminJwt);
  });

  test('a re-sent event is stored once', async () => {
    const e = quarantined();
    await send([e]);
    await send([e]);
    assert.equal((await q('select count(*)::int as n from public.email_dlp_events'))[0].n, 1);
  });

  test('the database refuses what the route would', async () => {
    const reject = async (over) => {
      const row = { ...toEmailDlpRow(endpointId, quarantined()), ...over };
      await assert.rejects(() => q(`insert into public.email_dlp_events (event_id, endpoint_id, occurred_at, decision, decision_reason, recipient_count,
        recipient_domains, untrusted_domains, detection_types, finding_count, findings, message_hash, quarantine_id)
        values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, [row.event_id, row.endpoint_id, row.occurred_at, row.decision, row.decision_reason,
        row.recipient_count, row.recipient_domains, row.untrusted_domains, row.detection_types, row.finding_count, JSON.stringify(row.findings),
        row.message_hash, row.quarantine_id]));
    };
    await reject({ quarantine_id: null });
    await reject({ decision: 'released', decision_reason: 'trusted_recipients' }); // released with an untrusted domain
    await reject({ detection_types: ['password'] });
  });

  test('policy config is validated by the route and the database, and stays out of other types', async () => {
    assert.equal((await call('POST', '/api/policies', { name: 'x', type: 'email_dlp', enabled: true, target_type: 'all',
      email_dlp_config: { action: 'delete' } }, adminJwt)).status, 400);
    assert.equal((await call('POST', '/api/policies', { name: 'x', type: 'monitor_network', enabled: true, target_type: 'all',
      email_dlp_config: {} }, adminJwt)).status, 400);
    await assert.rejects(() => q(`insert into public.policies (name, type, target_type, email_dlp_config)
      values ('x', 'email_dlp', 'all', '{"learn_trusted_after": -1}')`));
    await assert.rejects(() => q(`insert into public.policies (name, type, target_type, email_dlp_config)
      values ('x', 'monitor_network', 'all', '{}')`));
  });

  test('the content hash includes email_dlp_config only when set, matching the server', async () => {
    const [p] = await q(`insert into public.policies (name, type, target_type, email_dlp_config)
      values ('h', 'email_dlp', 'all', '{"action":"alert","trusted_domains":["partner.example"]}') returning *`);
    assert.equal(p.content_hash, policyContentHash(p));
    assert.ok((await q('select public.policy_content(p) as c from public.policies p where id = $1', [p.id]))[0].c.email_dlp_config);
    const [plain] = await q("insert into public.policies (name, type, target_type) values ('n', 'block_usb_storage', 'all') returning *");
    assert.equal((await q('select public.policy_content(p) ? $2 as has from public.policies p where id = $1', [plain.id, 'email_dlp_config']))[0].has, false);
    await q('delete from public.policies where id = any($1)', [[p.id, plain.id]]);
  });

  test('agents receive email_dlp_config with their policies', async () => {
    const [p] = await q(`insert into public.policies (name, type, target_type, email_dlp_config)
      values ('to agent', 'email_dlp', 'all', '{"notify_sender":false}') returning id`);
    const { body } = await call('GET', '/api/agents/policy', undefined, token);
    const item = body.policies.find((x) => x.id === p.id);
    assert.deepEqual(item.email_dlp_config, { notify_sender: false });
    await q('delete from public.policies where id = $1', [p.id]);
  });

  test('console list: filters and role gate', async () => {
    await send([quarantined(), released({ recipient_domains: ['partner.example'], findings: [{ type: 'iban', count: 1 }] })]);
    const list = async (query) => (await call('GET', `/api/email-dlp-events?${query}`, undefined, adminJwt)).body.data;
    assert.equal((await list('')).length, 2);
    assert.deepEqual((await list('decision=quarantined')).map((e) => e.decision), ['quarantined']);
    assert.deepEqual((await list('detection_type=iban')).map((e) => e.decision), ['released']);
    assert.deepEqual((await list('domain=mail.test')).map((e) => e.decision), ['quarantined']);
    assert.equal((await call('GET', '/api/email-dlp-events?decision=x', undefined, adminJwt)).status, 400);
    await send([blocked()]);
    assert.deepEqual((await list('channel=gmail_web')).map((e) => e.decision), ['blocked']);
    assert.deepEqual((await list('channel=pickup_folder')).map((e) => e.decision).sort(), ['quarantined', 'released']);
    assert.equal((await call('GET', '/api/email-dlp-events', undefined, readOnlyJwt)).status, 403);
  });

  test('the agent route refuses bad batches and unknown agents', async () => {
    assert.equal((await send([{ ...quarantined(), body: 'secret' }])).status, 400);
    assert.equal((await call('POST', '/api/agents/email-dlp-events', { events: [quarantined()] })).status, 401);
  });
});
