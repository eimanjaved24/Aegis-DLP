// Alert Triage Assistant end to end: the real schema (PGlite), the real route
// and middleware, and the real Anthropic SDK talking to a local server that
// plays the API. Nothing is sent to Anthropic; the quality of real AI answers
// is not tested here. SYNTHETIC data only.
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const express = require('express');
const jwt = require('jsonwebtoken');
const { default: Anthropic } = require('@anthropic-ai/sdk');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { supabase } = require('../src/lib/supabaseClient');
const { createTriageRouter } = require('../src/routes/triage');
const { createTriageAi } = require('../src/lib/triage/ai');
const { createAliases } = require('../src/lib/triage/aliases');
const { rank } = require('../src/lib/triage/priority');
const { choose } = require('../src/lib/triage/builtIn');

const HOUR = 3600000;
const ago = (hours) => new Date(Date.now() - hours * HOUR).toISOString();
// None of this may reach the AI service.
const PRIVATE = ['alice', 'FIN-PC', 'Finance laptop', 'HR-PC', 'boss@corp.example', 'Payroll lock', 'salaries', 'secret note', 'ACME'];

let db; let server; let base; let aiServer; let requests; let script; let logs; let fail = null;
const ids = {}; const inc = {}; const emails = { admin: 'boss@corp.example', super_admin: 'root@corp.example', auditor: 'aud@corp.example', read_only: 'ro@corp.example' };
const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
const q = async (sql, p) => (await db.query(sql, p)).rows;
const logger = { log: (m) => logs.push(m), error: (...m) => logs.push(m.join(' ')) };
const call = async (method, path, body, role = 'admin', aal = 'aal2') => {
  const r = await fetch(`${base}/triage/${path}`, { method, body: body && JSON.stringify(body),
    headers: { 'content-type': 'application/json', ...(role && { authorization: `Bearer ${jwt.sign({ sub: ids[role], aal }, 'x')}` }) } });
  return { status: r.status, body: await r.json() };
};
const ask = async (question, o = {}) => { const r = await call('POST', 'ask', { question, use_ai: false, ...o }); assert.equal(r.status, 200, JSON.stringify(r.body)); return r.body; };
const all = (a) => [a.title, ...a.lines].join('\n');

const msg = (content, stop = 'end_turn', o = {}) => ({ status: 200, body: { id: 'msg_1', type: 'message', role: 'assistant', model: 'claude-opus-5-6', content, stop_reason: stop, stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 }, ...o } });
const say = (text) => msg([{ type: 'text', text }]);
const use = (name, input, id = 'toolu_1') => msg([{ type: 'thinking', thinking: '', signature: 'sig' }, { type: 'tool_use', id, name, input }], 'tool_use');
const results = (n) => requests[n].body.messages.at(-1).content;

async function incident(key, device, source, o = {}) {
  const at = o.at || ago(2);
  const [{ id }] = await q(`insert into public.incidents (endpoint_id, source, summary, action_taken, status, created_at, file_path) values ($1,$2,$3,$4,$5,$6,$7) returning id`,
    [device, source, o.summary || `${source} by ACME\\alice: salaries.xlsx`, o.action || 'logged', o.status || 'open', at, 'C:\\d\\salaries.xlsx']);
  if (o.alert) await q(`insert into public.alerts (incident_id, type, message, severity, created_at) values ($1,'incident_created',$2,$3,$4)`, [id, 'New incident: salaries.xlsx', o.alert, at]);
  if (key) inc[key] = id;
  return id;
}

before(async () => {
  ({ db } = await createMigratedDb());
  for (const role of Object.keys(emails)) {
    const [{ id }] = await q('insert into auth.users (email) values ($1) returning id', [emails[role]]); // eslint-disable-line no-await-in-loop
    await q('insert into public.profiles (id, email, role) values ($1,$2,$3) on conflict (id) do update set role = excluded.role', [id, emails[role], role]); // eslint-disable-line no-await-in-loop
    ids[role] = id;
  }
  ids.fin = await createEndpoint(db); ids.hr = await createEndpoint(db);
  await q("update public.endpoints set hostname='FIN-PC', display_name='Finance laptop', logged_in_user='ACME\\alice', status='online', last_seen_at=now() where id=$1", [ids.fin]);
  await q("update public.endpoints set hostname='HR-PC', display_name=null, logged_in_user=null where id=$1", [ids.hr]);
  await q("insert into public.endpoint_asset_context (endpoint_id, criticality) values ($1,'critical')", [ids.fin]);
  await q("insert into public.policies (name, type, enabled, target_type) values ('Payroll lock','block_usb_devices',true,'all')");
  await incident('usb', ids.fin, 'usb', { alert: 'critical' });
  await incident(null, ids.fin, 'usb', { alert: 'info' }); await incident(null, ids.fin, 'usb', { alert: 'info' });
  await incident('print', ids.hr, 'printing', { action: 'blocked', alert: 'info', at: ago(60) });
  await incident('bt', ids.hr, 'bluetooth', { alert: 'warning', status: 'investigating', at: ago(30) });
  for (let i = 0; i < 4; i += 1) await incident(null, ids.hr, 'printing', { status: 'false_positive', at: ago(80 + i) }); // eslint-disable-line no-await-in-loop
  const audit = (action, type, target, before_, after_, h) => q('insert into public.audit_logs (actor_id, actor_email, action, target_type, target_id, old_value, new_value, created_at) values ($1,$2,$3,$4,$5,$6,$7,$8)',
    [ids.admin, emails.admin, action, type, target, before_ && JSON.stringify(before_), after_ && JSON.stringify(after_), ago(h)]);
  await audit('policy.update', 'policy', crypto.randomUUID(), { name: 'Payroll lock', enabled: true, config: { a: 1 } }, { name: 'Payroll lock', enabled: false, config: { a: 2 } }, 5);
  await audit('incident.update', 'incident', inc.bt, { id: inc.bt, status: 'open', resolution_note: null }, { id: inc.bt, status: 'investigating', resolution_note: 'secret note' }, 4);
  await audit('group.rename', 'group', crypto.randomUUID(), { name: 'Old $& ACME' }, { name: 'New ACME' }, 3);
  await audit('policy.delete', 'policy', crypto.randomUUID(), { name: 'Payroll lock' }, null, 24 * 20);

  const pg = postgrestOverDb(db);
  supabase.auth.getUser = async (t) => { const { sub } = jwt.decode(t); return { data: { user: { id: sub, email: 'x@example.test' } }, error: null }; };
  const broken = () => { const c = new Proxy({}, { get: (_t, k) => (k === 'then' ? (ok) => ok({ data: null, error: { message: 'internal table detail' } }) : () => c) }); return c; };
  supabase.from = (t) => (t === fail ? broken() : pg.from(t));

  aiServer = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => { raw += d; });
    req.on('end', () => {
      requests.push({ headers: req.headers, body: JSON.parse(raw) });
      const next = script.shift(); if (!next) return; // never answers
      res.writeHead(next.status, { 'content-type': 'application/json' }); res.end(JSON.stringify(next.body));
    });
  });
  await new Promise((r) => { aiServer.listen(0, '127.0.0.1', r); });
  const client = new Anthropic({ apiKey: 'sk-test', baseURL: `http://127.0.0.1:${aiServer.address().port}`, maxRetries: 0 });
  logs = [];
  const app = express(); app.use(express.json());
  app.use('/api', createTriageRouter({ db: supabase, directory: { lookupUser: async () => ({ status: 'not_configured' }) }, logger, questionsPerTenMinutes: 500,
    ai: createTriageAi({ env: { TRIAGE_AI_ENABLED: 'true' }, client, logger, deadlineMs: 1500 }) }));
  app.use('/off', createTriageRouter({ db: supabase, directory: {}, logger, ai: createTriageAi({ env: {} }), questionsPerTenMinutes: 2 }));
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}/api`;
});
after(async () => {
  supabase.from = original.from; supabase.rpc = original.rpc; supabase.auth.getUser = original.getUser;
  for (const s of [server, aiServer]) { s.closeAllConnections(); s.close(); }
  await db.close();
});
beforeEach(() => { requests = []; script = []; logs = []; fail = null; });

describe('access and input', () => {
  test('admins with a second factor only', async () => {
    for (const [m, p, b] of [['GET', 'queue'], ['GET', `incidents/${inc.usb}`], ['POST', 'ask', { question: 'overview', use_ai: false }]]) {
      /* eslint-disable no-await-in-loop */
      assert.equal((await call(m, p, b, null)).status, 401);
      assert.equal((await call(m, p, b, 'read_only')).status, 403);
      assert.equal((await call(m, p, b, 'auditor')).status, 403);
      assert.equal((await call(m, p, b, 'admin', 'aal1')).status, 403);
      assert.equal((await call(m, p, b, 'super_admin')).status, 200);
      /* eslint-enable no-await-in-loop */
    }
  });
  test('bad input', async () => {
    for (const b of [{}, { question: ' ' }, { question: 5 }, { question: 'x'.repeat(1001) }, { question: 'a', conversation_id: 'x' }, { question: 'a', incident_id: 7 }, { question: 'a', use_ai: 'yes' }]) {
      assert.equal((await call('POST', 'ask', b)).status, 400, JSON.stringify(b).slice(0, 60)); // eslint-disable-line no-await-in-loop
    }
    assert.equal((await call('GET', 'incidents/nope')).status, 400);
    assert.equal((await call('GET', `incidents/${crypto.randomUUID()}`)).status, 404);
    assert.equal((await call('POST', 'ask', { question: 'Explain', incident_id: crypto.randomUUID(), use_ai: false })).status, 404);
  });
  test('questions are limited per user', async () => {
    const at = base; base = base.replace('/api', '/off');
    try {
      const s = []; for (let i = 0; i < 3; i += 1) s.push((await call('POST', 'ask', { question: 'overview' })).status); // eslint-disable-line no-await-in-loop
      assert.deepEqual(s, [200, 200, 429]);
    } finally { base = at; }
  });
});

describe('order of the queue', () => {
  const now = Date.now();
  const I = (id, o = {}) => ({ id, endpoint_id: 'd1', source: 'usb', action_taken: 'logged', status: 'open', created_at: new Date(now - 48 * HOUR).toISOString(), ...o });
  test('severity, action, device and repetition raise it; reasons say why', () => {
    const [a, b] = rank({ now, incidents: [I('a', { action_taken: 'blocked', endpoint_id: 'd2' }), I('b'), I('c'), I('d')], alerts: [{ incident_id: 'b', severity: 'critical' }, { incident_id: 'a', severity: 'info' }],
      assets: [{ endpoint_id: 'd1', criticality: 'critical' }] });
    assert.equal(a.incident.id, 'b'); assert.equal(a.similar, 2); assert.equal(a.band, 'first'); assert.equal(a.score, 85);
    assert.deepEqual(a.reasons, ['its alert is marked critical', 'the action was not blocked', 'the device is marked critical importance', '3 open incidents of this kind on this device']);
    assert.equal(b.band, 'later'); assert.equal(b.score, 5);
  });
  test('earlier false positives and an owner lower it', () => {
    const base_ = rank({ now, incidents: [I('a')] })[0].score;
    const closed = Array.from({ length: 5 }, () => ({ endpoint_id: 'd1', source: 'usb', status: 'false_positive' }));
    const x = rank({ now, incidents: [I('a')], closed })[0];
    assert.equal(x.score, base_ - 15); assert.match(x.reasons.at(-1), /5 of the last 5 like this were false positives/);
    assert.ok(rank({ now, incidents: [I('a', { status: 'investigating' })] })[0].score < base_);
  });
  test('correlated incidents use their own severity and are never merged', () => {
    const r = rank({ now, incidents: [I('a', { source: 'correlation' }), I('b', { source: 'correlation' })], links: [{ incident_id: 'a', severity: 'high' }, { incident_id: 'b', severity: 'low' }] });
    assert.deepEqual(r.map((x) => [x.incident.id, x.score, x.similar]), [['a', 45, 0], ['b', 10, 0]]);
    assert.equal(rank({ now, incidents: [I('a', { source: 'correlation' })], links: [{ incident_id: 'a', severity: 'critical' }] })[0].band, 'first');
    assert.deepEqual(rank({ incidents: [] }), []);
  });
  test('the page gets it with real names', async () => {
    const { body } = await call('GET', 'queue');
    assert.equal(body.total, 5); assert.equal(body.ai_available, true); assert.deepEqual(body.notes, []);
    assert.equal(body.items[0].id, inc.usb); assert.equal(body.items[0].device, 'Finance laptop'); assert.equal(body.items[0].band, 'first');
    assert.match(body.items.find((x) => x.source === 'printing').reasons.join(), /4 of the last 4 like this were false positives/);
  });
  test('a missing extra is named, a missing list is an error without details', async () => {
    fail = 'endpoint_asset_context';
    const r = await call('GET', 'queue'); assert.equal(r.status, 200); assert.match(r.body.notes.join(), /importance of the devices/);
    fail = 'incidents';
    const e = await call('GET', 'queue'); assert.equal(e.status, 500); assert.doesNotMatch(JSON.stringify(e.body), /table detail/);
  });
});

describe('built-in answers', () => {
  test('what first, then a follow-up about the first one', async () => {
    const a = await ask('What should I look at first?');
    assert.equal(a.mode, 'built_in'); assert.match(a.lines[0], /^INC-1: USB on Finance laptop\. Look at first/); assert.equal(a.incidents[0].id, inc.usb);
    const b = await ask('why?', { conversation_id: a.conversation_id });
    assert.equal(b.conversation_id, a.conversation_id); assert.match(b.title, /^INC-1:/); assert.ok(b.lines.some((l) => l.startsWith('To check:'))); assert.match(b.lines[0], /^USB on Finance laptop/);
    assert.ok(b.more.length > 0 && b.more.every((l) => !b.lines.includes(l)));
    assert.match((await ask('explain the first one', { conversation_id: a.conversation_id })).title, /^INC-1:/);
    const c = await ask('Explain INC-2', { conversation_id: a.conversation_id }); assert.equal(c.incidents[0].id, a.incidents[1].id);
  });
  test('an incident picked on the page, with its audit history', async () => {
    const a = await ask('Explain this incident', { incident_id: inc.bt });
    assert.equal(a.incidents[0].id, inc.bt); assert.match(all(a), /boss@corp\.example updated INC-1 \(status from open to investigating; resolution note from empty to "secret note"\)/);
    assert.equal(a.incidents[0].status, 'investigating');
  });
  test('the audit log: who changed what, with area, person and period', async () => {
    const a = await ask('Who changed a policy this week?');
    assert.equal(a.title, '1 audit log entry about policy changes in the last 7 days');
    assert.match(a.lines[0], /boss@corp\.example changed policy Payroll lock \(enabled from true to false; config changed\)/);
    assert.match(all(await ask('who deleted a policy in the last month')), /deleted policy Payroll lock/);
    assert.match(all(await ask('what did boss change today')), /^3 audit log entries by boss@corp\.example in the last 24 hours/);
    assert.match(all(await ask('group changes')), /renamed group "New ACME" \(name from "Old \$& ACME" to "New ACME"\)/);
    assert.match(all(await ask('what did root change')), /^No audit log entries by root@corp\.example/);
  });
  test('devices, people, alerts, lists and counts', async () => {
    assert.match(all(await ask('tell me about fin-pc')), /About Finance laptop\nFinance laptop is online.*\nIt is marked critical importance\.\nSigned in at the last contact: ACME\\alice/);
    const p = all(await ask('what about Alice?')); assert.match(p, /About ACME\\alice/); assert.match(p, /not proof that this person caused them/);
    assert.match(all(await ask('Which critical alerts are not acknowledged?')), /^1 unacknowledged critical alert in the last 7 days\n.*salaries\.xlsx \(INC-1\)/);
    assert.match(all(await ask('usb incidents on Finance laptop')), /^3 USB incidents in the last 7 days on Finance laptop/);
    assert.match(all(await ask('false positives of the last 4 days')), /^4 false positive incidents/);
    assert.match(all(await ask('Give me an overview')), /5 incidents are open or under investigation: 3 USB, .*printing.*\n.*\n4 alerts|5 alerts/);
    assert.match(all(await ask('webcam incidents today')), /^No webcam incidents in the last 24 hours$/);
  });
  test('says so when it does not understand or does not know the label', async () => {
    const a = await ask('sing a song'); assert.match(a.title, /did not understand/); assert.ok(a.suggestions.length > 3);
    assert.match((await ask('explain INC-99')).title, /INC-99 is not an incident in this conversation/);
  });
  test('an unknown or foreign conversation starts a new one and shares nothing', async () => {
    const a = await ask('What should I look at first?');
    const r = await call('POST', 'ask', { question: 'Explain INC-1', use_ai: false, conversation_id: a.conversation_id }, 'super_admin');
    assert.equal(r.body.restarted, true); assert.notEqual(r.body.conversation_id, a.conversation_id); assert.match(r.body.title, /not an incident in this conversation/);
  });
  test('nothing is written and nothing is sent to the AI service', async () => {
    const count = () => q('select (select count(*) from incidents) i, (select count(*) from alerts) a, (select count(*) from audit_logs) l, (select max(updated_at) from incidents) u');
    const x = await count(); await ask('What should I look at first?'); await ask('Explain', { incident_id: inc.usb });
    assert.deepEqual(await count(), x); assert.equal(requests.length, 0);
  });
});

describe('AI answers', () => {
  test('looks things up, gets masked records only, and the answer shows real names', async () => {
    script = [use('triage_queue', { limit: 3 }), use('explain_incident', { incident: 'INC-1' }, 'toolu_2'), say('INC-1 comes first. USER-1 was signed in on DEVICE-1.')];
    const a = await ask('Is alice on FIN-PC a problem? See C:\\x\\salaries.xlsx or mail zed@evil.example', { use_ai: true });
    assert.equal(a.mode, 'ai'); assert.equal(a.text, 'INC-1 comes first. ACME\\alice was signed in on Finance laptop.');
    assert.equal(a.incidents[0].id, inc.usb); assert.equal(a.looked_at.length, 2); assert.equal(a.model, 'claude-opus-5-6');
    assert.equal(requests.length, 3);
    for (const p of [...PRIVATE, 'evil.example']) assert.ok(!JSON.stringify(requests.map((r) => r.body)).toLowerCase().includes(p.toLowerCase()), p);
    assert.equal(requests[0].body.messages[0].content, 'Is USER-1 on DEVICE-1 a problem? See [path] or mail [email]');
    assert.equal(requests[0].body.fallbacks, 'default'); assert.match(requests[0].headers['anthropic-beta'], /server-side-fallback-2026-07-01/);
    assert.match(results(1)[0].content, /INC-1: USB on DEVICE-1\. Look at first/); assert.match(results(2)[0].content, /To check:/);
  });
  test('every lookup keeps private text back', async () => {
    script = [msg([['overview', {}], ['list_incidents', { days: 30, limit: 25 }], ['search_audit_log', { days: 90 }], ['list_alerts', { unacknowledged: false }], ['device_summary', { device: 'DEVICE-1' }], ['person_summary', { user: 'USER-1' }]]
      .map(([name, input], i) => ({ type: 'tool_use', id: `t${i}`, name, input })), 'tool_use'), say('Done.')];
    await ask('Tell me all about alice and finance laptop', { use_ai: true });
    assert.equal(results(1).length, 6); assert.ok(results(1).every((r) => !r.is_error), JSON.stringify(results(1)));
    for (const p of PRIVATE) assert.ok(!JSON.stringify(requests[1].body).toLowerCase().includes(p.toLowerCase()), p);
    assert.match(JSON.stringify(results(1)[2]), /changed policy POLICY-1 \(enabled from true to false; config changed\)/);
  });
  test('the conversation is only ever added to, and knows built-in answers in between', async () => {
    script = [use('overview', {}), say('Five are open.')];
    const a = await ask('How many?', { use_ai: true }); const first = requests[1].body.messages;
    await ask('What should I look at first?', { conversation_id: a.conversation_id });
    script = [say('Because it was not blocked.')];
    await ask('Why that one?', { use_ai: true, conversation_id: a.conversation_id });
    const later = requests[2].body;
    assert.deepEqual(later.messages.slice(0, 3), first); assert.equal(later.messages[3].content[0].text, 'Five are open.');
    assert.match(later.messages[4].content, /Shown to me since[\s\S]*INC-1: USB on DEVICE-\d[\s\S]*My question: Why that one\?$/);
    assert.deepEqual(later.system, requests[0].body.system); assert.deepEqual(later.tools, requests[0].body.tools);
  });
  test('wrong tool input is explained to the AI and never reaches the database', async () => {
    script = [msg([{ type: 'tool_use', id: 'a', name: 'delete_incident', input: {} }, { type: 'tool_use', id: 'b', name: 'list_incidents', input: { days: 9999 } }, { type: 'tool_use', id: 'c', name: 'explain_incident', input: { incident: 'INC-77' } },
      { type: 'tool_use', id: 'd', name: 'constructor', input: {} }], 'tool_use'), say('I could not find that.')];
    assert.equal((await ask('x', { use_ai: true })).mode, 'ai'); assert.ok(results(1).every((r) => r.is_error));
  });
  test('any AI failure gives the built-in answer and says why; the next question works', async () => {
    const cases = [[{ status: 401, body: { type: 'error', error: { type: 'authentication_error', message: 'k' } } }, /refused the key/], [{ status: 429, body: {} }, /busy/], [{ status: 500, body: {} }, /not be reached/],
      [msg([], 'refusal'), /no usable answer/], [msg([{ type: 'text', text: 'cut' }], 'max_tokens'), /no usable answer/], [say('INC-55 is the worst.'), /does not exist/], [null, /too long/]];
    let conversation;
    for (const [reply, reason] of cases) {
      script = reply ? [reply] : [];
      const a = await ask('What should I look at first?', { use_ai: true, conversation_id: conversation }); // eslint-disable-line no-await-in-loop
      assert.equal(a.mode, 'built_in'); assert.match(a.ai_problem, reason); assert.match(a.lines[0], /^INC-1/); conversation = a.conversation_id;
    }
    requests = []; script = [say('Fine.')];
    assert.equal((await ask('And now?', { use_ai: true, conversation_id: conversation })).text, 'Fine.');
    assert.equal(requests[0].body.messages.length, 1); assert.doesNotMatch(logs.join(), /sk-test/);
  });
  test('endless lookups are stopped', async () => {
    script = Array.from({ length: 20 }, (_, i) => use('overview', {}, `t${i}`));
    const a = await ask('overview', { use_ai: true }); assert.match(a.ai_problem, /too many lookups|too long/); assert.ok(requests.length <= 8);
  });
  test('one question at a time in a conversation', async () => {
    const { conversation_id: id } = await ask('overview');
    const [a, b] = await Promise.all([call('POST', 'ask', { question: 'overview', conversation_id: id }), call('POST', 'ask', { question: 'overview', conversation_id: id })]);
    assert.deepEqual([a.status, b.status].sort(), [200, 409]);
  });
});

describe('names and questions', () => {
  const known = { devices: [{ id: '1', hostname: 'PC-1', display_name: 'Test' }, { id: '2', hostname: 'PC-10', display_name: 'Reception' }], users: ['CORP\\ali', 'LAB\\ali', 'CORP\\admin'], admins: ['ali@corp.example'], policies: ['USB', 'Block all'] };
  test('whole names only, longest first, ordinary words left alone', () => {
    const m = (s) => createAliases().mask(s, known).text;
    assert.equal(m('pc-10 and PC-1, not PC-100'), 'DEVICE-1 and DEVICE-2, not PC-100');
    assert.equal(m('did an admin test usb?'), 'did an admin test usb?');
    assert.equal(m('Is CORP\\ali ok'), 'Is USER-1 ok'); assert.equal(m('Is ali ok'), 'Is USER-1 or USER-2 or ADMIN-1 ok');
    assert.equal(m('10.0.0.5 opened a.b.example.com, X\\bob, plan.docx. e.g. 3.5'), '[address] opened [file or site], [account], [file or site]. e.g. 3.5');
  });
  test('stand-ins go back to names; unknown ones are found', () => {
    const a = createAliases(); a.user('A$&B'); a.incident({ id: 'x' });
    assert.equal(a.unmask('USER-1, USER-2, INC-1'), 'A$&B, USER-2, INC-1'); assert.deepEqual(a.unknown('USER-1 USER-2 INC-1 INC-9'), ['USER-2', 'INC-9']);
  });
  test('questions pick the right lookup', () => {
    const name = (s, mentions = [], last = null) => choose(s, mentions, last)?.[0];
    for (const [s, n] of [['what is most urgent', 'triage_queue'], ['which alerts should I handle next', 'triage_queue'], ['show alerts', 'list_alerts'], ['open incidents', 'list_incidents'], ['how many incidents are there', 'overview'],
      ['who resolved incidents yesterday', 'search_audit_log'], ['show the audit log', 'search_audit_log'], ['phishing emails this month', 'list_incidents'], ['hello', undefined]]) assert.equal(name(s), n, s);
    assert.deepEqual(choose('phishing emails last 2 weeks', [], null), ['list_incidents', { source: 'phishing_email', status: undefined, days: 14 }]);
    assert.equal(name('tell me more', [], 'INC-1'), 'explain_incident'); assert.equal(name('tell me more'), undefined);
  });
});
