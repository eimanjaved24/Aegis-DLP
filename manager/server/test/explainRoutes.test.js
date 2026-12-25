// Explanations end to end: real source rows -> the database triggers raise the
// incidents -> GET /api/explanations/incidents/:id. Real migrated schema
// (PGlite), real middleware; Supabase Auth, the directory and the AI service
// are stand-ins. SYNTHETIC data only.
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const F = require('./helpers/centralFixtures');
const { supabase } = require('../src/lib/supabaseClient');
const { toUsbRow } = require('../src/lib/usbSecurity');
const { toBluetoothRow } = require('../src/lib/bluetoothSecurity');
const { toNetworkRow } = require('../src/lib/networkMonitoring');
const { correlatePending } = require('../src/lib/central/correlation');
const { decideIncidents } = require('../src/lib/central/incidentDecision');
const { createExplanationsRouter } = require('../src/routes/explanations');
const { AiError, factLines } = require('../src/lib/explain/ai');

const quiet = { warn() {}, error() {}, log() {} };
const PROFILE = { display_name: 'Alice Khan', title: 'Accounts Officer', department: 'Finance', manager: 'Omar Shah', groups: ['Finance Users'], privileged: true, disabled: false };
// Anything here in the AI payload would be a leak.
const PRIVATE = [...F.SENSITIVE_MARKERS, 'alice', 'Alice Khan', 'Omar', 'Finance Users', 'ACME', 'a.xlsx', '203.0.113.9', 'example.com', 'evil.example', 'chrome.exe',
  'excel.exe', 'msedge', 'secret policy name', 'USB Mass Storage Device', '"Phone"', 'WS-', 'S-1-5-21'];

let db; let ep; let server; let base; let failTable = null; let lookups; let aiCalls; let aiReply;
const ids = {}; const roles = {};
const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
const q = async (sql, p) => (await db.query(sql, p)).rows;
const incident = async (source, like = '%') => (await q('select * from public.incidents where source = $1 and summary like $2 order by created_at limit 1', [source, like]))[0];
const call = async (method, path, role = 'admin', aal = 'aal2') => {
  const r = await fetch(`${base}/explanations/incidents/${path}`, { method, headers: role ? { authorization: `Bearer ${jwt.sign({ sub: ids[role], aal }, 'x')}` } : {} });
  return { status: r.status, body: await r.json() };
};
const explain = async (source, like) => { const r = await call('GET', (await incident(source, like)).id); assert.equal(r.status, 200, JSON.stringify(r.body)); return r.body; };
const text = (facts) => facts.map((f) => f.text).join('\n');

before(async () => {
  ({ db } = await createMigratedDb());
  ep = await createEndpoint(db);
  for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) { ids[role] = crypto.randomUUID(); roles[ids[role]] = role; }
  await F.seedScenario(db, ep);
  const [{ id: policyId }] = await q("insert into public.policies (name, type, enabled, target_type) values ('secret policy name', 'block_usb_devices', true, 'all') returning id");
  const usb = (o) => ({ ...toUsbRow(ep, F.usbEvent({ decision: 'block', decision_reason: 'blocked_class', matched_rule: 'class:mass_storage', policy_source: 'block_usb_devices', policy_id: policyId,
    charging_status: 'data_disabled_port_power_unchanged_charging_not_guaranteed', enforcement_scope: 'device', enforcement_detail: 'x', ...o })),
  user_attribution: 'console_session', attributed_user_name: F.USER, attributed_user_sid: F.SID, attributed_session_id: 2 });
  await F.insertRow(db, 'usb_device_events', usb({ occurred_at: F.at(600), enforcement_status: 'disabled_confirmed', mount_prevention: 'disabled_after_arrival_volume_may_have_mounted_briefly' }));
  await F.insertRow(db, 'usb_device_events', usb({ occurred_at: F.at(700), enforcement_status: 'disable_failed', mount_prevention: 'none' }));
  await F.insertRow(db, 'bluetooth_device_events', toBluetoothRow(ep, F.btEvent({ occurred_at: F.at(610), decision: 'alert', decision_reason: 'unapproved_device', risk_score: 45, risk_band: 'medium',
    risk_factors: [{ code: 'rule:unapproved_device', points: 30, description: 'not approved' }, { code: 'capability:file_transfer', points: 10, description: 'x' }, { code: 'capability:network_or_serial', points: 5, description: 'y' }], alert: true })));
  // Two connections in the same instant: the summary decides which record is meant.
  for (const port of [4444, 5555]) {
    await F.insertRow(db, 'network_events', toNetworkRow(ep, JSON.parse(JSON.stringify(F.netEvent({ observed_at: F.at(800), remote_port: port, connection_key: `nc-${String(port).repeat(6)}` }))))); // eslint-disable-line no-await-in-loop
  }
  await q("insert into public.endpoint_asset_context (endpoint_id, criticality) values ($1, 'high')", [ep]);

  // One correlated incident, from canonical events as the central engine stores them.
  const H = 'c'.repeat(64); const P1 = `fp1-${'a'.repeat(32)}`; const P2 = `fp1-${'b'.repeat(32)}`; const t0 = Date.now() - 40 * 60000;
  const put = (module_, table, type, s, o) => q(`insert into public.canonical_security_events
      (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, ingestion_timestamp, endpoint_id, user_id, user_attribution, attribution_basis, attribution_confidence,
       file_content_hash, file_path_hash, file_location_type, classification, risk_indicators, metadata, severity)
      values (gen_random_uuid(),$1,$2,gen_random_uuid(),$3,$4,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::text[],$15::jsonb,$16) returning event_id`,
  [module_, table, type, new Date(t0 + s * 1000).toISOString(), ep, o.user ? 'corp\\alice' : null, o.user ? 'inferred' : 'unresolved', o.user ? 'console_user_at_event_time' : 'not_reported', o.user ? 'low' : 'none',
    o.hash || null, o.path || null, o.loc || null, o.cls || null, o.ind || [], JSON.stringify(o.meta || {}), o.sev || 'low'])
    .then(([{ event_id: id }]) => q(`insert into public.canonical_event_classifications (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation, confidence, evidence_quality, severity, risk_contribution, explanation)
      values ($1, 1, 'data_exfiltration', 'removable_media', 'confidential', 'none', 'high', 'strong', $2, 0, '[{"factor":"result","severity":"low","detail":"x"}]')`, [id, o.sev || 'low']));
  await put('usb', 'usb_device_events', 'usb.connected', 0, { user: true, ind: ['class:mass_storage'] });
  await put('file_activity', 'file_events', 'file.modify', 10, { user: true, path: P1, hash: H, loc: 'desktop' });
  await put('file_classification', 'file_classifications', 'file.classified', 20, { path: P1, cls: 'restricted', sev: 'medium' });
  await put('file_activity', 'file_events', 'file.copy', 60, { user: true, path: P2, hash: H, loc: 'usb', meta: { source_path_hash: P1 } });
  const rpc = makeRpcClient(db);
  await correlatePending({ client: rpc, logger: quiet });
  await decideIncidents({ client: rpc, config: { enabled: true, alerts: false, minStrength: 'moderate', notifyMinSeverity: 'medium', rules: {} }, logger: quiet });

  const pg = postgrestOverDb(db);
  let who;
  supabase.auth.getUser = async (t) => { who = jwt.decode(t).sub; return { data: { user: { id: who, email: 'x@example.test' } }, error: null }; };
  const profiles = () => { let id; const c = { select: () => c, eq: (_k, v) => { id = v; return c; }, maybeSingle: async () => ({ data: roles[id] ? { role: roles[id] } : null, error: null }) }; return c; };
  const broken = () => { const c = new Proxy({}, { get: (_t, k) => (k === 'then' ? (ok) => ok({ data: null, error: { message: 'internal table detail' } }) : () => c) }); return c; };
  supabase.from = (t) => (t === 'profiles' ? profiles() : t === failTable ? broken() : pg.from(t));
  supabase.rpc = rpc.rpc;

  const directory = { lookupUser: async (name, sid) => { lookups.push([name, sid]); return { status: 'found', profile: PROFILE }; } };
  const ai = { enabled: true, explain: async (facts) => { aiCalls.push(facts); if (aiReply instanceof Error) throw aiReply; return aiReply; } };
  const app = express();
  app.use('/api', createExplanationsRouter({ db: supabase, directory, ai, aiPerTenMinutes: 40 }));
  await new Promise((r) => { server = app.listen(0, r); });
  base = `http://127.0.0.1:${server.address().port}/api`;
});
after(async () => {
  supabase.from = original.from; supabase.rpc = original.rpc; supabase.auth.getUser = original.getUser;
  server.closeAllConnections(); server.close(); await db.close();
});
beforeEach(() => { failTable = null; lookups = []; aiCalls = []; aiReply = { summary: 's', reasons: [], questions: [], model: 'm' }; });

describe('access', () => {
  test('needs a login, a second factor and the right role', async () => {
    const { id } = await incident('usb');
    for (const m of ['GET', 'POST']) {
      const path = m === 'GET' ? id : `${id}/ai`;
      assert.equal((await call(m, path, null)).status, 401); // eslint-disable-line no-await-in-loop
      assert.equal((await call(m, path, 'read_only')).status, 403); // eslint-disable-line no-await-in-loop
      assert.ok([401, 403].includes((await call(m, path, 'admin', 'aal1')).status)); // eslint-disable-line no-await-in-loop
      assert.equal((await call(m, path, 'auditor')).status, 404); // eslint-disable-line no-await-in-loop
      assert.equal((await call(m, path, 'super_admin')).status, 200); // eslint-disable-line no-await-in-loop
    }
    assert.equal((await call('GET', (await incident('correlation')).id, 'auditor')).status, 200);
  });
  test('bad and unknown ids', async () => {
    assert.equal((await call('GET', 'nope')).status, 400);
    assert.equal((await call('GET', crypto.randomUUID())).status, 404);
  });
});

describe('explanations by source', () => {
  test('every incident the database raised gets a complete explanation', async () => {
    const all = await q('select id, source, summary from public.incidents');
    const sources = new Set(all.map((i) => i.source));
    for (const s of ['usb', 'bluetooth', 'browser_upload', 'network', 'screenshot', 'webcam', 'clipboard', 'screen_text', 'printing', 'pii_discovery', 'phishing_url', 'email_dlp', 'correlation']) assert.ok(sources.has(s), s);
    for (const i of all) {
      const { status, body } = await call('GET', i.id); // eslint-disable-line no-await-in-loop
      assert.equal(status, 200, i.source);
      assert.ok(body.headline && body.what.length && body.response.length && body.checks.length, i.source);
      const lines = [body.headline, ...['what', 'why', 'response', 'who', 'unknown'].flatMap((s) => body[s].map((f) => f.text)), ...body.checks];
      for (const l of lines) assert.doesNotMatch(l.replace(/"[^"]*"/g, 'x'), /undefined|null|NaN|\[object|_|\s\s|\.\.$/, `${i.source}: ${l}`);
      assert.doesNotMatch(text(body.unknown), /detailed record behind this incident was not found/, i.source);
      const factIds = ['what', 'why', 'response', 'who', 'unknown'].flatMap((s) => body[s].map((f) => f.id));
      assert.equal(new Set(factIds).size, factIds.length);
      assert.doesNotMatch(JSON.stringify(body), /"ai":/, 'the masked versions stay on the server');
    }
  });
  test('outbound e-mail: names the domain and the kind of data, and says what is not stored', async () => {
    const x = await explain('email_dlp', '%');
    assert.match(text(x.what), /A Gmail message was addressed to "mail\.test"/);
    assert.match(text(x.why), /sensitive data: card number \(1 finding\)/);
    assert.match(text(x.response), /^The action was blocked\./);
    assert.match(text(x.unknown), /not stored/);
    assert.equal(JSON.stringify(x).includes('4111'), false);
  });
  test('USB: names the device, the reason, the policy and what was done', async () => {
    const x = await explain('usb', '%was blocked%');
    assert.match(text(x.what), /"USB Mass Storage Device" of type mass storage was connected/);
    assert.match(text(x.why), /the policy blocks this class of device[\s\S]*Policy "secret policy name" was active \(block USB devices\)/);
    assert.match(text(x.response), /^The action was blocked\.\nThe agent disabled the device and confirmed it\.\nThe drive may have been usable for a moment/);
    assert.match(x.users[0].basis, /not proof of who acted/);
  });
  test('USB: a failed block is never described as a success', async () => {
    const rows = await q("select id from public.incidents where source = 'usb' order by created_at desc limit 1");
    const x = (await call('GET', rows[0].id)).body;
    assert.match(x.headline, /could not be blocked and may still work/);
    assert.match(text(x.response), /tried to disable the device and failed/);
    assert.doesNotMatch(text(x.response), /action was blocked/);
  });
  test('upload, card number and phishing explain the evidence and its limits', async () => {
    const up = await explain('browser_upload', '%merger%');
    assert.match(text(up.why), /35 out of 100[\s\S]*\+25 points: personal or sensitive data/);
    assert.match(text(up.unknown), /does not confirm whether the upload finished/);
    assert.match(text((await explain('pii_discovery')).what), /payment card number in "cards.txt"/);
    assert.match(text((await explain('phishing_url')).why), /phishing blocklist \(urlhaus\)/);
  });
  test('two records at one instant: each incident is explained by its own record', async () => {
    for (const port of ['4444', '5555']) {
      const x = await explain('network', `%:${port}%`); // eslint-disable-line no-await-in-loop
      assert.match(text(x.what), new RegExp(`on port ${port}`));
      assert.doesNotMatch(text(x.unknown), /share this exact moment/);
    }
  });
  test('who and where: role from the directory, device importance, earlier incidents', async () => {
    const x = await explain('usb', '%was blocked%');
    assert.deepEqual(lookups, [[F.USER, F.SID]]);
    assert.equal(x.users[0].directory.profile.title, 'Accounts Officer');
    assert.match(text(x.who), /Role in the directory: Accounts Officer, department Finance[\s\S]*high importance/);
  });
  test('correlated incident: patterns, reasons and the person', async () => {
    const x = await explain('correlation');
    assert.match(x.headline, /Several events on this device fit together/);
    assert.match(text(x.why), /the link scored \d+ out of 100[\s\S]*Severity:/);
    assert.deepEqual(x.users.map((u) => u.name), ['corp\\alice']);
  });
});

test('correlated incident: a severity set by an earlier pattern is explained', () => {
  const { describeCorrelated } = require('../src/lib/explain/narrative'); // eslint-disable-line global-require
  const d = (level) => describeCorrelated({}, { groups: [], severity: { level, reasons: [{ factor: 'strongest_event', severity: 'high', detail: 'the most severe related event is high' }] } });
  assert.match(text(d('critical').why), /another pattern raised it to critical/);
  assert.doesNotMatch(text(d('high').why), /another pattern/);
});

describe('missing and unreadable data', () => {
  test('evidence removed, or a source this version does not know: says so and falls back to the summary', async () => {
    const [a, b] = await q(`insert into public.incidents (endpoint_id, source, summary, action_taken) values ($1, 'usb', 'Old USB incident', 'logged'), ($1, 'email_dlp', 'E-mail stopped', 'blocked') returning id`, [ep]);
    for (const [i, s] of [[a, 'Old USB incident'], [b, 'E-mail stopped']]) {
      const { status, body } = await call('GET', i.id); // eslint-disable-line no-await-in-loop
      assert.equal(status, 200); assert.equal(body.what[0].text, s);
      assert.match(text(body.unknown), /detailed record behind this incident was not found/);
    }
    await q('delete from public.incidents where id = any($1)', [[a.id, b.id]]);
  });
  test('an unreadable extra does not fail the explanation; an unreadable incident is a plain 500', async () => {
    for (const t of ['endpoint_asset_context', 'policies', 'ueba_user_risk_state', 'usb_device_events']) {
      failTable = t; const x = await explain('usb', '%was blocked%'); // eslint-disable-line no-await-in-loop
      assert.ok(x.headline, t); assert.doesNotMatch(JSON.stringify(x), /internal table detail/);
    }
    failTable = null; const { id } = await incident('usb'); failTable = 'incidents';
    const r = await call('GET', id);
    assert.equal(r.status, 500); assert.deepEqual(r.body, { error: 'internal error' });
  });
});

describe('AI request', () => {
  test('no name, file, address or policy name is in what would be sent, for any incident', async () => {
    const all = await q('select id, source from public.incidents');
    for (const i of all) assert.equal((await call('POST', `${i.id}/ai`)).status, 200); // eslint-disable-line no-await-in-loop
    assert.equal(aiCalls.length, all.length);
    aiCalls.forEach((facts, n) => {
      const sent = factLines(facts).join('\n').toLowerCase();
      assert.ok(sent.length > 40);
      for (const p of PRIVATE) assert.ok(!sent.includes(p.toLowerCase()), `${all[n].source} leaks ${p}:\n${sent}`);
    });
    assert.ok(aiCalls.some((f) => /Accounts Officer/.test(factLines(f).join())), 'the role is sent');
  });
  test('failures reach the console as a clear message', async () => {
    const { id } = await incident('usb');
    aiReply = new AiError('unavailable', 'The AI service could not be reached.');
    let r = await call('POST', `${id}/ai`);
    assert.equal(r.status, 502); assert.equal(r.body.error, 'The AI service could not be reached.');
    aiReply = new Error('secret detail');
    r = await call('POST', `${id}/ai`);
    assert.equal(r.status, 500); assert.deepEqual(r.body, { error: 'internal error' });
  });
  test('switched off by default, and limited per user', async () => {
    const { id } = await incident('usb');
    const mount = async (o) => { const app = express(); app.use('/api', createExplanationsRouter({ db: supabase, directory: { lookupUser: async () => ({ status: 'not_configured' }) }, ...o })); const s = app.listen(0); await new Promise((r) => { s.once('listening', r); }); return s; };
    const send = async (s, m, p, role = 'admin') => { const r = await fetch(`http://127.0.0.1:${s.address().port}/api/explanations/incidents/${p}`, { method: m, headers: { authorization: `Bearer ${jwt.sign({ sub: ids[role], aal: 'aal2' }, 'x')}` } }); return { status: r.status, body: await r.json() }; };
    const plain = await mount({});
    assert.equal((await send(plain, 'GET', id)).body.ai_available, false);
    assert.equal((await send(plain, 'POST', `${id}/ai`)).status, 409);
    const limited = await mount({ ai: { enabled: true, explain: async () => aiReply }, aiPerTenMinutes: 2 });
    const codes = []; for (let n = 0; n < 3; n += 1) codes.push((await send(limited, 'POST', `${id}/ai`)).status); // eslint-disable-line no-await-in-loop
    assert.deepEqual(codes, [200, 200, 429]);
    assert.equal((await send(limited, 'POST', `${id}/ai`, 'super_admin')).status, 200);
    for (const s of [plain, limited]) { s.closeAllConnections(); s.close(); }
  });
});
