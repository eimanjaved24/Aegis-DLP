// Central engine, Phase 8: the Security Intelligence API and the functions behind it.
// SYNTHETIC events on the real migrated schema (PGlite).
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const jwt = require('jsonwebtoken');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabase } = require('../src/lib/supabaseClient');
const { correlatePending } = require('../src/lib/central/correlation');
const { decideIncidents } = require('../src/lib/central/incidentDecision');
const { linkUebaEvents } = require('../src/lib/central/uebaLink');

const quiet = { warn() {}, error() {}, log() {} };
const P1 = `fp1-${'a'.repeat(32)}`; const P2 = `fp1-${'b'.repeat(32)}`; const H = 'c'.repeat(64);
const MOD = { file_events: 'file_activity', file_classifications: 'file_classification', usb_device_events: 'usb', browser_upload_events: 'browser_upload', network_events: 'network' };
const base = Date.now() - 40 * 60000;
const sec = (s) => new Date(base + s * 1000).toISOString();

let db; let ep; let rpc; let incidentId; let ids; let server; let url;
const roleOf = new Map();
const original = { getUser: supabase.auth.getUser, from: supabase.from, rpc: supabase.rpc };
let lastUser;
let failRpc = false;

const put = async (table, type, s, o = {}) => {
  const id = crypto.randomUUID();
  await db.query(`insert into public.canonical_security_events
    (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, ingestion_timestamp, endpoint_id, user_id, user_attribution, attribution_basis,
     attribution_confidence, process_id, process_name, file_content_hash, file_path_hash, file_location_type, destination_host, classification, risk_indicators, metadata, severity)
    values ($1,$2,$3,gen_random_uuid(),$4,$5,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::text[],$19::jsonb,$20)`,
  [id, MOD[table], table, type, sec(s), ep, o.user || null, o.user ? (o.attribution === 'confirmed' ? 'confirmed' : 'inferred') : 'unresolved',
    o.user ? (o.attribution === 'confirmed' ? 'process_token' : 'console_user_at_event_time') : 'not_reported', o.user ? (o.attribution === 'confirmed' ? 'high' : 'low') : 'none',
    o.pid ?? null, o.proc ?? null, o.hash ?? null, o.path ?? null, o.loc ?? null, o.host ?? null, o.cls ?? null, o.ind || [], JSON.stringify(o.meta || {}), o.sev || 'informational']);
  if (o.classify !== false) {
    await db.query(`insert into public.canonical_event_classifications (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation,
      confidence, evidence_quality, severity, risk_contribution, explanation) values ($1, 1, 'data_exfiltration', 'removable_media', 'confidential', 'none', 'high', 'strong', $2, 0,
      '[{"factor":"result","severity":"low","detail":"x"}]')`, [id, o.sev || 'informational']);
  }
  return id;
};

before(async () => {
  ({ db } = await createMigratedDb());
  ep = await createEndpoint(db);
  rpc = makeRpcClient(db);
  ids = {};
  ids.U = await put('usb_device_events', 'usb.connected', 0, { user: 'CORP\\alice', ind: ['class:mass_storage'], sev: 'low' });
  ids.F = await put('file_events', 'file.modify', 10, { user: 'CORP\\alice', path: P1, hash: H, loc: 'desktop' });
  ids.S = await put('file_classifications', 'file.classified', 20, { path: P1, cls: 'restricted', sev: 'medium' });
  ids.C = await put('file_events', 'file.copy', 60, { user: 'CORP\\alice', path: P2, hash: H, loc: 'usb', meta: { source_path_hash: P1 }, sev: 'low' });
  ids.B = await put('browser_upload_events', 'browser.upload_selected', 180, { user: 'CORP\\alice', attribution: 'confirmed', path: P2, hash: H, host: 'files.example.com', pid: 100, proc: 'chrome.exe', cls: 'restricted', sev: 'high' });
  ids.N = await put('network_events', 'network.connection_observed', 185, { host: 'files.example.com', pid: 100, proc: 'chrome.exe', meta: { bytes_sent_delta: 5000 } });
  ids.X = await put('network_events', 'network.connection_observed', 400, { classify: false });          // not classified yet
  await correlatePending({ client: rpc, logger: quiet });
  await decideIncidents({ client: rpc, config: { enabled: true, alerts: false, minStrength: 'moderate', notifyMinSeverity: 'medium', rules: {} }, logger: quiet });
  incidentId = (await db.query("select id from public.incidents where source = 'correlation'")).rows[0].id;
  await db.query(`insert into public.canonical_event_rejections (source_table, source_row_id, reason, attempts) values ('file_events', gen_random_uuid(), 'bad_timestamp', 2)`);
  await db.query(`insert into public.canonical_sync_state (source_table, consecutive_failures, last_error) values ('network_events', 3, 'canonical_ingest_batch failed: fetch failed')
    on conflict (source_table) do update set consecutive_failures = 3, last_error = 'canonical_ingest_batch failed: fetch failed'`);

  // Auth stubs, as in routeGuards.test.js; rpc goes to the real migrated database.
  const emptyQuery = (table, userId) => {
    const result = table === 'profiles' ? { data: roleOf.has(userId) ? { role: roleOf.get(userId) } : null, error: null } : { data: [], error: null, count: 0 };
    const chain = new Proxy({}, { get(_, prop) { if (prop === 'then') return (res, rej) => Promise.resolve(result).then(res, rej); return () => chain; } });
    return chain;
  };
  supabase.auth.getUser = async (token) => { const p = jwt.decode(token); lastUser = p.sub; return { data: { user: { id: p.sub, email: `${p.sub}@aegis.test` } }, error: null }; };
  supabase.from = (table) => emptyQuery(table, lastUser);
  supabase.rpc = (fn, args) => (failRpc ? Promise.resolve({ data: null, error: { message: 'secret internal detail' } }) : rpc.rpc(fn, args));
  const app = express();
  app.use(express.json());
  app.use('/api', require('../src/routes/central'));
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  url = `http://127.0.0.1:${server.address().port}`;
});
after(async () => {
  Object.assign(supabase.auth, { getUser: original.getUser });
  supabase.from = original.from; supabase.rpc = original.rpc;
  server?.close();
  await db.close();
});

const token = (sub, role, aal = 'aal2') => { roleOf.set(sub, role); return jwt.sign({ sub, aal }, 'x'); };
const get = async (path, role = 'admin', aal = 'aal2') => {
  const res = await fetch(url + path, { headers: { Authorization: `Bearer ${token(`user-${role}-${aal}`, role, aal)}` } });
  return { status: res.status, body: await res.json().catch(() => null) };
};
const call = async (fn, args) => (await rpc.rpc(fn, args)).data;

describe('the functions behind the screens', () => {
  test('overview reports backlog, attribution, correlation, incidents and rejections', async () => {
    const o = await call('canonical_soc_overview', {});
    assert.ok(Array.isArray(o.sources));
    assert.equal(o.pipeline.events_24h, 7);
    assert.equal(o.pipeline.unclassified, 0, 'a new event is not counted as stuck until it is 2 minutes old');
    assert.equal(o.attribution_24h.unresolved, 3);
    assert.equal(o.attribution_24h.confirmed, 1);
    assert.ok(o.correlation.open_groups >= 3);
    assert.equal(o.incidents.by_status.open, 1);
    assert.equal(o.incidents.decisions_24h.created, 1);
    assert.equal(o.rejections.count_24h, 1);
    assert.equal(o.rejections.by_reason.bad_timestamp, 1);
    assert.deepEqual(Object.keys(o.unresolved_by_source_24h).sort(), ['file_classification', 'network']);
  });

  test('timeline is newest first, filterable, and pages without overlap', async () => {
    const args = (o = {}) => ({ p_from: sec(-3600), p_to: sec(3600), p_endpoint: null, p_user_id: null, p_source_module: null, p_min_severity: null,
      p_attribution: null, p_after_ts: null, p_after_id: null, p_limit: 100, ...o });
    const all = await call('canonical_soc_timeline', args());
    assert.equal(all.length, 7);
    assert.deepEqual(all.map((r) => r.event_timestamp), [...all.map((r) => r.event_timestamp)].sort().reverse());
    assert.equal((await call('canonical_soc_timeline', args({ p_source_module: 'usb' }))).length, 1);
    assert.equal((await call('canonical_soc_timeline', args({ p_attribution: 'confirmed' }))).length, 1);
    assert.equal((await call('canonical_soc_timeline', args({ p_user_id: 'CORP\\alice' }))).length, 4);
    assert.equal((await call('canonical_soc_timeline', args({ p_min_severity: 'high' }))).length, 1);
    const p1 = await call('canonical_soc_timeline', args({ p_limit: 3 }));
    const p2 = await call('canonical_soc_timeline', args({ p_limit: 3, p_after_ts: p1[2].event_timestamp, p_after_id: p1[2].event_id }));
    assert.equal(new Set([...p1, ...p2].map((r) => r.event_id)).size, 6);
    const b = all.find((r) => r.event_id === ids.B);
    assert.deepEqual([b.group_count >= 2, b.hostname !== null], [true, true]);
  });

  test('incident list shows one correlated incident with its groups, events and sources', async () => {
    const list = await call('canonical_soc_incidents', { p_status: null, p_min_severity: null, p_after_ts: null, p_after_id: null, p_limit: 10 });
    assert.equal(list.length, 1);
    assert.equal(list[0].incident_id, incidentId);
    assert.equal(list[0].group_count, 3);
    assert.ok(list[0].sources.includes('usb') && list[0].sources.includes('network'));
    assert.equal((await call('canonical_soc_incidents', { p_status: 'resolved', p_min_severity: null, p_after_ts: null, p_after_id: null, p_limit: 10 })).length, 0);
  });

  test('incident detail explains which events were correlated, why, by which rule, how sure, and how severity was set', async () => {
    const d = await call('canonical_soc_incident', { p_incident_id: incidentId });
    assert.equal(d.incident.status, 'open');
    assert.ok(['low', 'medium', 'high', 'critical'].includes(d.severity.level));
    assert.ok(d.severity.reasons.length >= 2, 'severity reasons are listed');
    assert.equal(d.groups.length, 3);
    const upload = d.groups.find((g) => g.rule_id === 'sensitive_file_to_browser_upload');
    assert.equal(upload.strength, 'strong');
    assert.equal(upload.identity_status, 'confirmed');
    assert.ok(upload.title && upload.summary && upload.identity_note);
    assert.ok(upload.score.breakdown.length >= 3 && upload.score.breakdown.every((b) => b.basis && b.detail !== undefined));
    assert.ok(Array.isArray(upload.limitations));
    assert.deepEqual(upload.evidence.map((e) => e.sequence_no), upload.evidence.map((_, i) => i + 1));
    const times = upload.evidence.map((e) => e.event.event_timestamp);
    assert.deepEqual(times, [...times].sort());
    const ev = upload.evidence[0];
    assert.ok(ev.role && Array.isArray(ev.link_basis));
    assert.ok(ev.event.source_table && ev.event.source_row_id, 'each event keeps its source reference');
    assert.ok(upload.evidence.some((e) => e.event.user_attribution === 'confirmed') && upload.evidence.some((e) => e.event.user_attribution === 'inferred'));
    assert.deepEqual(d.context.users.map((u) => u.user_id), ['CORP\\alice']);
    assert.equal(d.context.device.endpoint_id, ep);
    assert.deepEqual(d.history.map((h) => h.kind).sort(), ['attached', 'attached', 'created']);
  });

  test('an incident that is not a correlated one returns nothing', async () => {
    const other = (await db.query("insert into public.incidents (endpoint_id, source, summary, action_taken, status) values ($1, 'usb', 'x', 'logged', 'open') returning id", [ep])).rows[0].id;
    assert.equal(await call('canonical_soc_incident', { p_incident_id: other }), null);
    assert.equal(await call('canonical_soc_incident', { p_incident_id: crypto.randomUUID() }), null);
    await db.query('delete from public.incidents where id = $1', [other]);
  });

  test('event detail carries classification reasons, groups, incident and a source reference', async () => {
    const d = await call('canonical_soc_event', { p_event_id: ids.B });
    assert.deepEqual(d.source_reference.table, 'browser_upload_events');
    assert.ok(d.classification.explanation.length >= 1);
    assert.ok(d.groups.length >= 2);
    assert.deepEqual(d.incident_ids, [incidentId]);
    assert.equal(d.ueba, null);
    assert.equal(await call('canonical_soc_event', { p_event_id: crypto.randomUUID() }), null);
  });

  test('failures show rejected ids and reasons and stage errors, never row content', async () => {
    const f = await call('canonical_soc_failures', { p_limit: 10 });
    assert.equal(f.rejections.length, 1);
    assert.deepEqual(Object.keys(f.rejections[0]).sort(), ['attempts', 'first_rejected_at', 'last_rejected_at', 'reason', 'source_row_id', 'source_table']);
    assert.equal(f.sync[0].source_table, 'network_events');
    assert.equal(f.sync[0].consecutive_failures, 3);
    assert.equal(f.correlation, null);
  });

  test('only the service role can run them', async () => {
    const p = (await db.query(`select has_function_privilege('authenticated', 'public.canonical_soc_incident(uuid)', 'execute') a,
      has_function_privilege('anon', 'public.canonical_soc_overview()', 'execute') b`)).rows[0];
    assert.deepEqual(p, { a: false, b: false });
  });
});

describe('the API', () => {
  test('read_only is refused; admin, auditor and super_admin are allowed; MFA is required', async () => {
    assert.equal((await get('/api/central/overview', 'read_only')).status, 403);
    for (const role of ['admin', 'auditor', 'super_admin']) assert.equal((await get('/api/central/overview', role)).status, 200, role);
    assert.equal((await get('/api/central/overview', 'admin', 'aal1')).status, 403);
    const none = await fetch(`${url}/api/central/overview`);
    assert.equal(none.status, 401);
    for (const path of ['/timeline', '/events/' + ids.B, '/incidents', '/incidents/' + incidentId, '/failures']) {
      assert.equal((await get('/api/central' + path, 'read_only')).status, 403, path);
    }
  });

  test('timeline pages with a cursor and honours filters', async () => {
    const win = `from=${encodeURIComponent(sec(-3600))}&to=${encodeURIComponent(sec(3600))}`;
    const p1 = await get(`/api/central/timeline?${win}&limit=3`);
    assert.equal(p1.status, 200);
    assert.equal(p1.body.data.length, 3);
    assert.ok(p1.body.next_cursor);
    const p2 = await get(`/api/central/timeline?${win}&limit=3&cursor=${p1.body.next_cursor}`);
    assert.equal(new Set([...p1.body.data, ...p2.body.data].map((r) => r.event_id)).size, 6);
    const last = await get(`/api/central/timeline?${win}&limit=3&cursor=${p2.body.next_cursor}`);
    assert.equal(last.body.data.length, 1);
    assert.equal(last.body.next_cursor, null);
    assert.equal((await get(`/api/central/timeline?${win}&source_module=usb`)).body.data.length, 1);
    assert.equal((await get(`/api/central/timeline?${win}&attribution=unresolved`)).body.data.length, 3);
    for (const m of ['phishing_url', 'phishing_email', 'user_activity', 'webcam', 'email_dlp']) assert.equal((await get(`/api/central/timeline?${win}&source_module=${m}`)).status, 200, m);
  });

  test('the user filter ignores case, as stored ids are canonical', async () => {
    const id = await put('file_events', 'file.create', -86400 * 5, { user: 'corp\\zed' });
    try {
      const win = `from=${encodeURIComponent(sec(-86400 * 6))}&to=${encodeURIComponent(sec(-86400 * 4))}`;
      const r = await get(`/api/central/timeline?${win}&user_id=${encodeURIComponent('CORP\\Zed')}`);
      assert.deepEqual(r.body.data.map((x) => x.event_id), [id]);
      assert.equal((await get(`/api/central/timeline?${win}&user_id=a&user_id=b`)).status, 400);
    } finally {
      await db.query('delete from public.canonical_security_events where event_id = $1', [id]);
    }
  });

  test('paging keeps rows that differ only by microseconds', async () => {
    const stamp = (us) => `2026-11-02 10:00:00.123${us}+00`;
    const mine = [];
    for (const us of ['100', '200', '300', '400', '500']) {
      const id = (await db.query(`insert into public.incidents (endpoint_id, source, summary, action_taken, status, created_at)
        values ($1, 'correlation', 'paging', 'logged', 'investigating', $2) returning id`, [ep, stamp(us)])).rows[0].id;
      await db.query("insert into public.canonical_incident_links (incident_id, severity, strength, explanation) values ($1, 'low', 'weak', '{}')", [id]);
      mine.push(id);
    }
    try {
      const seen = [];
      let cursor = '';
      do {
        const r = await get(`/api/central/incidents?status=investigating&limit=2${cursor ? `&cursor=${cursor}` : ''}`);
        assert.equal(r.status, 200);
        seen.push(...r.body.data.map((x) => x.incident_id));
        cursor = r.body.next_cursor;
      } while (cursor);
      assert.deepEqual(seen, [...mine].reverse());
    } finally {
      await db.query('delete from public.incidents where id = any($1::uuid[])', [mine]);
    }
    const odd = Buffer.from(JSON.stringify({ t: 'Dec 1 2026', i: mine[0] })).toString('base64url');
    assert.equal((await get(`/api/central/incidents?cursor=${odd}`)).status, 400);
  });

  test('incident list and detail', async () => {
    const list = await get('/api/central/incidents');
    assert.equal(list.body.data.length, 1);
    assert.equal(list.body.next_cursor, null);
    const d = await get(`/api/central/incidents/${incidentId}`);
    assert.equal(d.status, 200);
    assert.equal(d.body.groups.length, 3);
    assert.equal((await get(`/api/central/incidents/${crypto.randomUUID()}`)).status, 404);
    assert.equal((await get(`/api/central/events/${crypto.randomUUID()}`)).status, 404);
  });

  test('bad input is a 400 with a clear message, and nothing reaches the database', async () => {
    const bad = [
      '/api/central/incidents/not-a-uuid', '/api/central/events/xyz', '/api/central/timeline?min_severity=bogus', '/api/central/timeline?attribution=maybe',
      '/api/central/timeline?source_module=nope', '/api/central/timeline?limit=0', '/api/central/timeline?limit=500', '/api/central/timeline?cursor=%%%',
      '/api/central/timeline?from=yesterday', '/api/central/timeline?from=2026-01-01T00:00:00Z&to=2026-06-01T00:00:00Z', '/api/central/timeline?endpoint_id=1',
      '/api/central/incidents?status=gone', '/api/central/failures?limit=-1',
    ];
    for (const path of bad) {
      const r = await get(path);
      assert.equal(r.status, 400, path);
      assert.ok(r.body.error, path);
    }
  });

  test('a database failure is a generic 500 that leaks nothing', async () => {
    failRpc = true;
    require('../src/routes/central').clearOverviewCache();
    try {
      const r = await get('/api/central/overview');
      assert.equal(r.status, 500);
      assert.match(r.body.error, /could not be loaded/);
      assert.doesNotMatch(JSON.stringify(r.body), /secret internal detail/);
      assert.deepEqual((await get('/api/central/failures')).body, { error: 'internal error' });
    } finally { failRpc = false; }
  });
});
