// Central engine, Phase 7: UEBA integration is context only. SYNTHETIC events on
// the real migrated schema (PGlite); the UEBA normalizer and sync are the real ones.
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test-key';

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { syncSource: centralSync } = require('../src/lib/central/sync');
const { syncSource: uebaSync } = require('../src/lib/ueba/sync');
const { linkUebaEvents } = require('../src/lib/central/uebaLink');
const { correlatePending } = require('../src/lib/central/correlation');
const { decideIncidents } = require('../src/lib/central/incidentDecision');

const quiet = { warn() {}, error() {}, log() {} };
let db; let ep; let client;

before(async () => { ({ db } = await createMigratedDb()); ep = await createEndpoint(db); client = makeRpcClient(db); });
after(async () => { await db.close(); });
beforeEach(async () => {
  await db.exec(`delete from public.incidents; delete from public.canonical_correlation_groups; delete from public.canonical_security_events;
    delete from public.ueba_events; delete from public.file_events; delete from public.canonical_sync_state;`);
});

const n = async (sql, args) => Number((await db.query(sql, args)).rows[0].n);
const addFile = (user, ago = '5 minutes') => db.query(
  `insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at, user_name)
   values ($1, 'create', 'C:\\x\\' || gen_random_uuid(), 'a', 'desktop', now() - $2::interval, $3)`, [ep, ago, user]);
const both = async () => {
  await centralSync('file_events', { client, logger: quiet });
  await uebaSync('file_events', { client, logger: quiet });
};

describe('links between canonical and UEBA events', () => {
  test('events built from the same source rows are linked 1:1, and the two normalizations agree', async () => {
    await addFile('CORP\\alice'); await addFile('CORP\\bob'); await addFile(null);
    await both();
    assert.equal(await n('select count(*) n from public.ueba_events'), 3);
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 3);
    const s = (await db.query("select * from public.canonical_ueba_link_status(now() - interval '1 hour') where source_table = 'file_events'")).rows[0];
    assert.deepEqual([Number(s.canonical_events), Number(s.linked), Number(s.canonical_only), Number(s.ueba_only)], [3, 3, 0, 0]);
    assert.deepEqual([Number(s.user_mismatch), Number(s.time_mismatch)], [0, 0]);
    assert.equal(s.ueba_ingests, true);
  });

  test('running again links nothing new', async () => {
    await addFile('CORP\\alice');
    await both();
    await linkUebaEvents({ client, logger: quiet });
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 0);
    assert.equal(await n('select count(*) n from public.canonical_ueba_links'), 1);
  });

  test('either side may arrive first', async () => {
    await addFile('CORP\\alice');
    await centralSync('file_events', { client, logger: quiet });
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 0);
    await uebaSync('file_events', { client, logger: quiet });
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 1);
  });

  test('one event can never be linked twice', async () => {
    await addFile('CORP\\alice'); await addFile('CORP\\bob');
    await both();
    await linkUebaEvents({ client, logger: quiet });
    const l = (await db.query('select * from public.canonical_ueba_links order by linked_at, ueba_event_id')).rows;
    assert.equal(l.length, 2);
    await assert.rejects(db.query('insert into public.canonical_ueba_links (ueba_event_id, canonical_event_id) values ($1, $2)', [crypto.randomUUID(), l[0].canonical_event_id]));
    await assert.rejects(db.query('insert into public.canonical_ueba_links (ueba_event_id, canonical_event_id) values ($1, $2)', [l[0].ueba_event_id, l[1].canonical_event_id]));
  });

  test('a source UEBA does not ingest is reported as such, and is not counted as missing', async () => {
    const id = crypto.randomUUID();
    await db.query(`insert into public.canonical_security_events (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, endpoint_id,
      user_attribution, attribution_basis, attribution_confidence) values ($1, 'screenshot', 'screenshot_events', gen_random_uuid(), 'screenshot.screenshot_detected', now(), $2, 'unresolved', 'not_reported', 'none')`, [id, ep]);
    const s = (await db.query("select * from public.canonical_ueba_link_status(now() - interval '1 hour') where source_table = 'screenshot_events'")).rows[0];
    assert.equal(s.ueba_ingests, false);
    assert.equal(Number(s.canonical_only), 0);
  });

  test('a UEBA event with no canonical counterpart is reported, not hidden', async () => {
    await addFile('CORP\\alice');
    await uebaSync('file_events', { client, logger: quiet });
    await db.query(`insert into public.canonical_security_events (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, endpoint_id,
      user_attribution, attribution_basis, attribution_confidence) values (gen_random_uuid(), 'file_activity', 'file_events', gen_random_uuid(), 'file.create', now(), $1, 'unresolved', 'not_reported', 'none')`, [ep]);
    const s = (await db.query("select * from public.canonical_ueba_link_status(now() - interval '1 hour') where source_table = 'file_events'")).rows[0];
    assert.equal(Number(s.ueba_only), 1);
    assert.equal(Number(s.canonical_only), 1);
  });
});

describe('context for UEBA and the SOC', () => {
  const P1 = `fp1-${'a'.repeat(32)}`; const P2 = `fp1-${'b'.repeat(32)}`; const H = 'c'.repeat(64);
  const base = Date.now() - 40 * 60000;
  const sec = (s) => new Date(base + s * 1000).toISOString();
  const MOD = { file_events: 'file_activity', file_classifications: 'file_classification', usb_device_events: 'usb' };
  const put = async (table, type, s, o = {}) => {
    const id = crypto.randomUUID(); const srcId = crypto.randomUUID();
    await db.query(`insert into public.canonical_security_events
      (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, endpoint_id, user_id, user_attribution, attribution_basis,
       attribution_confidence, file_content_hash, file_path_hash, file_location_type, classification, risk_indicators, metadata, severity)
      values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::text[],$17::jsonb,$18)`,
    [id, MOD[table], table, srcId, type, sec(s), ep, o.user || null, o.user ? 'inferred' : 'unresolved', o.user ? 'console_user_at_event_time' : 'not_reported',
      o.user ? 'low' : 'none', o.hash || null, o.path || null, o.loc || null, o.cls || null, o.ind || [], JSON.stringify(o.meta || {}), o.sev || 'informational']);
    await db.query(`insert into public.canonical_event_classifications (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation,
      confidence, evidence_quality, severity, risk_contribution, explanation) values ($1, 1, 'data_exfiltration', 'removable_media', 'confidential', 'none', 'high', 'strong', $2, 0, '[]')`, [id, o.sev || 'informational']);
    if (o.ueba) {
      await db.query(`insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id, metadata, quality_flags, normalizer_version)
        values ($1, 'inferred', 'file.copy', 'file_access', $2, $3, $4, '{}', '{}', 1)`, [o.user, sec(s), table, String(srcId)]);
    }
    return id;
  };

  test('a linked event shows its classification, identity confidence, correlation and incident, with UEBA risk passed through untouched', async () => {
    await put('usb_device_events', 'usb.connected', 0, { user: 'CORP\\alice', ind: ['class:mass_storage'], sev: 'low' });
    await put('file_events', 'file.modify', 10, { user: 'CORP\\alice', path: P1, hash: H, loc: 'desktop' });
    await put('file_classifications', 'file.classified', 20, { path: P1, cls: 'restricted', sev: 'medium' });
    const copy = await put('file_events', 'file.copy', 60, { user: 'CORP\\alice', path: P2, hash: H, loc: 'usb', meta: { source_path_hash: P1 }, sev: 'low', ueba: true });
    await correlatePending({ client, logger: quiet });
    await decideIncidents({ client, config: { enabled: true, alerts: false, minStrength: 'moderate', notifyMinSeverity: 'medium', rules: {} }, logger: quiet });
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 1);

    const ctx = (await client.rpc('canonical_ueba_context', { p_user_id: 'CORP\\alice', p_from: sec(-3600), p_to: sec(3600), p_limit: 10 })).data;
    assert.equal(ctx.length, 1);
    const c = ctx[0];
    assert.equal(c.canonical_event_id, copy);
    assert.deepEqual([c.user_attribution, c.ueba_identity_source, c.risk_counted_by], ['inferred', 'inferred', 'ueba']);
    assert.equal(c.security_category, 'data_exfiltration');
    assert.ok(c.correlation_groups.length >= 1);
    assert.equal(c.incident_ids.length, 1);
    assert.equal(c.ueba_user_risk, null, 'no UEBA risk exists for this user, so none is invented');

    const inc = (await client.rpc('canonical_incident_context', { p_incident_id: c.incident_ids[0] })).data;
    assert.equal(inc.status, 'open');
    assert.equal(inc.device.endpoint_id, ep);
    assert.ok(inc.groups.length >= 1);
    assert.deepEqual(inc.users.map((u) => u.user_id), ['CORP\\alice']);
  });

  test('other users and other time ranges are not returned', async () => {
    await put('file_events', 'file.copy', 60, { user: 'CORP\\alice', ueba: true });
    await linkUebaEvents({ client, logger: quiet });
    const get = async (user, from, to) => (await client.rpc('canonical_ueba_context', { p_user_id: user, p_from: from, p_to: to, p_limit: 10 })).data.length;
    assert.equal(await get('CORP\\bob', sec(-3600), sec(3600)), 0);
    assert.equal(await get('CORP\\alice', sec(-3600), sec(-1800)), 0);
    assert.equal(await get('CORP\\alice', sec(-3600), sec(3600)), 1);
  });
});

describe('UEBA is not changed', () => {
  test('linking, status and context leave every ueba_* table exactly as it was', async () => {
    await addFile('CORP\\alice'); await addFile('CORP\\bob');
    await both();
    const tables = (await db.query("select table_name t from information_schema.tables where table_schema = 'public' and table_name like 'ueba\\_%'")).rows.map((r) => r.t);
    const snap = async () => {
      const out = {};
      for (const t of tables) out[t] = (await db.query(`select count(*)::int n, coalesce(md5(string_agg(x::text, '|' order by x::text)), '') h from public.${t} x`)).rows[0];
      return out;
    };
    const before = await snap();
    await linkUebaEvents({ client, logger: quiet });
    await client.rpc('canonical_ueba_link_status', { p_since: new Date(Date.now() - 3600000).toISOString() });
    await client.rpc('canonical_ueba_context', { p_user_id: null, p_from: new Date(Date.now() - 3600000).toISOString(), p_to: new Date().toISOString(), p_limit: 100 });
    assert.deepEqual(await snap(), before);
  });

  test('static guard: the central engine never writes a ueba_ table, and UEBA reads a canonical_ one only in incidentInput.js', () => {
    const root = path.join(__dirname, '..', 'src', 'lib');
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
    // the one agreed exception (docs/CENTRAL_UEBA_INTEGRATION.md): this exact file, read-only, with these three users
    const risk = path.join(root, 'ueba', 'risk');
    const allowed = path.join(risk, 'incidentInput.js');
    const source = fs.readFileSync(allowed, 'utf8');
    assert.match(source, /canonical_/);
    assert.doesNotMatch(source, /\.\s*(insert|update|upsert|delete|rpc)\b/, 'incidentInput.js must only read');
    const users = walk(path.join(root, '..')).filter((x) => /\.[cm]?js$/.test(x) && /(require|import)\b[^;]*incidentInput/.test(fs.readFileSync(x, 'utf8')));
    assert.deepEqual(users.sort(), ['compositeService.js', 'deviceService.js', 'rankingService.js'].map((x) => path.join(risk, x)));
    for (const f of walk(path.join(root, 'ueba')).filter((x) => x.endsWith('.js') && x !== allowed)) {
      assert.doesNotMatch(fs.readFileSync(f, 'utf8'), /canonical_/, `${f} must not depend on the central engine`);
    }
    for (const f of walk(path.join(root, 'central')).filter((x) => x.endsWith('.js'))) {
      assert.doesNotMatch(fs.readFileSync(f, 'utf8'), /\.from\(\s*['"]ueba_|rpc\(\s*['"]ueba_/, `${f} must not call UEBA tables or functions`);
    }
    const migrations = path.join(__dirname, '..', '..', 'supabase', 'migrations');
    for (const f of fs.readdirSync(migrations).filter((x) => /^006[0-9]_canonical/.test(x))) {
      const sql = fs.readFileSync(path.join(migrations, f), 'utf8').replace(/--.*$/gm, '');
      assert.doesNotMatch(sql, /\b(insert\s+into|update|delete\s+from)\s+(public\.)?ueba_/i, `${f} must not write UEBA tables`);
    }
  });

  test('permissions: nothing here is writable or callable by signed-in users', async () => {
    const p = (await db.query(`select
      has_function_privilege('authenticated', 'public.canonical_ueba_context(text, timestamptz, timestamptz, integer)', 'execute') a,
      has_function_privilege('authenticated', 'public.canonical_ueba_link_pending(integer, integer)', 'execute') b,
      has_function_privilege('authenticated', 'public.canonical_incident_context(uuid)', 'execute') c,
      has_table_privilege('authenticated', 'public.canonical_ueba_links', 'insert') d,
      has_table_privilege('anon', 'public.canonical_ueba_links', 'select') e`)).rows[0];
    assert.deepEqual(p, { a: false, b: false, c: false, d: false, e: false });
    assert.equal(await n("select count(*) n from pg_policies where tablename = 'canonical_ueba_links' and qual like '%admin%auditor%super_admin%'"), 1);
  });

  test('a database error is reported, not thrown', async () => {
    const down = { rpc: async () => ({ data: null, error: { message: 'connection refused' } }) };
    assert.match((await linkUebaEvents({ client: down, logger: quiet })).error, /connection refused/);
  });
});
