// Central engine, Phase 6: incident decisions on the real migrated schema
// (PGlite). SYNTHETIC events. Nothing here validates a live Supabase project.
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { decideGroup, decideIncidents, loadIncidentConfig } = require('../src/lib/central/incidentDecision');
const { correlatePending } = require('../src/lib/central/correlation');

const quiet = { warn() {}, error() {}, log() {} };
const cfg = (o = {}) => ({ enabled: true, alerts: false, minStrength: 'moderate', notifyMinSeverity: 'medium', rules: {}, ...o });
const grp = (o = {}) => ({ group_id: crypto.randomUUID(), revision: 1, rule_id: 'sensitive_file_to_usb', strength: 'moderate', confidence_score: 60,
  sources: ['file_activity', 'usb'], events_total: 3, title: 'Sensitive file copied to a USB drive', max_event_severity: 'low', ...o });

describe('decideGroup (policy)', () => {
  test('weak groups and disabled rules are skipped with a reason', () => {
    assert.equal(decideGroup(grp({ strength: 'weak' }), cfg()).reason, 'below_minimum_strength');
    assert.equal(decideGroup(grp(), cfg({ rules: { sensitive_file_to_usb: false } })).reason, 'rule_not_enabled_for_incidents');
  });
  test('severity: strongest event, floors, strong raises one level, never above critical', () => {
    assert.equal(decideGroup(grp({ rule_id: 'repeated_file_operations', max_event_severity: 'informational' }), cfg()).severity, 'low');
    assert.equal(decideGroup(grp({ rule_id: 'repeated_file_operations', max_event_severity: 'high' }), cfg()).severity, 'high');
    assert.equal(decideGroup(grp({ max_event_severity: 'low' }), cfg()).severity, 'medium');
    assert.equal(decideGroup(grp({ max_event_severity: 'medium', strength: 'strong' }), cfg()).severity, 'high');
    assert.equal(decideGroup(grp({ max_event_severity: 'critical', strength: 'strong' }), cfg()).severity, 'critical');
    const d = decideGroup(grp({ max_event_severity: 'medium', strength: 'strong' }), cfg());
    assert.deepEqual(d.reasons.map((r) => r.factor), ['strongest_event', 'strong_correlation', 'result']);
  });
  test('alert text names no person, path or hash, and maps to the existing severities', () => {
    const d = decideGroup(grp({ max_event_severity: 'high' }), cfg({ alerts: true }));
    assert.equal(d.alert.severity, 'critical');
    assert.doesNotMatch(d.alert.text, /[\\@]|fp1-|[0-9a-f]{32}/);
    assert.equal(decideGroup(grp({ max_event_severity: 'medium' }), cfg()).alert.severity, 'warning');
    assert.equal(decideGroup(grp({ rule_id: 'repeated_file_operations', max_event_severity: 'low' }), cfg()).alert.severity, 'info');
  });
  test('configuration: defaults off, valid overrides apply, invalid ones are ignored', () => {
    assert.deepEqual([loadIncidentConfig({}, quiet).enabled, loadIncidentConfig({}, quiet).alerts], [false, false]);
    const c = loadIncidentConfig({ CENTRAL_INCIDENTS_ENABLED: 'true', CENTRAL_INCIDENT_ALERTS: 'true',
      CENTRAL_INCIDENT_CONFIG: JSON.stringify({ minStrength: 'strong', notifyMinSeverity: 'bogus', rules: { critical_device_activity: false, x: 'no' } }) }, quiet);
    assert.deepEqual([c.enabled, c.alerts, c.minStrength, c.notifyMinSeverity, c.rules], [true, true, 'strong', 'medium', { critical_device_activity: false }]);
  });
});

describe('decideIncidents (migrated database)', () => {
  const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
  const { makeRpcClient } = require('./helpers/uebaDb');
  const P1 = `fp1-${'a'.repeat(32)}`; const P2 = `fp1-${'b'.repeat(32)}`; const H = 'c'.repeat(64);
  const MOD = { file_events: 'file_activity', file_classifications: 'file_classification', usb_device_events: 'usb', browser_upload_events: 'browser_upload', network_events: 'network' };
  const base = Date.now() - 40 * 60000;
  const sec = (s) => new Date(base + s * 1000).toISOString();
  let db; let ep; let client;

  before(async () => { ({ db } = await createMigratedDb()); ep = await createEndpoint(db); client = makeRpcClient(db); });
  after(async () => { await db.close(); });
  beforeEach(async () => {
    await db.exec(`delete from public.alerts; delete from public.incidents; delete from public.canonical_correlation_groups;
      delete from public.canonical_security_events; delete from public.canonical_correlation_state;`);
  });

  const put = async (table, type, s, o = {}) => {
    const id = crypto.randomUUID();
    const user = o.user || null;
    const confirmed = o.attribution === 'confirmed';
    await db.query(`insert into public.canonical_security_events
      (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, endpoint_id, user_id, user_attribution, attribution_basis,
       attribution_confidence, process_id, process_name, file_content_hash, file_path_hash, file_location_type, destination_host, classification,
       risk_indicators, metadata, severity)
      values ($1,$2,$3,gen_random_uuid(),$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18::text[],$19::jsonb,$20)`,
    [id, MOD[table], table, type, sec(s), ep, user, user ? (confirmed ? 'confirmed' : 'inferred') : 'unresolved',
      user ? (confirmed ? 'process_token' : 'console_session') : 'not_reported', user ? (confirmed ? 'high' : 'low') : 'none',
      o.pid ?? null, o.proc ?? null, o.hash ?? null, o.path ?? null, o.loc ?? null, o.host ?? null, o.cls ?? null, o.ind || [],
      JSON.stringify(o.meta || {}), o.sev || 'informational']);
    await db.query(`insert into public.canonical_event_classifications
      (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation, confidence, evidence_quality, severity, risk_contribution, explanation)
      values ($1, 1, 'endpoint_activity', 'file_change', 'none_reported', 'none', 'high', 'strong', $2, 0, '[]')`, [id, o.sev || 'informational']);
    return id;
  };
  const scenario = async (withUsb = true) => {
    const ids = {};
    if (withUsb) ids.U = await put('usb_device_events', 'usb.connected', 0, { user: 'CORP\\alice', ind: ['class:mass_storage'], sev: 'low' });
    ids.F = await put('file_events', 'file.modify', 10, { user: 'CORP\\alice', path: P1, hash: H, loc: 'desktop' });
    ids.S = await put('file_classifications', 'file.classified', 20, { path: P1, cls: 'restricted', sev: 'medium' });
    ids.C = await put('file_events', 'file.copy', 60, { user: 'CORP\\alice', path: P2, hash: H, loc: 'usb', meta: { source_path_hash: P1 } });
    ids.B = await put('browser_upload_events', 'browser.upload_selected', 180, { user: 'CORP\\alice', attribution: 'confirmed', path: P2, hash: H, host: 'files.example.com', pid: 100, proc: 'chrome.exe', cls: 'restricted', sev: 'high' });
    ids.N = await put('network_events', 'network.connection_observed', 185, { host: 'files.example.com', pid: 100, proc: 'chrome.exe', meta: { bytes_sent_delta: 5000 } });
    return ids;
  };
  const go = async (config) => { await correlatePending({ client, logger: quiet }); return decideIncidents({ client, config: config || cfg(), logger: quiet }); };
  const n = async (sql, args) => Number((await db.query(sql, args)).rows[0].n);
  const incidents = () => n("select count(*) n from public.incidents where source = 'correlation'");

  test('the scenario becomes ONE incident holding all its groups, with a history', async () => {
    await scenario();
    const r = await go();
    assert.equal(r.error, undefined);
    assert.equal(r.created, 1);
    assert.equal(r.attached, 2);
    assert.equal(r.escalated, 0, 'the strongest group is decided first, so nothing is raised afterwards');
    assert.equal(await incidents(), 1);
    const i = (await db.query("select * from public.incidents where source = 'correlation'")).rows[0];
    assert.deepEqual([i.status, i.action_taken, i.policy_id, i.file_path], ['open', 'logged', null, null]);
    assert.match(i.summary, /^Correlated activity: /);
    assert.equal(await n('select count(*) n from public.canonical_incident_groups'), 3);
    assert.deepEqual((await db.query('select kind from public.canonical_incident_history order by id')).rows.map((x) => x.kind), ['created', 'attached', 'attached']);
    assert.equal(await n('select count(*) n from public.alerts'), 0, 'alerts are off by default');
  });

  test('running again creates nothing: no new incident, no new history, no alert', async () => {
    await scenario();
    await go(cfg({ alerts: true }));
    const alerts = await n('select count(*) n from public.alerts');
    assert.equal(alerts, 1);
    const r = await go(cfg({ alerts: true }));
    assert.equal(r.created + r.attached + r.updated + r.escalated + r.reopened, 0);
    assert.equal(await incidents(), 1);
    assert.equal(await n('select count(*) n from public.alerts'), 1);
    assert.equal(await n('select count(*) n from public.canonical_incident_history'), 3);
  });

  test('the alert uses the existing type and severities, is tied to the incident, and names no one', async () => {
    await scenario();
    await go(cfg({ alerts: true }));
    const a = (await db.query('select a.*, i.id as iid from public.alerts a join public.incidents i on i.id = a.incident_id')).rows[0];
    assert.equal(a.type, 'incident_created');
    assert.ok(['info', 'warning', 'critical'].includes(a.severity));
    assert.match(a.message, /^Correlated incident: /);
    assert.doesNotMatch(a.message, /alice|CORP|fp1-|chrome|example\.com/);
  });

  test('more evidence updates the incident and does not notify again', async () => {
    await scenario();
    await go(cfg({ alerts: true }));
    const before = (await db.query("select summary, updated_at from public.incidents where source = 'correlation'")).rows[0];
    await put('network_events', 'network.connection_observed', 200, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    const r = await go(cfg({ alerts: true }));
    assert.equal(r.updated, 1);
    assert.equal(r.created, 0);
    assert.equal(await incidents(), 1);
    assert.equal(await n('select count(*) n from public.alerts'), 1);
    const after = (await db.query("select summary, updated_at from public.incidents where source = 'correlation'")).rows[0];
    assert.notEqual(after.summary, before.summary);
    assert.ok(after.updated_at >= before.updated_at);
  });

  test('a higher severity escalates once, and only once per level', async () => {
    const ids = await scenario();
    await db.exec("update public.canonical_security_events set severity = 'informational'");
    await go(cfg({ alerts: true }));
    assert.equal(await n('select count(*) n from public.alerts'), 1);
    const level = async () => (await db.query('select severity, notified_severity from public.canonical_incident_links')).rows[0];
    const first = await level();
    await db.query("update public.canonical_security_events set severity = 'critical' where event_id = $1", [ids.B]);
    await put('network_events', 'network.connection_observed', 210, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    const r = await go(cfg({ alerts: true }));
    assert.equal(r.escalated, 1);
    const second = await level();
    assert.equal(first.severity, 'high');
    assert.equal(second.severity, 'critical');
    assert.equal(await n('select count(*) n from public.alerts'), 2);
    await put('network_events', 'network.connection_observed', 220, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    await go(cfg({ alerts: true }));
    assert.equal(await n('select count(*) n from public.alerts'), 2);
    assert.equal((await level()).severity, 'critical', 'severity never goes down');
  });

  test('a resolved incident reopens on new evidence; a dismissed one does not', async () => {
    await scenario();
    await go(cfg({ alerts: true }));
    await db.exec("update public.incidents set status = 'resolved', resolution_note = 'checked', updated_at = now()");
    await put('network_events', 'network.connection_observed', 200, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    const r = await go(cfg({ alerts: true }));
    assert.equal(r.reopened, 1);
    assert.equal((await db.query('select status, resolved_by, resolution_note from public.incidents where source = \'correlation\'')).rows[0].status, 'open');
    const h = (await db.query("select detail from public.canonical_incident_history where kind = 'reopened'")).rows[0].detail;
    assert.equal(h.previous_status, 'resolved');
    assert.equal(h.previous_resolution_note, 'checked');
    assert.equal(await n('select count(*) n from public.alerts'), 2);

    await db.exec("update public.incidents set status = 'false_positive'");
    await put('network_events', 'network.connection_observed', 230, { host: 'files.example.com', pid: 100, proc: 'chrome.exe' });
    const r2 = await go(cfg({ alerts: true }));
    assert.equal(r2.reopened, 0);
    assert.equal((await db.query("select status from public.incidents where source = 'correlation'")).rows[0].status, 'false_positive');
    assert.equal(await n('select count(*) n from public.alerts'), 2);
  });

  test('a weak group is not an incident until it becomes strong enough', async () => {
    await put('file_classifications', 'file.classified', 20, { path: P1, cls: 'restricted', sev: 'medium' });
    await put('file_events', 'file.copy', 60, { user: 'CORP\\alice', path: P2, loc: 'usb', meta: { source_path_hash: P1 } });
    await go();
    assert.equal(await incidents(), 0);
    assert.equal(await n("select count(*) n from public.canonical_correlation_groups where strength = 'weak'"), 1);
    await put('usb_device_events', 'usb.connected', 30, { user: 'CORP\\alice', ind: ['class:mass_storage'], sev: 'low' });
    await go();
    assert.equal(await incidents(), 1);
  });

  test('a skipped group is recorded once and not looked at again', async () => {
    await scenario();
    const c = cfg({ rules: { sensitive_file_to_usb: false, sensitive_file_to_browser_upload: false, browser_upload_network_destination: false } });
    const r = await go(c);
    assert.equal(r.skipped, 3);
    assert.equal(await incidents(), 0);
    const again = await decideIncidents({ client, config: c, logger: quiet });
    assert.equal(again.skipped, 0);
    assert.equal(await n("select count(*) n from public.canonical_incident_history where kind = 'skipped'"), 3);
  });

  test('applying the same decision twice, or a stale one, changes nothing', async () => {
    await scenario();
    await correlatePending({ client, logger: quiet });
    const pending = (await client.rpc('canonical_incident_pending', { p_min_strength: 'moderate', p_limit: 10 })).data;
    const d = decideGroup(pending[0], cfg());
    assert.equal((await client.rpc('canonical_incident_apply', { p: d })).data.kind, 'created');
    assert.equal((await client.rpc('canonical_incident_apply', { p: d })).data.skipped, 'already_processed');
    assert.equal((await client.rpc('canonical_incident_apply', { p: { ...decideGroup(pending[1], cfg()), revision: 99 } })).data.skipped, 'stale');
    assert.equal(await incidents(), 1);
  });

  test('existing incident sources, per-source triggers and statuses are untouched', async () => {
    const t = await n("select count(*) n from pg_trigger where not tgisinternal and tgname ~ 'incidentize'");
    assert.equal(t, 12); // including email_dlp_events (0074)
    for (const source of ['usb', 'network', 'screenshot', 'correlation']) {
      await db.query("insert into public.incidents (endpoint_id, source, summary, action_taken, status) values ($1, $2, 'x', 'logged', 'open')", [ep, source]);
    }
    await assert.rejects(db.query("insert into public.incidents (endpoint_id, source, summary, action_taken, status) values ($1, 'bogus', 'x', 'logged', 'open')", [ep]));
    await db.exec("delete from public.incidents where summary = 'x'");
  });

  test('the new tables are readable only by privileged roles; the functions only by the service role', async () => {
    const p = (await db.query(`select
      has_function_privilege('authenticated', 'public.canonical_incident_apply(jsonb)', 'execute') a,
      has_function_privilege('authenticated', 'public.canonical_incident_pending(text, integer)', 'execute') b,
      has_table_privilege('anon', 'public.canonical_incident_history', 'select') c,
      has_table_privilege('authenticated', 'public.canonical_incident_links', 'insert') d`)).rows[0];
    assert.deepEqual(p, { a: false, b: false, c: false, d: false });
    const pol = (await db.query("select count(*) n from pg_policies where tablename like 'canonical_incident_%' and qual like '%admin%auditor%super_admin%'")).rows[0].n;
    assert.equal(Number(pol), 3);
  });

  test('a database error is reported, not thrown', async () => {
    const down = { rpc: async () => ({ data: null, error: { message: 'connection refused' } }) };
    assert.match((await decideIncidents({ client: down, config: cfg(), logger: quiet })).error, /connection refused/);
  });

  test('migration 0080 corrects Phase 5 groups that were strong on user and time alone, and is safe to apply twice', async () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const old = (await createMigratedDb((f) => f < '0080')).db;
    try {
      const e = await createEndpoint(old);
      const mk = (rule) => old.query(`insert into public.canonical_correlation_groups
        (rule_id, rule_version, endpoint_id, identity_status, strength, confidence_score, window_start, window_end, sources, events_total, expires_at, explanation)
        values ($1, 1, $2, 'confirmed', 'strong', 70, now(), now(), array['network'], 5, now(), '{"score":{"limits":[]}}'::jsonb)`, [rule, e]);
      await mk('repeated_violations_cross_module');
      await mk('sensitive_file_to_usb');
      const sql = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0080_canonical_incidents.sql'), 'utf8');
      await old.exec(sql);
      await old.exec(sql);
      const rows = (await old.query('select rule_id, strength, rule_version, explanation from public.canonical_correlation_groups order by rule_id')).rows;
      assert.deepEqual(rows.map((r) => [r.rule_id, r.strength]), [['repeated_violations_cross_module', 'moderate'], ['sensitive_file_to_usb', 'strong']]);
      assert.equal(rows[0].rule_version, 2);
      assert.equal(rows[0].explanation.score.limits.length, 1, 'the note is added once');
    } finally {
      await old.close();
    }
  });
});
