// Webcam events in the central engine (migration 0085): upgrade of a database
// that already runs the engine, then source row -> timeline -> correlation.
// Synthetic data on the real migrated schema (PGlite).
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const fx = require('./helpers/centralFixtures');
const { toWebcamRow } = require('../src/lib/webcamSecurity');
const { syncSource } = require('../src/lib/central/sync');
const { classifyPending } = require('../src/lib/central/classification');
const { correlatePending } = require('../src/lib/central/correlation');

const SQL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0085_canonical_webcam_source.sql'), 'utf8');
const quiet = { warn() {}, error() {}, log() {} };
const ago = (sec) => new Date(Date.now() - sec * 1000).toISOString();
const detection = (o = {}) => {
  const t = o.occurred_at || ago(60);
  return fx.webcamEvent({ occurred_at: t, first_seen_at: t, last_seen_at: t, ...o });
};
const status = (type, reason) => detection({
  event_type: type, detection_class: null, confidence: null, model_name: null, model_version: null, detection_source: 'agent',
  status_reason: reason, recurrence_count: null, first_seen_at: null, last_seen_at: null,
});

describe('webcam source on an engine that is already running', () => {
  let db; let ep; let client;
  const q = async (sql, p) => (await db.query(sql, p)).rows;
  const checks = () => q(`select conrelid::regclass::text t, conname, pg_get_constraintdef(oid) d from pg_constraint
    where contype = 'c' and conrelid in ('public.canonical_security_events'::regclass, 'public.canonical_event_rejections'::regclass,
      'public.canonical_correlation_groups'::regclass) order by 1, 2`);
  const add = (e) => fx.insertRow(db, 'webcam_events', toWebcamRow(ep, e));

  before(async () => {
    ({ db } = await createMigratedDb((f) => f < '0085'));
    ep = await createEndpoint(db);
    client = makeRpcClient(db);
  });
  after(async () => { await db.close(); });

  test('before 0085 only the webcam sync fails, and nothing is lost', async () => {
    await add(detection());
    const r = await syncSource('webcam_events', { client, logger: quiet });
    assert.match(r.error, /unknown canonical source/);
    assert.equal((await syncSource('usb_device_events', { client, logger: quiet })).error, undefined);
    assert.equal((await q('select count(*)::int n from public.webcam_events'))[0].n, 1);
  });

  test('0085 widens the existing checks in place and is safe to run twice', async () => {
    const old = await checks();
    await db.exec(SQL);
    const once = await checks();
    await db.exec(SQL);
    assert.deepEqual(await checks(), once);
    assert.deepEqual(once.map((c) => c.conname), old.map((c) => c.conname), 'no check is added, renamed or left behind');
    const changed = once.filter((c, i) => c.d !== old[i].d).map((c) => c.conname);
    assert.deepEqual(changed.sort(), ['canonical_correlation_groups_sources_check', 'canonical_event_rejections_source_table_check',
      'canonical_events_table_module', 'canonical_security_events_source_module_check', 'canonical_security_events_source_table_check']);
    for (const role of ['anon', 'authenticated']) {
      const [p] = await q(`select has_function_privilege($1, 'public.canonical_sync_clock(text)', 'execute') a,
        has_function_privilege($1, 'public.canonical_sync_status(timestamptz)', 'execute') b`, [role]);
      assert.deepEqual(p, { a: false, b: false }, role);
    }
  });

  test('the waiting row and new rows are stored once, with their severity', async () => {
    await add(status('webcam_unavailable', 'camera_not_opened'));
    await add(status('webcam_monitoring_started', null));
    const r = await syncSource('webcam_events', { client, logger: quiet });
    assert.equal(r.error, undefined);
    await syncSource('webcam_events', { client, logger: quiet, sweep: true });
    assert.deepEqual(await q('select reason from public.canonical_event_rejections'), []);
    await classifyPending({ client, logger: quiet });
    const rows = await q('select event_type, severity, user_id, user_attribution from public.canonical_security_events order by event_type');
    const user = { user_id: fx.USER.toLowerCase(), user_attribution: 'inferred' };
    assert.deepEqual(rows, [
      { event_type: 'webcam.monitoring_started', severity: 'informational', ...user },
      { event_type: 'webcam.phone_detected', severity: 'medium', ...user },
      { event_type: 'webcam.unavailable', severity: 'low', ...user },
    ]);
    const [s] = await q("select * from public.canonical_sync_status() where source_table = 'webcam_events'");
    assert.deepEqual([Number(s.source_rows), Number(s.canonical), Number(s.missing)], [3, 3, 0]);
  });

  test('a webcam row cannot claim another module', async () => {
    await assert.rejects(q("update public.canonical_security_events set source_module = 'usb' where source_table = 'webcam_events'"), /canonical_events_table_module/);
  });

  test('the screen blackout column, once it exists, is carried', async () => {
    await db.exec('alter table public.webcam_events add column if not exists screen_blackout boolean');
    const id = await add(detection({ occurred_at: ago(30), mode: 'blackout' }));
    await db.query('update public.webcam_events set screen_blackout = true where id = $1', [id]);
    await syncSource('webcam_events', { client, logger: quiet });
    const [e] = await q('select risk_indicators, metadata from public.canonical_security_events where source_row_id = $1', [id]);
    assert.ok(e.risk_indicators.includes('blocked'));
    assert.equal(e.metadata.screen_blackout, true);
  });

  test('a detection that raised an incident joins a correlated incident with the same user\'s other violations', async () => {
    const id = await add(detection({ occurred_at: ago(20) }));
    assert.ok((await q('select incident_id from public.webcam_events where id = $1', [id]))[0].incident_id, 'the webcam trigger raised its own incident');
    for (const sec of [25, 15]) {
      await db.query(`insert into public.print_events (endpoint_id, outcome, document_name, printer_name, user_name, occurred_at)
        values ($1, 'blocked', 'Payroll', 'HP LaserJet', $2, $3)`, [ep, fx.USER, ago(sec)]);
    }
    for (const t of ['webcam_events', 'print_events']) assert.equal((await syncSource(t, { client, logger: quiet })).error, undefined, t);
    await classifyPending({ client, logger: quiet });
    assert.equal((await correlatePending({ client, logger: quiet })).error, undefined);
    const groups = await q(`select g.sources from public.canonical_correlation_groups g
      join public.canonical_correlation_evidence v on v.group_id = g.group_id
      join public.canonical_security_events e on e.event_id = v.event_id
      where g.rule_id = 'repeated_violations_cross_module' and e.source_row_id = $1`, [id]);
    assert.equal(groups.length, 1);
    assert.deepEqual([...groups[0].sources].sort(), ['print', 'webcam']);
  });
});
