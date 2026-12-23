// Outbound e-mail events in the central engine (migration 0090): upgrade of a
// database that already runs the engine, then source row -> timeline ->
// correlation with the same user's print. Synthetic data on the real migrated
// schema (PGlite).
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const fx = require('./helpers/centralFixtures');
const { syncSource } = require('../src/lib/central/sync');
const { classifyPending } = require('../src/lib/central/classification');
const { correlatePending } = require('../src/lib/central/correlation');

const SQL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0090_canonical_email_dlp_source.sql'), 'utf8');
const quiet = { warn() {}, error() {}, log() {} };
const ago = (sec) => new Date(Date.now() - sec * 1000).toISOString();
const NOBODY = { user_attribution: null, user_name: null, user_sid: null, windows_session_id: null };

describe('outbound e-mail source on an engine that is already running', () => {
  let db; let ep; let client;
  const q = async (sql, p) => (await db.query(sql, p)).rows;
  const checks = () => q(`select conrelid::regclass::text t, conname, pg_get_constraintdef(oid) d from pg_constraint
    where contype = 'c' and conrelid in ('public.canonical_security_events'::regclass, 'public.canonical_event_rejections'::regclass,
      'public.canonical_correlation_groups'::regclass, 'public.email_dlp_events'::regclass) order by 1, 2`);
  const add = (o) => fx.insertRow(db, 'email_dlp_events', fx.emailRow(ep, { occurred_at: ago(60), ...o }));
  const sync = (t) => syncSource(t, { client, logger: quiet });

  before(async () => {
    ({ db } = await createMigratedDb((f) => f < '0090'));
    ep = await createEndpoint(db);
    client = makeRpcClient(db);
  });
  after(async () => { await db.close(); });

  test('before 0090 only the e-mail sync fails, and nothing is lost', async () => {
    const old = fx.emailRow(ep, { ...NOBODY, occurred_at: ago(60) });
    for (const k of Object.keys(NOBODY)) delete old[k]; // as an older manager stores it
    await fx.insertRow(db, 'email_dlp_events', old);
    assert.match((await sync('email_dlp_events')).error, /unknown canonical source/);
    assert.equal((await sync('usb_device_events')).error, undefined);
  });

  test('0090 widens the engine checks and is safe to run twice', async () => {
    const old = await checks();
    await db.exec(SQL);
    const once = await checks();
    await db.exec(SQL);
    assert.deepEqual(await checks(), once);
    const before = new Map(old.map((c) => [`${c.t} ${c.conname}`, c.d]));
    const changed = once.filter((c) => before.has(`${c.t} ${c.conname}`) && before.get(`${c.t} ${c.conname}`) !== c.d).map((c) => c.conname);
    assert.deepEqual(changed.sort(), ['canonical_correlation_groups_sources_check', 'canonical_event_rejections_source_table_check',
      'canonical_events_table_module', 'canonical_security_events_source_module_check', 'canonical_security_events_source_table_check']);
    const added = once.filter((c) => !before.has(`${c.t} ${c.conname}`));
    assert.ok(added.length > 0 && added.every((c) => c.t.endsWith('email_dlp_events')), 'new checks are only on the user columns');
    assert.equal(once.length, old.length + added.length, 'no check is lost');
    for (const role of ['anon', 'authenticated']) {
      const [p] = await q(`select has_function_privilege($1, 'public.canonical_sync_clock(text)', 'execute') a,
        has_function_privilege($1, 'public.canonical_sync_status(timestamptz)', 'execute') b`, [role]);
      assert.deepEqual(p, { a: false, b: false }, role);
    }
  });

  test('a user name needs an attribution', async () => {
    const row = { ...fx.emailRow(ep, NOBODY), user_name: 'CORP\\bob' };
    await assert.rejects(fx.insertRow(db, 'email_dlp_events', row), /user_attribution_consistent/);
  });

  test('the waiting row and new rows are stored once, with their severity', async () => {
    await add({ ...NOBODY, channel: 'pickup_folder', decision: 'released', decision_reason: 'trusted_recipients', untrusted_domains: [], quarantine_id: null });
    assert.equal((await sync('email_dlp_events')).error, undefined);
    await syncSource('email_dlp_events', { client, logger: quiet, sweep: true });
    assert.deepEqual(await q('select reason from public.canonical_event_rejections'), []);
    await classifyPending({ client, logger: quiet });
    assert.deepEqual(await q('select event_type, severity, user_attribution from public.canonical_security_events order by event_type'), [
      { event_type: 'email.blocked', severity: 'medium', user_attribution: 'device_level' },
      { event_type: 'email.released', severity: 'informational', user_attribution: 'device_level' },
    ]);
    const [s] = await q("select * from public.canonical_sync_status() where source_table = 'email_dlp_events'");
    assert.deepEqual([Number(s.source_rows), Number(s.canonical), Number(s.missing)], [2, 2, 0]);
  });

  test('a blocked Gmail message joins the same user\'s blocked prints', async () => {
    const id = await add({ occurred_at: ago(20) });
    for (const sec of [25, 15]) {
      await db.query(`insert into public.print_events (endpoint_id, outcome, document_name, printer_name, user_name, occurred_at)
        values ($1, 'blocked', 'Payroll', 'HP LaserJet', $2, $3)`, [ep, fx.USER, ago(sec)]);
    }
    for (const t of ['email_dlp_events', 'print_events']) assert.equal((await sync(t)).error, undefined, t);
    await classifyPending({ client, logger: quiet });
    assert.equal((await correlatePending({ client, logger: quiet })).error, undefined);
    const groups = await q(`select g.sources from public.canonical_correlation_groups g
      join public.canonical_correlation_evidence v on v.group_id = g.group_id
      join public.canonical_security_events e on e.event_id = v.event_id
      where g.rule_id = 'repeated_violations_cross_module' and e.source_row_id = $1`, [id]);
    assert.equal(groups.length, 1);
    assert.deepEqual([...groups[0].sources].sort(), ['email_dlp', 'print']);
  });
});
