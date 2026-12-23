// Central engine, Phase 2: retry, recovery, late rows, poison rows, replay.
// Synthetic data on the real migrated schema (PGlite).
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { syncSource } = require('../src/lib/central/sync');

const quiet = { warn() {}, error() {}, log() {} };
let db;
let endpointId;
let client;

before(async () => {
  ({ db } = await createMigratedDb());
  endpointId = await createEndpoint(db);
  client = makeRpcClient(db);
});
after(async () => { await db.close(); });
beforeEach(async () => {
  await db.exec(`delete from public.file_events; delete from public.canonical_security_events;
    delete from public.canonical_event_rejections; delete from public.canonical_sync_state;`);
});

const addFile = async (receivedAgo = '0 seconds') => (await db.query(
  `insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at, synced_at)
   values ($1, 'create', 'C:\\x\\' || gen_random_uuid(), 'a', 'desktop', now() - interval '1 hour', now() - $2::interval) returning id`,
  [endpointId, receivedAgo])).rows[0].id;
const run = (extra = {}) => syncSource('file_events', { client, logger: quiet, ...extra });
const one = async (sql) => (await db.query(sql)).rows[0];
const stored = async () => Number((await one('select count(*) n from public.canonical_security_events')).n);

// A client that fails one RPC, as a database outage would.
const failing = (name, error = { message: 'connection refused' }) => ({
  rpc: (fn, args) => (fn === name ? Promise.resolve({ data: null, error }) : client.rpc(fn, args)),
});

describe('central sync', () => {
  test('pages through more rows than one batch', async () => {
    for (let i = 0; i < 5; i += 1) await addFile();
    const r = await run({ batchSize: 2 });
    assert.equal(r.inserted, 5);
    assert.equal(await stored(), 5);
  });

  test('an outage records the failure, keeps the cursor and recovers', async () => {
    await addFile();
    const failed = await run({ client: failing('canonical_ingest_batch') });
    assert.match(failed.error, /connection refused/);
    let state = await one("select * from public.canonical_sync_state where source_table = 'file_events'");
    assert.equal(state.cursor_ts, null);
    assert.equal(state.consecutive_failures, 1);
    assert.equal((await run()).inserted, 1);
    state = await one("select * from public.canonical_sync_state where source_table = 'file_events'");
    assert.equal(state.consecutive_failures, 0);
    assert.equal(state.last_error, null);
  });

  test('a late-committed row behind the cursor is picked up', async () => {
    await addFile();
    await run();
    await addFile('1 minute');
    assert.equal((await run()).inserted, 1);
    await addFile('2 hours');
    assert.equal((await run()).inserted, 0);
    assert.equal((await run({ sweep: true })).inserted, 1);
  });

  test('a row the database refuses is ledgered and does not block the others', async () => {
    const bad = await addFile();
    await addFile();
    const poisoned = {
      rpc: (fn, args) => (fn === 'canonical_ingest_batch' && args.p_events.some((e) => e.source_row_id === bad)
        ? Promise.resolve({ data: null, error: { message: 'check violation', code: '23514' } })
        : client.rpc(fn, args)),
    };
    const r = await run({ client: poisoned });
    assert.equal(r.error, undefined);
    assert.equal(r.inserted, 1);
    assert.equal(r.rejected, 1);
    const ledger = await one('select source_row_id, reason from public.canonical_event_rejections');
    assert.deepEqual(ledger, { source_row_id: bad, reason: 'db_rejected:23514' });

    await db.exec("select public.canonical_sync_replay('file_events')");
    assert.equal((await run()).inserted, 1);
    assert.equal(await stored(), 2);
  });

  test('status reports the backlog before a run', async () => {
    await addFile();
    const row = await one("select * from public.canonical_sync_status() where source_table = 'file_events'");
    assert.equal(Number(row.missing), 1);
  });

  test('unknown sources are refused and the functions are service-role only', async () => {
    const r = await syncSource('endpoints', { client, logger: quiet });
    assert.match(r.error, /unknown canonical source/);
    const p = await one(`select has_function_privilege('authenticated', 'public.canonical_source_batch(text, timestamptz, uuid, integer)', 'execute') a,
      has_table_privilege('authenticated', 'public.canonical_sync_state', 'select') b`);
    assert.deepEqual(p, { a: false, b: false });
  });
});

test('migration 0076 backfills old phishing rows and is safe to apply twice', async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const old = (await createMigratedDb((f) => f < '0076')).db;
  try {
    const ep = await createEndpoint(old);
    await old.query(`insert into public.phishing_url_events (endpoint_id, url, host, browser_process_name, browser_process_id, match_type, blocklist_source, notes, occurred_at)
      values ($1, 'https://evil.example/', 'evil.example', 'msedge.exe', 1, 'blocklist', 'urlhaus', 'n', '2026-01-02T03:04:05Z')`, [ep]);
    const sql = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0076_canonical_sync.sql'), 'utf8');
    await old.exec(sql);
    await old.exec(sql);
    const row = (await old.query('select received_at = occurred_at as same from public.phishing_url_events')).rows[0];
    assert.equal(row.same, true);
  } finally {
    await old.close();
  }
});
