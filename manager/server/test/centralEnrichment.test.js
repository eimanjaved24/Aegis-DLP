// Central engine, Phase 3: enrichment on the real migrated schema (PGlite).
// SYNTHETIC test data.
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { syncSource } = require('../src/lib/central/sync');
const { enrichPending } = require('../src/lib/central/enrichment');

const quiet = { warn() {}, error() {}, log() {} };
let db;
let ep;
let client;

before(async () => {
  ({ db } = await createMigratedDb());
  ep = await createEndpoint(db);
  client = makeRpcClient(db);
});
after(async () => { await db.close(); });
beforeEach(async () => {
  await db.exec(`delete from public.file_events; delete from public.canonical_security_events;
    delete from public.canonical_sync_state; delete from public.user_sessions;
    delete from public.endpoint_asset_context; delete from public.phishing_url_events;`);
});

const event = async () => {
  await db.query(`insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at)
    values ($1, 'create', 'C:\\x\\a', 'a', 'desktop', now() - interval '5 minutes')`, [ep]);
  await syncSource('file_events', { client, logger: quiet });
};
const session = (name, sid, winId = 1, lastAgo = '0 seconds') => db.query(
  `insert into public.user_sessions (endpoint_id, session_key, windows_session_id, user_sid, user_name, session_kind,
     started_at, start_confidence, first_seen_at, state, state_at, last_event_at)
   values ($1, gen_random_uuid(), $2, $3, $4, 'console', now() - interval '3 hours', 'confirmed',
     now() - interval '3 hours', 'active', now() - $5::interval, now() - $5::interval)`, [ep, winId, sid, name, lastAgo]);
const enrich = () => enrichPending({ client, settleSeconds: 0, logger: quiet });
const snapshot = async () => (await db.query('select snapshot from public.canonical_event_enrichments')).rows[0].snapshot;

describe('central enrichment', () => {
  test('missing context is listed as unavailable, not invented', async () => {
    await event();
    assert.equal((await enrich()).enriched, 1);
    const s = await snapshot();
    assert.equal(s.asset, null);
    assert.equal(s.domain_reputation, null);
    assert.equal(s.user.attribution, 'unresolved');
    assert.equal(s.user.reason, 'no_matching_session');
    for (const k of ['owner', 'department', 'criticality', 'ip_reputation']) assert.ok(s.unavailable.includes(k), k);
  });

  test('one active session gives a low-confidence inferred user; the event is unchanged', async () => {
    await session('CORP\\alice', 'S-1-5-21-1-2-3-1001');
    await event();
    await enrich();
    const s = await snapshot();
    assert.equal(s.user.user_name, 'CORP\\alice');
    assert.equal(s.user.attribution, 'inferred');
    assert.equal(s.user.confidence, 'low');
    const c = (await db.query('select user_attribution, user_id from public.canonical_security_events')).rows[0];
    assert.deepEqual(c, { user_attribution: 'unresolved', user_id: null });
  });

  test('two active users stay unresolved', async () => {
    await session('CORP\\alice', 'S-1-5-21-1-2-3-1001', 1);
    await session('CORP\\bob', 'S-1-5-21-1-2-3-1002', 2);
    await event();
    await enrich();
    assert.equal((await snapshot()).user.reason, 'several_users_active');
  });

  test('a stale open session is not used', async () => {
    await session('CORP\\alice', 'S-1-5-21-1-2-3-1001', 1, '2 hours');
    await event();
    await enrich();
    assert.equal((await snapshot()).user.attribution, 'unresolved');
  });

  test('asset context and a listed domain are added, and the snapshot is kept', async () => {
    await db.query(`insert into public.endpoint_asset_context (endpoint_id, department, criticality) values ($1, 'Finance', 'high')`, [ep]);
    await db.query(`insert into public.phishing_url_events (endpoint_id, url, host, browser_process_name, browser_process_id, match_type, blocklist_source, notes, occurred_at)
      values ($1, 'https://evil.example/', 'evil.example', 'msedge.exe', 1, 'blocklist', 'urlhaus', 'n', now() - interval '1 hour')`, [ep]);
    await event();
    await db.exec("update public.canonical_security_events set destination_host = 'evil.example'");
    await enrich();
    let s = await snapshot();
    assert.equal(s.asset.department, 'Finance');
    assert.equal(s.asset.criticality, 'high');
    assert.equal(s.domain_reputation.list, 'urlhaus');
    await db.exec("update public.endpoint_asset_context set department = 'HR'");
    assert.equal((await enrich()).enriched, 0);
    s = await snapshot();
    assert.equal(s.asset.department, 'Finance');
  });

  test('new events wait for the settle time; a database error is reported', async () => {
    await event();
    assert.equal((await enrichPending({ client, logger: quiet })).enriched, 0);
    const down = { rpc: async () => ({ data: null, error: { message: 'connection refused' } }) };
    assert.match((await enrichPending({ client: down, logger: quiet })).error, /connection refused/);
  });

  test('only the service role can enrich; asset context is not writable by users', async () => {
    const p = (await db.query(`select
      has_function_privilege('authenticated', 'public.canonical_enrich_batch(integer, integer, integer)', 'execute') a,
      has_table_privilege('authenticated', 'public.endpoint_asset_context', 'insert') b,
      has_table_privilege('anon', 'public.canonical_event_enrichments', 'select') c`)).rows[0];
    assert.deepEqual(p, { a: false, b: false, c: false });
  });
});
