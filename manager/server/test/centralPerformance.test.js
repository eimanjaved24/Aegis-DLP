// Migration 0086: the central stages remember how far they got, survive slow
// databases, and the overview loads in parts. Real migrated schema (PGlite).
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabase } = require('../src/lib/supabaseClient');
const centralRouter = require('../src/routes/central');
const { enrichPending } = require('../src/lib/central/enrichment');
const { linkUebaEvents } = require('../src/lib/central/uebaLink');

const quiet = { warn() {}, error() {}, log() {} };
const FILE = fs.readFileSync(path.join(__dirname, '../../supabase/migrations/0086_canonical_performance.sql'), 'utf8');
const TIMEOUT = { code: '57014', message: 'canceling statement due to statement timeout' };

const helpers = (db, ep) => {
  const q = async (s, p) => (await db.query(s, p)).rows;
  return {
    q,
    // n canonical events stored `ago`; returns their source row ids
    events: (n, ago = '10 minutes') => q(`insert into public.canonical_security_events (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, normalized_at, endpoint_id, user_attribution, attribution_basis, attribution_confidence)
      select gen_random_uuid(), 'file_activity', 'file_events', gen_random_uuid(), 'file.modify', now() - $2::interval, now() - $2::interval, $1, 'unresolved', 'not_reported', 'none' from generate_series(1, ${n}) returning event_id, source_row_id`, [ep, ago]),
    ueba: (rowId, ago = '10 minutes') => q(`insert into public.ueba_events (identity_source, event_type, activity_category, occurred_at, source, source_event_id, created_at)
      values ('unresolved', 'file.modify', 'file_access', now() - $2::interval, 'file_events', $1, now() - $2::interval)`, [String(rowId), ago]),
    count: async (t) => (await q(`select count(*)::int n from public.${t}`))[0].n,
    cursor: async (s) => (await q('select cursor_ts from public.canonical_stage_cursors where stage = $1', [s]))[0]?.cursor_ts,
  };
};

describe('stages continue where they stopped', () => {
  let db; let h; let client;
  before(async () => { ({ db } = await createMigratedDb()); h = helpers(db, await createEndpoint(db)); client = makeRpcClient(db); });
  after(() => db.close());

  test('enrichment: many events with the same time are all done, once, in small batches', async () => {
    await h.events(1200);
    assert.equal((await enrichPending({ client, batchSize: 500, logger: quiet })).enriched, 1200);
    assert.equal(await h.count('canonical_event_enrichments'), 1200);
    assert.ok(await h.cursor('enrich'));
    assert.equal((await enrichPending({ client, logger: quiet })).enriched, 0);
    await h.events(3, '5 minutes');
    assert.equal((await enrichPending({ client, logger: quiet })).enriched, 3);
  });
  test('an event that becomes visible a little late is not skipped', async () => {
    await h.events(1, '0 seconds');
    await enrichPending({ client, settleSeconds: 0, logger: quiet });
    await h.events(1, '30 seconds'); // older than the one already done
    assert.equal((await enrichPending({ client, settleSeconds: 0, logger: quiet })).enriched, 1);
    assert.ok(Date.now() - new Date(await h.cursor('enrich')).getTime() >= 59000);
  });
  test('UEBA link: works whichever side arrives first, and ignores ids that are not UUIDs', async () => {
    const [a, b] = await h.events(2, '4 minutes');
    await h.ueba(a.source_row_id, '4 minutes');
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 1);
    await h.events(5, '2 minutes'); await linkUebaEvents({ client, logger: quiet }); // the event cursor is now past b
    await h.ueba(b.source_row_id, '90 seconds'); await h.ueba('row-7', '90 seconds');
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 1);
    assert.equal(await h.count('canonical_ueba_links'), 2);
    assert.equal((await linkUebaEvents({ client, logger: quiet })).linked, 0);
  });
  test('the positions are not readable by users', async () => {
    const r = (await h.q(`select has_table_privilege('anon','public.canonical_stage_cursors','select') a, has_table_privilege('authenticated','public.canonical_stage_cursors','select') b,
      has_function_privilege('authenticated','public.canonical_soc_overview_core()','execute') c, has_table_privilege('service_role','public.canonical_stage_cursors','update') d`))[0];
    assert.deepEqual(r, { a: false, b: false, c: false, d: true });
  });
});

test('upgrade: a half-processed database is picked up at the oldest open event; running the file twice is safe', async () => {
  const { db } = await createMigratedDb((f) => f < '0086');
  const h = helpers(db, await createEndpoint(db)); const client = makeRpcClient(db);
  await h.events(20, '3 hours'); await db.query('select public.canonical_enrich_batch(1000, 60)');
  await h.events(30, '1 hour');
  await db.exec(FILE); await db.exec(FILE);
  assert.ok(Math.abs(Date.now() - new Date(await h.cursor('enrich')).getTime() - 3600000) < 60000);
  assert.equal((await enrichPending({ client, logger: quiet })).enriched, 30);
  assert.equal(await h.count('canonical_event_enrichments'), 50);
  await db.close();
});

describe('a slow database', () => {
  test('a cancelled statement is retried with a smaller batch', async () => {
    const asked = [];
    const slow = { rpc: async (_f, a) => { asked.push(a.p_limit); return a.p_limit > 100 ? { data: null, error: TIMEOUT } : { data: asked.length > 4 ? 0 : a.p_limit, error: null }; } };
    const r = await enrichPending({ client: slow, batchSize: 1000, logger: quiet });
    assert.equal(r.error, undefined);
    assert.deepEqual(asked, [1000, 250, 62, 62, 62]);
    assert.equal(r.enriched, 124);
  });
  test('it gives up after the smallest batch, and other errors are not retried', async () => {
    let n = 0;
    assert.match((await linkUebaEvents({ client: { rpc: async () => { n += 1; return { data: null, error: TIMEOUT }; } }, logger: quiet })).error, /timeout/);
    assert.ok(n > 1 && n < 8);
    n = 0;
    await linkUebaEvents({ client: { rpc: async () => { n += 1; return { data: null, error: { message: 'denied' } }; } }, logger: quiet });
    assert.equal(n, 1);
  });
});

describe('overview', () => {
  let db; let h; let server; let url; let calls; let fail;
  const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
  const get = async () => { const r = await fetch(url, { headers: { authorization: `Bearer ${jwt.sign({ sub: 'u', aal: 'aal2' }, 'x')}` } }); return { status: r.status, body: await r.json() }; };
  before(async () => {
    ({ db } = await createMigratedDb()); h = helpers(db, await createEndpoint(db)); await h.events(4);
    const real = makeRpcClient(db);
    supabase.auth.getUser = async () => ({ data: { user: { id: 'u', email: 'a@example.test' } }, error: null });
    supabase.from = () => { const c = { select: () => c, eq: () => c, maybeSingle: async () => ({ data: { role: 'admin' }, error: null }) }; return c; };
    supabase.rpc = async (f, a) => { calls.push(f); return fail[f] ? { data: null, error: fail[f] } : real.rpc(f, a); };
    const app = express(); app.use('/api', centralRouter);
    await new Promise((r) => { server = app.listen(0, r); }); url = `http://127.0.0.1:${server.address().port}/api/central/overview`;
  });
  after(async () => { Object.assign(supabase, { from: original.from, rpc: original.rpc }); supabase.auth.getUser = original.getUser; server.closeAllConnections(); server.close(); await db.close(); });
  beforeEach(() => { calls = []; fail = {}; centralRouter.clearOverviewCache(); });

  test('same content as the single function; counts what is waiting', async () => {
    const { body } = await get();
    const whole = (await makeRpcClient(db).rpc('canonical_soc_overview')).data;
    assert.deepEqual(Object.keys(body).filter((k) => k !== 'unavailable').sort(), Object.keys(whole).sort());
    for (const k of ['pipeline', 'severity_24h', 'attribution_24h', 'incidents', 'rejections']) assert.deepEqual(body[k], whole[k], k);
    assert.equal(body.sources.length, 14);
    assert.deepEqual([body.pipeline.events_24h, body.pipeline.unclassified, body.pipeline.unenriched], [4, 4, 4]);
  });
  test('several viewers cause one load', async () => {
    await Promise.all([get(), get(), get()]); await get();
    assert.equal(calls.filter((c) => c === 'canonical_soc_overview_core').length, 1);
  });
  test('one slow part is named, the rest is shown, and trying again loads it', async () => {
    fail = { canonical_ueba_link_status: TIMEOUT };
    const r = await get();
    assert.equal(r.status, 200); assert.deepEqual(r.body.unavailable, ['ueba_link']); assert.equal(r.body.sources.length, 14);
    fail = {};
    assert.deepEqual((await get()).body.unavailable, []);
  });
  test('without migration 0086 the old function is used', async () => {
    fail = { canonical_soc_overview_core: { code: 'PGRST202', message: 'not found' } };
    assert.equal((await get()).status, 200);
    assert.ok(calls.includes('canonical_soc_overview'));
  });
});
