// UEBA foundation against the REAL migrated schema (PGlite, every migration
// through 0044 applied): persistence, the sync, duplicate handling, time-range
// / category / hour / day queries, pagination, privacy of what is stored, and
// data-quality behaviour. Nothing touches a real or shared database.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient, seed } = require('./helpers/uebaDb');
const { syncSource, syncAll } = require('../src/lib/ueba/sync');
const repo = require('../src/lib/ueba/repository');
const { SOURCES } = require('../src/lib/ueba/constants');

const NOW = new Date('2026-10-06T12:00:00.000Z');
const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';

let db;
let client;
let endpoint;

async function insertFile(at, user, type = 'create', ep = endpoint) {
  return (await db.query(
    `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, user_name)
     values ($1, $2, 'C:\\p\\f.docx', 'f.docx', 'docx', 'documents', $3, $4) returning id`,
    [ep, type, at, user])).rows[0].id;
}
async function insertClipboard(at, user) {
  return (await db.query(
    `insert into public.clipboard_events (endpoint_id, event_type, finding_kind, content_kind, detection_type, masked_value, confidence, risk_score, user_name, occurred_at)
     values ($1, 'copy', 'pii', 'text', 'card_number', '4111********1111', 0.9, 80, $2, $3) returning id`,
    [endpoint, user, at])).rows[0].id;
}
const count = async (sql, p = []) => Number((await db.query(sql, p)).rows[0].n);
async function reset() {
  await db.exec('delete from public.ueba_events; delete from public.ueba_sync_state;');
  for (const t of ['file_events', 'print_events', 'browser_upload_events', 'pii_scan_events', 'phishing_url_events', 'clipboard_events', 'screen_text_events']) {
    await db.exec(`delete from public.${t}`);
  }
}
const sync = (opts = {}) => syncAll({ client, now: NOW, ...opts });

before(async () => {
  ({ db } = await createMigratedDb());
  client = makeRpcClient(db);
  endpoint = await createEndpoint(db);
});
after(async () => { await db.close(); });

describe('migration 0044 (UEBA foundation)', () => {
  test('is present and applies on top of the existing schema', () => {
    // Later UEBA migrations (0045 baselines) build on it; it must stay in the chain.
    assert.ok(migrationFiles().includes('0044_ueba_foundation.sql'));
  });

  test('creates the tables, the lookup indexes and the functions', async () => {
    const idx = (await db.query(`select indexname from pg_indexes where tablename = 'ueba_events'`)).rows.map((r) => r.indexname);
    for (const i of ['ueba_events_user_time_idx', 'ueba_events_user_category_time_idx', 'ueba_events_user_type_time_idx', 'ueba_events_device_time_idx', 'ueba_events_time_idx', 'ueba_events_source_unique']) {
      assert.ok(idx.includes(i), `missing index ${i}`);
    }
    const fns = (await db.query(`select proname from pg_proc where proname like 'ueba_%'`)).rows.map((r) => r.proname);
    for (const f of ['ueba_cursor', 'ueba_source_batch', 'ueba_ingest_batch', 'ueba_list_events', 'ueba_activity_buckets']) {
      assert.ok(fns.includes(f), `missing function ${f}`);
    }
  });

  test('anon/authenticated cannot execute the functions or read sync state', async () => {
    const r = await db.query(
      `select has_function_privilege('anon', 'public.ueba_list_events(timestamptz,timestamptz,text,text,text,uuid,text,integer,timestamptz,uuid)', 'execute') as anon_fn,
              has_function_privilege('authenticated', 'public.ueba_ingest_batch(text,jsonb,timestamptz,uuid,integer,text)', 'execute') as auth_fn,
              has_function_privilege('service_role', 'public.ueba_ingest_batch(text,jsonb,timestamptz,uuid,integer,text)', 'execute') as svc_fn,
              has_table_privilege('anon', 'public.ueba_events', 'select') as anon_tbl,
              has_table_privilege('authenticated', 'public.ueba_sync_state', 'select') as auth_state`);
    assert.deepEqual(r.rows[0], { anon_fn: false, auth_fn: false, svc_fn: true, anon_tbl: false, auth_state: false });
  });

  test('table constraints reject bad categories, inconsistent identity and oversize metadata', async () => {
    const base = `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id, metadata) values `;
    await assert.rejects(db.query(base + `('a', 'event', 'file.create', 'not_a_category', now(), 'file_events', 'c1', '{}')`));
    await assert.rejects(db.query(base + `(null, 'event', 'file.create', 'file_access', now(), 'file_events', 'c2', '{}')`));
    await assert.rejects(db.query(base + `('a', 'unresolved', 'file.create', 'file_access', now(), 'file_events', 'c3', '{}')`));
    await assert.rejects(db.query(base + `('a', 'event', 'bad type', 'file_access', now(), 'file_events', 'c4', '{}')`));
    await assert.rejects(db.query(base + `('a', 'event', 'file.create', 'file_access', now(), 'nope', 'c5', '{}')`));
    await assert.rejects(db.query(base + `('a', 'event', 'file.create', 'file_access', now(), 'file_events', 'c6', '${JSON.stringify({ x: 'y'.repeat(3000) })}')`));
    assert.equal(await count(`select count(*) n from public.ueba_events`), 0);
  });
});

describe('sync: persistence and event mapping', () => {
  before(reset);

  test('every source is normalized and persisted with the right category and user', async () => {
    await seed(db, endpoint, { user: 'ACME\\Alice' });
    const results = await sync();
    assert.deepEqual(results.map((r) => r.source), SOURCES);
    // The two 0058 sources (user activity, USB) are not seeded here; they have
    // their own end-to-end test (userActivityUeba.test.js).
    const seeded = results.filter((r) => !['user_activity_events', 'usb_device_events'].includes(r.source));
    assert.equal(seeded.length, 7);
    assert.ok(seeded.every((r) => !r.error && r.read === 1 && r.inserted === 1 && r.rejected === 0), JSON.stringify(results));
    assert.ok(results.every((r) => !r.error), JSON.stringify(results));

    const rows = (await db.query(`select * from public.ueba_events order by source`)).rows;
    assert.equal(rows.length, 7);
    const by = Object.fromEntries(rows.map((r) => [r.source, r]));
    assert.equal(by.file_events.activity_category, 'file_access');
    assert.equal(by.file_events.user_id, ALICE);
    assert.equal(by.file_events.file_category, 'desktop');
    assert.equal(by.file_events.file_extension, 'docx');
    assert.equal(by.clipboard_events.activity_category, 'clipboard_activity');
    assert.equal(by.print_events.event_type, 'print.blocked');
    assert.equal(by.print_events.success, false);
    assert.equal(by.screen_text_events.application_name, 'excel.exe');
    assert.equal(by.browser_upload_events.application_name, 'chrome.exe');
    assert.equal(by.device_id === undefined, true);
    for (const r of rows) {
      assert.equal(r.device_id, endpoint);
      assert.equal(r.normalizer_version, 1);
      assert.ok(r.created_at);
    }
  });

  test('sources with no user are stored as unresolved, not discarded or guessed', async () => {
    const rows = (await db.query(`select source, user_id, identity_source, quality_flags from public.ueba_events where identity_source = 'unresolved' order by source`)).rows;
    assert.deepEqual(rows.map((r) => r.source), ['browser_upload_events', 'phishing_url_events', 'pii_scan_events']);
    assert.ok(rows.every((r) => r.user_id === null && r.quality_flags.includes('user_unresolved')));
  });

  test('no paths, file names, document names, URLs or masked values are stored anywhere in the row', async () => {
    const rows = (await db.query(`select * from public.ueba_events`)).rows;
    // The identifier columns are random UUIDs, which by chance contain '4111'
    // (e.g. 'd74e6aa1-bf14-4111-...'), so a raw substring scan failed about
    // once in 150 runs. A value that IS a whole UUID can only hold hex digits
    // and hyphens: it cannot carry a path, name, URL or masked value. So
    // assert the identifiers really are UUIDs, blank exactly-UUID values, and
    // scan everything else in the row as before.
    const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    for (const r of rows) {
      for (const col of ['event_id', 'device_id', 'source_event_id']) {
        assert.match(String(r[col]), UUID, `${col} is not a UUID`);
      }
    }
    const all = JSON.stringify(rows, (k, v) => (typeof v === 'string' && UUID.test(v) ? '<uuid>' : v));
    for (const leaked of ['secret-plan', 'Users', 'Payroll', 'a.xlsx', 'cards.txt', 'evil.example', 'token=abc', '4111', '********']) {
      assert.ok(!all.includes(leaked), `stored ${leaked}`);
    }
  });

  test('the source tables are left untouched (read-only sync)', async () => {
    assert.equal(await count(`select count(*) n from public.file_events`), 1);
    assert.equal(await count(`select count(*) n from public.clipboard_events`), 1);
  });
});

describe('sync: duplicates, cursor, batching, late rows', () => {
  before(reset);

  test('re-running the sync inserts nothing new', async () => {
    for (let i = 0; i < 5; i += 1) await insertFile(`2026-10-05T0${i}:00:00Z`, 'ACME\\Alice');
    const first = await syncSource('file_events', { client, now: NOW });
    assert.equal(first.inserted, 5);
    const again = await syncSource('file_events', { client, now: NOW });
    assert.equal(again.inserted, 0);
    assert.equal(await count(`select count(*) n from public.ueba_events`), 5);
  });

  test('the cursor advances and never rewinds, even when the overlap re-reads old rows', async () => {
    const s1 = (await db.query(`select cursor_ts, cursor_id, rows_synced from public.ueba_sync_state where source = 'file_events'`)).rows[0];
    assert.ok(s1.cursor_ts && s1.cursor_id);
    await syncSource('file_events', { client, now: NOW });
    const s2 = (await db.query(`select cursor_ts, cursor_id, rows_synced from public.ueba_sync_state where source = 'file_events'`)).rows[0];
    assert.equal(new Date(s2.cursor_ts).getTime(), new Date(s1.cursor_ts).getTime());
    assert.equal(s2.cursor_id, s1.cursor_id);
    assert.equal(Number(s2.rows_synced), 5);
  });

  test('a duplicate sent straight to the ingest function is a no-op', async () => {
    const ev = { user_id: ALICE, identity_source: 'event', device_id: endpoint, event_type: 'file.create', activity_category: 'file_access', occurred_at: '2026-10-05T10:00:00Z', source_event_id: 'dup-1', metadata: {}, quality_flags: [], normalizer_version: 1 };
    const a = await client.rpc('ueba_ingest_batch', { p_source: 'file_events', p_events: [ev, ev], p_cursor_ts: null, p_cursor_id: null, p_rejected: 0, p_error: null });
    const b = await client.rpc('ueba_ingest_batch', { p_source: 'file_events', p_events: [ev], p_cursor_ts: null, p_cursor_id: null, p_rejected: 0, p_error: null });
    assert.equal(a.data.inserted, 1);
    assert.equal(b.data.inserted, 0);
    await db.exec(`delete from public.ueba_events where source_event_id = 'dup-1'`);
  });

  test('large backlogs are read in bounded batches across runs', async () => {
    await reset();
    for (let i = 0; i < 7; i += 1) await insertFile(`2026-10-05T0${i}:30:00Z`, 'ACME\\Alice');
    const run1 = await syncSource('file_events', { client, now: NOW, batchSize: 2, maxBatches: 2 });
    assert.equal(run1.read, 4, 'a run reads at most maxBatches x batchSize rows');
    assert.equal(await count(`select count(*) n from public.ueba_events`), 4);
    const run2 = await syncSource('file_events', { client, now: NOW, batchSize: 2, maxBatches: 2 });
    assert.equal(run2.inserted, 3);
    assert.equal(await count(`select count(*) n from public.ueba_events`), 7);
  });

  test('a row that lands just behind the cursor (committed out of order) is still picked up', async () => {
    const id = (await db.query(
      `insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at, user_name, synced_at)
       values ($1, 'modify', 'C:\\late', 'late', 'desktop', '2026-10-05T12:00:00Z', 'ACME\\Alice', now() - interval '30 seconds') returning id`, [endpoint])).rows[0].id;
    const r = await syncSource('file_events', { client, now: NOW });
    assert.equal(r.inserted, 1);
    assert.equal(await count(`select count(*) n from public.ueba_events where source_event_id = $1`, [id]), 1);
  });

  test('a failing source is reported and recorded without stopping the others or moving its cursor', async () => {
    const broken = { rpc: (fn, args) => (fn === 'ueba_source_batch' && args.p_source === 'print_events'
      ? Promise.resolve({ data: null, error: { message: 'boom' } }) : client.rpc(fn, args)) };
    const results = await syncAll({ client: broken, now: NOW });
    const print = results.find((r) => r.source === 'print_events');
    assert.match(print.error, /boom/);
    assert.ok(results.filter((r) => r.source !== 'print_events').every((r) => !r.error));
    const st = (await db.query(`select last_error from public.ueba_sync_state where source = 'print_events'`)).rows[0];
    assert.match(st.last_error, /boom/);
  });
});

describe('data quality in the database path', () => {
  before(reset);

  test('malformed rows are rejected and counted, valid neighbours persist, the cursor still advances', async () => {
    const goodA = await insertFile('2026-10-05T08:00:00Z', 'ACME\\Alice');
    const goodB = await insertFile('2026-10-05T09:00:00Z', 'ACME\\Alice');
    const injecting = {
      rpc: async (fn, args) => {
        const res = await client.rpc(fn, args);
        if (fn === 'ueba_source_batch' && args.p_source === 'file_events' && res.data.length === 2) {
          const [a, b] = res.data;
          return { data: [a, { ...a, id: undefined, ingest_ts: a.ingest_ts }, { ...a, id: 'no-time', occurred_at: null, ingest_ts: null }, null, b], error: null };
        }
        return res;
      },
    };
    const r = await syncSource('file_events', { client: injecting, now: NOW });
    assert.equal(r.inserted, 2);
    assert.equal(r.rejected, 3);
    assert.equal(await count(`select count(*) n from public.ueba_events where source_event_id in ($1, $2)`, [goodA, goodB]), 2);
    const st = (await db.query(`select rows_rejected, cursor_id from public.ueba_sync_state where source = 'file_events'`)).rows[0];
    assert.equal(Number(st.rows_rejected), 3);
    assert.equal(st.cursor_id, goodB);
  });

  test('events that reached the source before the sync was first enabled are flagged pre_ueba; later ones are not', async () => {
    await reset();
    await insertFile('2026-10-05T08:00:00Z', 'ACME\\Alice');
    await syncSource('file_events', { client, now: NOW });
    await insertFile('2026-10-05T08:05:00Z', 'ACME\\Alice');
    await syncSource('file_events', { client, now: NOW });
    const rows = (await db.query(`select occurred_at, quality_flags from public.ueba_events order by occurred_at`)).rows;
    assert.ok(rows[0].quality_flags.includes('pre_ueba'));
    assert.ok(!rows[1].quality_flags.includes('pre_ueba'));
  });

  test('a deleted device keeps its behavioural history, still queryable by device id', async () => {
    await reset();
    const ep2 = await createEndpoint(db);
    await insertFile('2026-10-05T08:00:00Z', 'ACME\\Alice', 'create', ep2);
    await syncSource('file_events', { client, now: NOW });
    await db.query(`delete from public.endpoints where id = $1`, [ep2]);
    assert.equal(await count(`select count(*) n from public.file_events`), 0, 'cascade removed the source row');
    const res = await repo.listEvents({ from: '2026-10-01T00:00:00Z', to: '2026-10-07T00:00:00Z', deviceId: ep2 }, client);
    assert.equal(res.data.length, 1);
    assert.equal(res.data[0].device_id, ep2);
  });
});

describe('queries: time range, category, user, grouping, pagination', () => {
  before(async () => {
    await reset();
    // Alice: 2 file events on Oct 3 (one at 23:30 UTC = Oct 4 04:30 Karachi), 1 file + 2 clipboard on Oct 4,
    // Bob: 1 file on Oct 4. Plus one unresolved browser event on Oct 4.
    await insertFile('2026-10-03T10:00:00Z', 'ACME\\Alice');
    await insertFile('2026-10-03T23:30:00Z', 'ACME\\Alice');
    await insertFile('2026-10-04T10:15:00Z', 'ACME\\Alice');
    await insertClipboard('2026-10-04T10:45:00Z', 'ACME\\Alice');
    await insertClipboard('2026-10-04T14:00:00Z', 'ACME\\Alice');
    await insertFile('2026-10-04T11:00:00Z', 'ACME\\Bob');
    await db.query(
      `insert into public.browser_upload_events (endpoint_id, browser_process_name, browser_process_id, confidence, notes, occurred_at)
       values ($1, 'chrome.exe', 1, 'low', 'n', '2026-10-04T12:00:00Z')`, [endpoint]);
    await sync();
  });

  const W = { from: '2026-10-03T00:00:00Z', to: '2026-10-05T00:00:00Z' };

  test('all events for a user over a time range, newest first', async () => {
    const r = await repo.listEvents({ ...W, userId: 'ACME\\Alice' }, client);
    assert.equal(r.data.length, 5);
    const times = r.data.map((e) => new Date(e.occurred_at).getTime());
    assert.deepEqual(times, [...times].sort((a, b) => b - a));
    assert.ok(r.data.every((e) => e.user_id === ALICE));
  });

  test('the window is [from, to): from inclusive, to exclusive', async () => {
    const r = await repo.listEvents({ from: '2026-10-03T10:00:00Z', to: '2026-10-04T10:15:00Z', userId: ALICE }, client);
    assert.deepEqual(r.data.map((e) => e.occurred_at).sort(), ['2026-10-03T10:00:00+00:00', '2026-10-03T23:30:00+00:00'].map((s) => new Date(s).toISOString()).sort());
  });

  test('user lookups are canonicalised the same way stored ids are', async () => {
    const a = await repo.listEvents({ ...W, userId: '  ACME\\ALICE ' }, client);
    assert.equal(a.data.length, 5);
  });

  test('a user only ever sees their own events; unresolved rows never appear in per-user results', async () => {
    const bob = await repo.listEvents({ ...W, userId: BOB }, client);
    assert.equal(bob.data.length, 1);
    const all = await repo.listEvents({ ...W }, client);
    assert.equal(all.data.length, 7, 'the all-users listing includes unresolved rows');
    assert.ok(all.data.some((e) => e.user_id === null));
    assert.ok(!(await repo.listEvents({ ...W, userId: ALICE }, client)).data.some((e) => e.user_id === null));
  });

  test('events by activity category and the per-category helpers', async () => {
    assert.equal((await repo.listEvents({ ...W, userId: ALICE, category: 'clipboard_activity' }, client)).data.length, 2);
    assert.equal((await repo.fileActivity(ALICE, W, {}, client)).data.length, 3);
    assert.equal((await repo.clipboardActivity(ALICE, W, {}, client)).data.length, 2);
    assert.equal((await repo.applicationActivity(ALICE, W, {}, client)).data.length, 0);
    assert.equal((await repo.customerProfileAccess(ALICE, W, {}, client)).data.length, 0);
  });

  test('filters by event type, device and application', async () => {
    assert.equal((await repo.listEvents({ ...W, userId: ALICE, eventType: 'file.create' }, client)).data.length, 3);
    assert.equal((await repo.listEvents({ ...W, deviceId: endpoint }, client)).data.length, 7);
    assert.equal((await repo.listEvents({ ...W, deviceId: '00000000-0000-4000-8000-000000000000' }, client)).data.length, 0);
    assert.equal((await repo.listEvents({ ...W, application: 'CHROME.EXE' }, client)).data.length, 1);
  });

  test('activity grouped by hour', async () => {
    const r = await repo.activityBuckets({ userId: ALICE, ...W, bucket: 'hour' }, client);
    const key = (x) => `${x.bucket_start}|${x.activity_category}`;
    const got = Object.fromEntries(r.data.map((x) => [key(x), x.event_count]));
    assert.equal(got['2026-10-04T10:00:00.000Z|file_access'], 1);
    assert.equal(got['2026-10-04T10:00:00.000Z|clipboard_activity'], 1);
    assert.equal(got['2026-10-04T14:00:00.000Z|clipboard_activity'], 1);
    assert.equal(r.data.reduce((n, x) => n + x.event_count, 0), 5);
  });

  test('activity grouped by day, UTC and a local time zone', async () => {
    const utc = await repo.activityBuckets({ userId: ALICE, ...W, bucket: 'day' }, client);
    const perDay = {};
    for (const x of utc.data) perDay[x.bucket_start] = (perDay[x.bucket_start] || 0) + x.event_count;
    assert.deepEqual(perDay, { '2026-10-03T00:00:00.000Z': 2, '2026-10-04T00:00:00.000Z': 3 });

    // Asia/Karachi is UTC+5: the 23:30Z event belongs to Oct 4 locally.
    const pk = await repo.activityBuckets({ userId: ALICE, ...W, bucket: 'day', tz: 'Asia/Karachi' }, client);
    const perLocalDay = {};
    for (const x of pk.data) perLocalDay[x.bucket_start] = (perLocalDay[x.bucket_start] || 0) + x.event_count;
    assert.deepEqual(perLocalDay, { '2026-10-02T19:00:00.000Z': 1, '2026-10-03T19:00:00.000Z': 4 });
  });

  test('a category filter applies to the buckets', async () => {
    const r = await repo.activityBuckets({ userId: ALICE, ...W, bucket: 'day', category: 'clipboard_activity' }, client);
    assert.equal(r.data.reduce((n, x) => n + x.event_count, 0), 2);
  });

  test('keyset pagination walks every event exactly once, in order', async () => {
    const seen = [];
    let cursor;
    let pages = 0;
    do {
      const r = await repo.listEvents({ ...W, limit: 3, cursor }, client);
      seen.push(...r.data);
      cursor = r.next_cursor;
      pages += 1;
    } while (cursor && pages < 10);
    assert.equal(seen.length, 7);
    assert.equal(new Set(seen.map((e) => e.event_id)).size, 7);
    const times = seen.map((e) => new Date(e.occurred_at).getTime());
    assert.deepEqual(times, [...times].sort((a, b) => b - a));
    assert.equal(pages, 3);
  });

  test('the primary per-user queries can be served by their indexes', async () => {
    await db.exec('set enable_seqscan = off');
    const plan = (sql) => db.query(`explain ${sql}`).then((r) => r.rows.map((x) => x['QUERY PLAN']).join('\n'));
    const byUserCat = await plan(`select * from public.ueba_events where user_id = 'a' and activity_category = 'file_access' and occurred_at >= now() - interval '1 day' order by occurred_at desc limit 10`);
    const byUser = await plan(`select * from public.ueba_events where user_id = 'a' and occurred_at >= now() - interval '1 day' order by occurred_at desc limit 10`);
    const byDevice = await plan(`select * from public.ueba_events where device_id = '550e8400-e29b-41d4-a716-446655440000' and occurred_at >= now() - interval '1 day'`);
    await db.exec('reset enable_seqscan');
    assert.match(byUserCat, /ueba_events_user_category_time_idx/);
    assert.match(byUser, /ueba_events_user_(time|category_time)_idx/);
    assert.match(byDevice, /ueba_events_device_time_idx/);
  });
});

describe('queries are bounded', () => {
  test('a window over 90 days, an inverted window or a missing bound is rejected in code and in SQL', async () => {
    await assert.rejects(repo.listEvents({ from: '2026-01-01', to: '2026-10-01' }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: '2026-10-02', to: '2026-10-01' }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ to: '2026-10-01' }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: 'garbage', to: '2026-10-01' }, client), repo.UebaInputError);
    const direct = await client.rpc('ueba_list_events', { p_from: '2026-01-01T00:00:00Z', p_to: '2026-10-01T00:00:00Z' });
    assert.match(direct.error.message, /90 days/);
    const nulls = await client.rpc('ueba_list_events', { p_from: null, p_to: null });
    assert.match(nulls.error.message, /required/);
  });

  test('page size is capped at 500 and invalid sizes rejected', async () => {
    const r = await repo.listEvents({ from: '2026-10-03T00:00:00Z', to: '2026-10-05T00:00:00Z', limit: 100000 }, client);
    assert.equal(r.limit, 500);
    await assert.rejects(repo.listEvents({ from: '2026-10-03', to: '2026-10-05', limit: 0 }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: '2026-10-03', to: '2026-10-05', limit: 'x' }, client), repo.UebaInputError);
  });

  test('hour buckets are limited to 31 days; unknown buckets, categories, zones and cursors are rejected', async () => {
    await assert.rejects(repo.activityBuckets({ userId: ALICE, from: '2026-08-01', to: '2026-10-01', bucket: 'hour' }, client), repo.UebaInputError);
    await assert.rejects(repo.activityBuckets({ userId: ALICE, from: '2026-10-01', to: '2026-10-02', bucket: 'week' }, client), repo.UebaInputError);
    await assert.rejects(repo.activityBuckets({ userId: ALICE, from: '2026-10-01', to: '2026-10-02', tz: 'Mars/Olympus' }, client), repo.UebaInputError);
    await assert.rejects(repo.activityBuckets({ userId: ALICE, from: '2026-10-01', to: '2026-10-02', tz: "UTC'; drop table x;--" }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: '2026-10-01', to: '2026-10-02', category: 'made_up' }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: '2026-10-01', to: '2026-10-02', cursor: 'not-a-cursor' }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: '2026-10-01', to: '2026-10-02', deviceId: 'nope' }, client), repo.UebaInputError);
    await assert.rejects(repo.listEvents({ from: '2026-10-01', to: '2026-10-02', userId: '   ' }, client), repo.UebaInputError);
  });
});
