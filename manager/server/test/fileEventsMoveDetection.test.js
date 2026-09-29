// Cross-folder move detection (migration 0028) against a real PostgreSQL
// (PGlite, every migration applied -- test/helpers/migratedDb.js). Windows
// reports a move between folders as delete(old) then create(new); the
// file_events classifier (the same BEFORE INSERT trigger that detects
// copies) correlates the pair into one 'move'. Real INSERTs, the actual
// trigger, fixed timestamps; each test is rolled back.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');

const H = 'a'.repeat(64);
const H2 = 'b'.repeat(64);
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

const BASE = Date.parse('2026-09-20T12:00:00.000Z');
const SECOND = 1000;
const MINUTE = 60 * SECOND;
const DAY = 24 * 60 * MINUTE;
const at = (offsetMs) => new Date(BASE + offsetMs).toISOString();

let db;

before(async () => {
  ({ db } = await createMigratedDb());
});

after(async () => {
  await db.close();
});

beforeEach(async () => {
  await db.query('begin');
});

afterEach(async () => {
  await db.query('rollback');
});

const COLUMNS = ['endpoint_id', 'event_type', 'file_path', 'file_name', 'location_type', 'occurred_at', 'old_path', 'file_hash'];

// One multi-row INSERT (an ingested batch's shape); rows in insertion order.
async function insertAll(ep, events) {
  const values = events.map((_, i) => `(${COLUMNS.map((__, j) => `$${i * COLUMNS.length + j + 1}`).join(', ')})`);
  return (await db.query(
    `insert into public.file_events (${COLUMNS.join(', ')}) values ${values.join(', ')}
     returning id, event_type, file_path, old_path, source_path, file_hash, superseded_by`,
    events.flatMap((e) => [ep, e.type ?? 'create', e.path, e.path.split('\\').pop(), 'desktop', at(e.at ?? 0), e.oldPath ?? null, e.hash ?? null]),
  )).rows;
}

const insert = async (ep, e) => (await insertAll(ep, [e]))[0];

async function insertEach(ep, events) {
  const rows = [];
  for (const e of events) rows.push(await insert(ep, e));
  return rows;
}

const row = async (id) => (await db.query('select event_type, file_path, old_path, superseded_by from public.file_events where id = $1', [id])).rows[0];

// The Windows shape of "A moved to B": A existed with H, A deleted, B created with H.
async function moveShape(ep, { from, to, hash = H, seenAt = 0, deletedAt = MINUTE, createdAt = MINUTE + SECOND }) {
  const src = await insert(ep, { path: from, hash, at: seenAt });
  const del = await insert(ep, { type: 'delete', path: from, at: deletedAt });
  const dest = await insert(ep, { path: to, hash, at: createdAt });
  return { src, del, dest };
}

describe('move detection', () => {
  test('1. delete + create, same hash, different paths -> one move; the delete is marked as its origin', async () => {
    const ep = await createEndpoint(db);

    const { del, dest } = await moveShape(ep, { from: 'C:\\Documents\\report.docx', to: 'C:\\Desktop\\report.docx' });

    assert.equal(dest.event_type, 'move');
    assert.equal(dest.old_path, 'C:\\Documents\\report.docx');
    assert.equal(dest.file_path, 'C:\\Desktop\\report.docx');
    assert.equal(dest.file_hash, H);
    assert.equal(dest.source_path, null); // source_path is for copies only
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('1b. the delete and create can arrive in one INSERT statement (one upload batch)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });

    const [del, dest] = await insertAll(ep, [
      { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE },
      { path: 'C:\\B\\f.txt', hash: H, at: MINUTE + SECOND },
    ]);

    assert.equal(dest.event_type, 'move');
    assert.equal(dest.old_path, 'C:\\A\\f.txt');
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('2. a copy (source still there) stays a copy, not a move', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });

    const dest = await insert(ep, { path: 'C:\\B\\f.txt', hash: H, at: MINUTE });

    assert.equal(dest.event_type, 'copy');
    assert.equal(dest.source_path, 'C:\\A\\f.txt');
    assert.equal(dest.old_path, null);
  });

  test('3. different hash -> delete + create', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    const del = await insert(ep, { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE });

    const dest = await insert(ep, { path: 'C:\\B\\f.txt', hash: H2, at: MINUTE + SECOND });

    assert.equal(dest.event_type, 'create');
    assert.equal(dest.old_path, null);
    assert.equal((await row(del.id)).superseded_by, null);
  });

  test('4. same path deleted and re-created -> create, never a move onto itself', async () => {
    const ep = await createEndpoint(db);

    const { del, dest } = await moveShape(ep, { from: 'C:\\A\\f.txt', to: 'C:\\A\\f.txt' });

    assert.equal(dest.event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });

  test('5. a delete on a different endpoint is never the origin', async () => {
    const ep1 = await createEndpoint(db);
    const ep2 = await createEndpoint(db);
    await insert(ep2, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    await insert(ep2, { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE });

    const dest = await insert(ep1, { path: 'C:\\B\\f.txt', hash: H, at: MINUTE + SECOND });

    assert.equal(dest.event_type, 'create');
  });

  test('6. null hash on either side -> delete + create (no invented match)', async () => {
    const ep = await createEndpoint(db);
    // Destination unhashed.
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    const del = await insert(ep, { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE });
    const destNull = await insert(ep, { path: 'C:\\B\\f.txt', hash: null, at: MINUTE + SECOND });
    // Origin's last known content unhashed.
    await insert(ep, { path: 'C:\\A\\g.txt', hash: H2, at: 0 });
    await insert(ep, { type: 'modify', path: 'C:\\A\\g.txt', hash: null, at: 10 * SECOND });
    await insert(ep, { type: 'delete', path: 'C:\\A\\g.txt', at: MINUTE });
    const originUnknown = await insert(ep, { path: 'C:\\B\\g.txt', hash: H2, at: MINUTE + SECOND });

    assert.equal(destNull.event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
    assert.equal(originUnknown.event_type, 'create');
  });

  test("6b. an empty file is never correlated (every empty file has the same hash)", async () => {
    const ep = await createEndpoint(db);
    const { dest } = await moveShape(ep, { from: 'C:\\A\\e.txt', to: 'C:\\B\\e.txt', hash: EMPTY_SHA256 });
    assert.equal(dest.event_type, 'create');
  });

  test('7-8. 60-second window: exactly 60s qualifies (inclusive), 60s + 1ms does not', async () => {
    const ep = await createEndpoint(db);
    const inside = await moveShape(ep, { from: 'C:\\A\\in.txt', to: 'C:\\B\\in.txt', hash: H, deletedAt: MINUTE, createdAt: MINUTE + 60 * SECOND });
    const outside = await moveShape(ep, { from: 'C:\\A\\out.txt', to: 'C:\\B\\out.txt', hash: H2, deletedAt: MINUTE, createdAt: MINUTE + 60 * SECOND + 1 });

    assert.equal(inside.dest.event_type, 'move');
    assert.equal(outside.dest.event_type, 'create');
    assert.equal((await row(outside.del.id)).superseded_by, null);
  });

  test("9. late upload: correlates on the events' own occurred_at, however long ago", async () => {
    const ep = await createEndpoint(db);
    const longAgo = Date.parse('2024-03-01T08:00:00.000Z') - BASE;

    const { dest } = await moveShape(ep, {
      from: 'C:\\A\\f.txt', to: 'C:\\B\\f.txt', seenAt: longAgo, deletedAt: longAgo + MINUTE, createdAt: longAgo + MINUTE + SECOND,
    });

    assert.equal(dest.event_type, 'move');
  });

  test('9b. a delete that occurred after the create is not its origin', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: 'C:\\A\\f.txt', at: 2 * MINUTE });

    // Uploaded after the delete, but occurred before it.
    const dest = await insert(ep, { path: 'C:\\B\\f.txt', hash: H, at: MINUTE });

    assert.notEqual(dest.event_type, 'move');
  });

  test('10. several qualifying deletes -> the most recent one; ties by path', async () => {
    const ep = await createEndpoint(db);
    await insertEach(ep, [
      { path: 'C:\\A1\\f.txt', hash: H, at: 0 },
      { path: 'C:\\A2\\f.txt', hash: H, at: 0 },
      { type: 'delete', path: 'C:\\A1\\f.txt', at: MINUTE },
      { type: 'delete', path: 'C:\\A2\\f.txt', at: MINUTE + 10 * SECOND },
    ]);
    const latest = await insert(ep, { path: 'C:\\B\\f.txt', hash: H, at: MINUTE + 20 * SECOND });

    await insertEach(ep, [
      { path: 'C:\\Y\\g.txt', hash: H2, at: 0 },
      { path: 'C:\\X\\g.txt', hash: H2, at: 0 },
      { type: 'delete', path: 'C:\\Y\\g.txt', at: MINUTE },
      { type: 'delete', path: 'C:\\X\\g.txt', at: MINUTE },
    ]);
    const tied = await insert(ep, { path: 'C:\\Z\\g.txt', hash: H2, at: MINUTE + SECOND });

    assert.deepEqual([latest.event_type, latest.old_path], ['move', 'C:\\A2\\f.txt']);
    assert.deepEqual([tied.event_type, tied.old_path], ['move', 'C:\\X\\g.txt']);
  });

  test('11. a delete already consumed by one move is not reused for another', async () => {
    const ep = await createEndpoint(db);
    const { del, dest } = await moveShape(ep, { from: 'C:\\A\\f.txt', to: 'C:\\B\\f.txt' });

    // Same content appears a second time right after: A's delete is spent.
    // The content now lives at B, which still exists -> a copy of B.
    const second = await insert(ep, { path: 'C:\\C\\f.txt', hash: H, at: MINUTE + 2 * SECOND });

    assert.equal(dest.event_type, 'move');
    assert.equal((await row(del.id)).superseded_by, dest.id);
    assert.deepEqual([second.event_type, second.old_path, second.source_path], ['copy', null, 'C:\\B\\f.txt']);
  });

  test('11b. the origin path must hold that content at its delete: content changed before the delete -> no move', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    await insert(ep, { type: 'modify', path: 'C:\\A\\f.txt', hash: H2, at: 10 * SECOND });
    await insert(ep, { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE });

    const dest = await insert(ep, { path: 'C:\\B\\f.txt', hash: H, at: MINUTE + SECOND });

    assert.equal(dest.event_type, 'create');
  });

  test('11c. the origin path re-created between the delete and the create -> no move', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE });
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H2, at: MINUTE + SECOND });

    const dest = await insert(ep, { path: 'C:\\B\\f.txt', hash: H, at: MINUTE + 2 * SECOND });

    assert.notEqual(dest.event_type, 'move');
  });

  test('12-14. rename, modify and delete rows are never reclassified', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.txt', hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: 'C:\\A\\f.txt', at: MINUTE });

    const rows = await insertEach(ep, [
      { type: 'rename', path: 'C:\\B\\r2.txt', oldPath: 'C:\\B\\r1.txt', hash: H, at: MINUTE + SECOND },
      { type: 'modify', path: 'C:\\B\\m.txt', hash: H, at: MINUTE + 2 * SECOND },
      { type: 'delete', path: 'C:\\B\\d.txt', at: MINUTE + 3 * SECOND },
      { type: 'move', path: 'C:\\B\\mv.txt', oldPath: 'C:\\C\\mv.txt', hash: H, at: MINUTE + 4 * SECOND },
    ]);

    assert.deepEqual(rows.map((r) => r.event_type), ['rename', 'modify', 'delete', 'move']);
    assert.equal(rows[3].old_path, 'C:\\C\\mv.txt'); // an agent-reported move keeps its own old_path
  });

  test('15. copy of a copy stays a copy', async () => {
    const ep = await createEndpoint(db);
    const [, b, c] = await insertEach(ep, [
      { path: 'C:\\A.doc', hash: H, at: 0 },
      { path: 'C:\\B.doc', hash: H, at: MINUTE },
      { path: 'C:\\C.doc', hash: H, at: 2 * MINUTE },
    ]);

    assert.deepEqual([b.event_type, b.source_path], ['copy', 'C:\\A.doc']);
    assert.deepEqual([c.event_type, c.source_path], ['copy', 'C:\\B.doc']);
  });

  test('a moved file can later be copied: the move destination is the source', async () => {
    const ep = await createEndpoint(db);
    await moveShape(ep, { from: 'C:\\A\\f.txt', to: 'C:\\B\\f.txt' });

    const later = await insert(ep, { path: 'C:\\C\\f.txt', hash: H, at: 5 * MINUTE });

    assert.deepEqual([later.event_type, later.source_path], ['copy', 'C:\\B\\f.txt']);
  });

  // The exact sequence the real agent queued for File.WriteAllBytes + a
  // cross-folder File.Move on Windows: the write's Created and trailing
  // Changed become create H + settled modify H. If the move happens before
  // that modify settles (inside the 750ms debounce window), the modify is
  // flushed by the delete with the file already gone -> NULL hash, and the
  // pair stays delete + create rather than guessing (see test 6).
  test('real agent sequence: create H, settled modify H, delete, create H elsewhere -> move', async () => {
    const ep = await createEndpoint(db);
    const [, , del, settled, , , quickDel, quick] = await insertAll(ep, [
      { path: 'C:\\Docs\\report.bin', hash: H, at: 0 },
      { type: 'modify', path: 'C:\\Docs\\report.bin', hash: H, at: 100 },
      { type: 'delete', path: 'C:\\Docs\\report.bin', at: 2 * SECOND },
      { path: 'C:\\Desk\\report.bin', hash: H, at: 2 * SECOND + 5 },
      { path: 'C:\\Docs\\quick.bin', hash: H2, at: 3 * SECOND },
      { type: 'modify', path: 'C:\\Docs\\quick.bin', hash: null, at: 3 * SECOND + 100 },
      { type: 'delete', path: 'C:\\Docs\\quick.bin', at: 3 * SECOND + 200 },
      { path: 'C:\\Desk\\quick.bin', hash: H2, at: 3 * SECOND + 205 },
    ]);

    assert.deepEqual([settled.event_type, settled.old_path], ['move', 'C:\\Docs\\report.bin']);
    assert.equal((await row(del.id)).superseded_by, settled.id);
    assert.equal(quick.event_type, 'create');
    assert.equal((await row(quickDel.id)).superseded_by, null);
  });

  test('an old untouched file moved: its last known content counts however old (only the delete must be recent)', async () => {
    const ep = await createEndpoint(db);
    const { dest } = await moveShape(ep, { from: 'C:\\A\\old.txt', to: 'C:\\B\\old.txt', seenAt: 0, deletedAt: 30 * DAY, createdAt: 30 * DAY + SECOND });
    assert.equal(dest.event_type, 'move');
  });
});

describe('superseded_by constraint', () => {
  test('only a delete can be marked as a move origin', async () => {
    const ep = await createEndpoint(db);
    const [c] = await insertAll(ep, [{ path: 'C:\\a.txt', hash: H, at: 0 }]);
    await db.query('savepoint s');
    let rejected = false;
    try {
      await db.query('update public.file_events set superseded_by = gen_random_uuid() where id = $1', [c.id]);
    } catch {
      rejected = true;
    }
    await db.query('rollback to savepoint s');
    assert.equal(rejected, true);
  });
});

// 18. The agent-facing route in front of the same database.
describe('POST /api/agents/file-events -> PostgreSQL (move)', () => {
  const { supabase } = require('../src/lib/supabaseClient');
  const { router } = require('../src/routes/agents');
  let server;
  let baseUrl;
  let restore;
  let endpointId;

  before(async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/agents', router);
    server = await new Promise((resolve) => {
      const s = app.listen(0, () => resolve(s));
    });
    baseUrl = `http://127.0.0.1:${server.address().port}/api/agents`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  beforeEach(async () => {
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId);
  });

  afterEach(() => restore());

  test("an agent's create + delete + create batch is stored as create, delete (superseded), move", async () => {
    const e = (o) => ({ file_name: 'report.docx', extension: 'docx', location_type: 'documents', file_size_bytes: 10, ...o });
    const res = await fetch(`${baseUrl}/file-events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer edlp_unit-test-token' },
      body: JSON.stringify({
        events: [
          e({ event_type: 'create', file_path: 'C:\\Users\\alice\\Documents\\report.docx', file_hash: H, occurred_at: at(0) }),
          e({ event_type: 'delete', file_path: 'C:\\Users\\alice\\Documents\\report.docx', file_size_bytes: null, occurred_at: at(MINUTE) }),
          e({ event_type: 'create', file_path: 'C:\\Users\\alice\\Desktop\\report.docx', file_hash: H, occurred_at: at(MINUTE + 100) }),
        ],
      }),
    });

    assert.equal(res.status, 200);
    const rows = (await db.query(
      `select event_type, file_path, old_path, source_path, file_hash, superseded_by is not null as superseded
       from public.file_events where endpoint_id = $1 order by occurred_at`, [endpointId])).rows;
    assert.deepEqual(rows.map((r) => [r.event_type, r.superseded]), [['create', false], ['delete', true], ['move', false]]);
    assert.equal(rows[2].old_path, 'C:\\Users\\alice\\Documents\\report.docx');
    assert.equal(rows[2].file_path, 'C:\\Users\\alice\\Desktop\\report.docx');
    assert.equal(rows[2].file_hash, H);
    assert.equal(rows[2].source_path, null);
  });

  test('an agent cannot set superseded_by: the field is not stored', async () => {
    const res = await fetch(`${baseUrl}/file-events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer edlp_unit-test-token' },
      body: JSON.stringify({
        events: [{
          event_type: 'delete', file_path: 'C:\\x.txt', file_name: 'x.txt', location_type: 'desktop',
          occurred_at: at(0), superseded_by: '550e8400-e29b-41d4-a716-446655440000',
        }],
      }),
    });

    assert.equal(res.status, 200);
    const stored = (await db.query('select superseded_by from public.file_events where endpoint_id = $1', [endpointId])).rows;
    assert.deepEqual(stored, [{ superseded_by: null }]);
  });
});
