// Cross-folder move detection as it happens on a real endpoint (migration
// 0032), against a real PostgreSQL (PGlite, every migration applied --
// test/helpers/migratedDb.js). Covers what 0028 alone missed on a live
// machine: a move whose create arrives before its delete (separate watchers
// per root), and a move of a file that existed before anything was recorded
// about it (no earlier hash -- evidence is same name + preserved creation
// time). Real INSERTs, the actual triggers, fixed timestamps; each test is
// rolled back.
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
const BASE = Date.parse('2026-10-05T12:00:00.000Z');
const SECOND = 1000;
const MINUTE = 60 * SECOND;
const DAY = 24 * 60 * MINUTE;
const at = (offsetMs) => new Date(BASE + offsetMs).toISOString();

const DOCS = 'C:\\Users\\Test\\Documents\\';
const DOWNLOADS = 'C:\\Users\\Test\\Downloads\\';
const DESKTOP = 'C:\\Users\\Test\\Desktop\\';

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

const COLUMNS = ['endpoint_id', 'event_type', 'file_path', 'file_name', 'location_type', 'occurred_at', 'file_hash', 'file_created_at'];

async function insert(ep, e) {
  return (await db.query(
    `insert into public.file_events (${COLUMNS.join(', ')}) values (${COLUMNS.map((_, i) => `$${i + 1}`).join(', ')})
     returning id, endpoint_id, event_type, file_path, old_path, source_path, file_hash, superseded_by`,
    [ep, e.type ?? 'create', e.path, e.path.split('\\').pop(), 'documents', at(e.at ?? 0), e.hash ?? null,
      e.ctime === undefined ? null : at(e.ctime)],
  )).rows[0];
}

const row = async (id) => (await db.query(
  'select event_type, file_path, old_path, source_path, superseded_by from public.file_events where id = $1', [id])).rows[0];

describe('Case A -- basic cross-folder move', () => {
  test('A1. file created while watched, then moved Documents -> Downloads: one move, both paths kept, no copy', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0, ctime: 0 });
    const del = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE + 300, ctime: 0 });

    assert.deepEqual([dest.event_type, dest.file_path, dest.old_path, dest.source_path], ['move', `${DOWNLOADS}a.txt`, `${DOCS}a.txt`, null]);
    assert.equal(dest.endpoint_id, ep);
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('A2. file that existed before monitoring (no earlier hash) is a move by name + preserved creation time', async () => {
    const ep = await createEndpoint(db);
    const del = await insert(ep, { type: 'delete', path: `${DOCS}old-report.docx`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}old-report.docx`, hash: H, at: MINUTE + 200, ctime: -30 * DAY });

    assert.deepEqual([dest.event_type, dest.old_path], ['move', `${DOCS}old-report.docx`]);
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('A3. names compare case-insensitively (Windows paths)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { type: 'delete', path: `${DOCS}Report.TXT`, at: MINUTE });
    const dest = await insert(ep, { path: `${DESKTOP}report.txt`, hash: H, at: MINUTE + 100, ctime: -DAY });
    assert.equal(dest.event_type, 'move');
  });
});

describe('Case B -- different file name', () => {
  test('B1. same content, different name, old content known: move', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}b.txt`, hash: H, at: MINUTE + SECOND });
    assert.deepEqual([dest.event_type, dest.old_path], ['move', `${DOCS}a.txt`]);
  });

  test('B2. different name and nothing known about the old content: no guess (stays a create)', async () => {
    const ep = await createEndpoint(db);
    const del = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}b.txt`, hash: H, at: MINUTE + 100, ctime: -DAY });
    assert.equal(dest.event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });
});

describe('Case C -- another endpoint', () => {
  test('C1. same hash, delete on a different endpoint: not a move', async () => {
    const ep1 = await createEndpoint(db);
    const ep2 = await createEndpoint(db);
    await insert(ep1, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    await insert(ep1, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep2, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE + SECOND, ctime: -DAY });
    assert.equal(dest.event_type, 'create');
  });

  test('C2. create-first on one endpoint, delete on another: not a move', async () => {
    const ep1 = await createEndpoint(db);
    const ep2 = await createEndpoint(db);
    const dest = await insert(ep2, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE, ctime: -DAY });
    const del = await insert(ep1, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE + 200 });
    assert.equal((await row(dest.id)).event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });
});

describe('Case D -- different content', () => {
  test('D1. different hash, old content known: not a move (hash rule)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H2, at: MINUTE + SECOND });
    assert.equal(dest.event_type, 'create');
  });

  test('D2. same name + old creation time but known different content: the name rule is vetoed', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    const del = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H2, at: MINUTE + 100, ctime: -DAY });
    assert.equal(dest.event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });

  test('D3. the veto also applies create-first', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H2, at: MINUTE, ctime: -DAY });
    await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE + 100 });
    assert.equal((await row(dest.id)).event_type, 'create');
  });
});

describe('Case E -- copy', () => {
  test('E1. original stays, new file has the same hash and a fresh creation time: copy, not move', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0, ctime: 0 });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE, ctime: MINUTE });
    assert.deepEqual([dest.event_type, dest.source_path, dest.old_path], ['copy', `${DOCS}a.txt`, null]);
  });

  test('E2. a copy whose source is deleted more than 10s later stays a copy (and the delete a delete)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE });
    const del = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE + 11 * SECOND });
    assert.equal((await row(dest.id)).event_type, 'copy');
    assert.equal((await row(del.id)).superseded_by, null);
  });
});

describe('Case F -- event ordering', () => {
  test('F1. create before delete, old content known: the copy becomes the move when the delete arrives', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE });
    assert.equal(dest.event_type, 'copy'); // as far as anyone could tell at the time
    const del = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE + 400 });

    assert.deepEqual(await row(dest.id),
      { event_type: 'move', file_path: `${DOWNLOADS}a.txt`, old_path: `${DOCS}a.txt`, source_path: null, superseded_by: null });
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('F2. create before delete, pre-existing file: move by name + preserved creation time', async () => {
    const ep = await createEndpoint(db);
    const dest = await insert(ep, { path: `${DOWNLOADS}notes.txt`, hash: H, at: MINUTE, ctime: -DAY });
    const del = await insert(ep, { type: 'delete', path: `${DOCS}notes.txt`, at: MINUTE + 50 });
    assert.deepEqual([(await row(dest.id)).event_type, (await row(dest.id)).old_path], ['move', `${DOCS}notes.txt`]);
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('F3. delete before create still works (0028 path, unchanged)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE + 50 * SECOND });
    assert.equal(dest.event_type, 'move');
  });

  test('F4. both halves in one upload batch, create first: one move, delete superseded once', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 0 });
    const rows = (await db.query(
      `insert into public.file_events (${COLUMNS.join(', ')}) values
         ($1, 'create', $2, 'a.txt', 'downloads', $3, $4, null),
         ($1, 'delete', $5, 'a.txt', 'documents', $6, null, null)
       returning id, event_type`,
      [ep, `${DOWNLOADS}a.txt`, at(MINUTE), H, `${DOCS}a.txt`, at(MINUTE + 100)])).rows;
    assert.equal((await row(rows[0].id)).event_type, 'move');
    assert.equal((await row(rows[1].id)).superseded_by, rows[0].id);
  });

  test('F5. delete more than 10s after the create is never its origin (0028 test 9b still holds)', async () => {
    const ep = await createEndpoint(db);
    const dest = await insert(ep, { path: `${DOWNLOADS}notes.txt`, hash: H, at: MINUTE, ctime: -DAY });
    const del = await insert(ep, { type: 'delete', path: `${DOCS}notes.txt`, at: MINUTE + 11 * SECOND });
    assert.equal((await row(dest.id)).event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });
});

describe('Case G -- identical files elsewhere', () => {
  test('G1. two same-name deletes in the window and no content evidence: ambiguous, no move', async () => {
    const ep = await createEndpoint(db);
    const d1 = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const d2 = await insert(ep, { type: 'delete', path: `${DESKTOP}a.txt`, at: MINUTE + 100 });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE + 200, ctime: -DAY });
    assert.equal(dest.event_type, 'create');
    assert.equal((await row(d1.id)).superseded_by, null);
    assert.equal((await row(d2.id)).superseded_by, null);
  });

  test('G2. two same-name creates before one delete, no content evidence: ambiguous, no move', async () => {
    const ep = await createEndpoint(db);
    const c1 = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE, ctime: -DAY });
    const c2 = await insert(ep, { path: `${DESKTOP}a.txt`, hash: H2, at: MINUTE + 50, ctime: -DAY });
    const del = await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE + 100 });
    assert.equal((await row(c1.id)).event_type, 'create');
    assert.equal((await row(c2.id)).event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });

  test('G3. an identical file still present elsewhere is never taken as the move origin', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: `${DESKTOP}keep.txt`, hash: H, at: 0 });          // still exists
    await insert(ep, { path: `${DOCS}a.txt`, hash: H, at: 10 * SECOND });
    await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}a.txt`, hash: H, at: MINUTE + SECOND });
    assert.deepEqual([dest.event_type, dest.old_path, dest.source_path], ['move', `${DOCS}a.txt`, null]);
  });

  test('G4. a delete is consumed once: a second same-name file after it is not another move', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: MINUTE });
    const first = await insert(ep, { path: `${DOWNLOADS}a.txt`, at: MINUTE + 100, ctime: -DAY });
    const second = await insert(ep, { path: `${DESKTOP}a.txt`, at: MINUTE + 200, ctime: -DAY });
    assert.equal(first.event_type, 'move');
    assert.equal(second.event_type, 'create');
  });
});

describe('Case H -- missing hash', () => {
  test('H1. no hash, but name + preserved creation time: a deterministic move (a large or locked file can move too)', async () => {
    const ep = await createEndpoint(db);
    const del = await insert(ep, { type: 'delete', path: `${DOCS}big.iso`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}big.iso`, at: MINUTE + 100, ctime: -DAY });
    assert.deepEqual([dest.event_type, dest.old_path, dest.file_hash], ['move', `${DOCS}big.iso`, null]);
    assert.equal((await row(del.id)).superseded_by, dest.id);
  });

  test('H2. no hash and no creation time: no evidence, stays a create', async () => {
    const ep = await createEndpoint(db);
    const del = await insert(ep, { type: 'delete', path: `${DOCS}x.bin`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}x.bin`, at: MINUTE + 100 });
    assert.equal(dest.event_type, 'create');
    assert.equal((await row(del.id)).superseded_by, null);
  });

  test('H3. a fresh creation time is not move evidence (a newly written file with the same name)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { type: 'delete', path: `${DOCS}x.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOWNLOADS}x.txt`, at: MINUTE + 100, ctime: MINUTE + 50 });
    assert.equal(dest.event_type, 'create');
  });

  test('H4. same folder is never a move (delete + re-create in place)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { type: 'delete', path: `${DOCS}x.txt`, at: MINUTE });
    const dest = await insert(ep, { path: `${DOCS}x.txt`, at: MINUTE + 100, ctime: -DAY });
    assert.equal(dest.event_type, 'create');
  });
});

describe('0032 columns', () => {
  test('hash_skip_reason only without a hash, never on a delete, only known values', async () => {
    const ep = await createEndpoint(db);
    const ok = (await db.query(
      `insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at, hash_skip_reason)
       values ($1, 'create', 'C:\\x\\a.lock', 'a.lock', 'documents', $2, 'gone') returning hash_skip_reason`, [ep, at(0)])).rows[0];
    assert.equal(ok.hash_skip_reason, 'gone');
    for (const [type, hash, reason] of [['create', H, 'gone'], ['delete', null, 'gone'], ['create', null, 'whatever']]) {
      await db.query('savepoint s');
      await assert.rejects(db.query(
        `insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at, file_hash, hash_skip_reason)
         values ($1, $2, 'C:\\x\\b.txt', 'b.txt', 'documents', $3, $4, $5)`, [ep, type, at(0), hash, reason]));
      await db.query('rollback to savepoint s');
    }
  });

  test('file_created_at is not allowed on a delete', async () => {
    const ep = await createEndpoint(db);
    await assert.rejects(insert(ep, { type: 'delete', path: `${DOCS}a.txt`, at: 0, ctime: -DAY }));
  });
});

describe('POST /api/agents/file-events -> PostgreSQL (0032)', () => {
  let app;
  let restore;
  let endpointId;
  before(() => {
    const { router } = require('../src/routes/agents');
    app = express();
    app.use(express.json());
    app.use('/api/agents', router);
  });
  beforeEach(async () => {
    endpointId = await createEndpoint(db);
    const { supabase } = require('../src/lib/supabaseClient');
    restore = routeFileEventsToDb(supabase, db, () => endpointId);
  });
  afterEach(() => restore());

  async function post(events) {
    const server = app.listen(0);
    try {
      const res = await fetch(`http://127.0.0.1:${server.address().port}/api/agents/file-events`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' },
        body: JSON.stringify({ events }),
      });
      return { status: res.status, body: await res.json() };
    } finally {
      server.close();
    }
  }
  const ev = (o) => ({ file_name: o.file_path.split('\\').pop(), location_type: 'documents', occurred_at: at(0), ...o });

  test("an agent's create-first move batch (new fields included) is stored as one move", async () => {
    const res = await post([
      ev({ event_type: 'create', file_path: `${DOWNLOADS}moved.txt`, occurred_at: at(MINUTE), file_hash: H, file_created_at: at(-DAY) }),
      ev({ event_type: 'delete', file_path: `${DOCS}moved.txt`, occurred_at: at(MINUTE + 80) }),
      ev({ event_type: 'create', file_path: `${DOCS}gone.lock`, occurred_at: at(MINUTE + 90), hash_skip_reason: 'gone' }),
    ]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    const stored = (await db.query(
      'select event_type, file_path, old_path, superseded_by is not null as superseded, hash_skip_reason from public.file_events where endpoint_id = $1 order by occurred_at',
      [endpointId])).rows;
    assert.deepEqual(stored, [
      { event_type: 'move', file_path: `${DOWNLOADS}moved.txt`, old_path: `${DOCS}moved.txt`, superseded: false, hash_skip_reason: null },
      { event_type: 'delete', file_path: `${DOCS}moved.txt`, old_path: null, superseded: true, hash_skip_reason: null },
      { event_type: 'create', file_path: `${DOCS}gone.lock`, old_path: null, superseded: false, hash_skip_reason: 'gone' },
    ]);
  });

  test('validation: new fields are optional, typed, and refused where the schema refuses them', async () => {
    const { validateFileEventItem } = require('../src/routes/agents');
    const base = { event_type: 'create', file_path: 'C:\\x\\a.txt', file_name: 'a.txt', location_type: 'documents', occurred_at: at(0) };
    assert.equal(validateFileEventItem(base, 0), null);
    assert.equal(validateFileEventItem({ ...base, file_created_at: at(-DAY), hash_skip_reason: 'locked' }, 0), null);
    assert.match(validateFileEventItem({ ...base, file_created_at: 'yesterday' }, 0), /file_created_at/);
    assert.match(validateFileEventItem({ ...base, event_type: 'delete', file_created_at: at(0) }, 0), /not allowed on a delete/);
    assert.match(validateFileEventItem({ ...base, hash_skip_reason: 'bogus' }, 0), /hash_skip_reason must be one of/);
    assert.match(validateFileEventItem({ ...base, file_hash: H, hash_skip_reason: 'gone' }, 0), /only allowed when file_hash is null/);
    assert.match(validateFileEventItem({ ...base, event_type: 'delete', hash_skip_reason: 'gone' }, 0), /not allowed on a delete/);
  });
});
