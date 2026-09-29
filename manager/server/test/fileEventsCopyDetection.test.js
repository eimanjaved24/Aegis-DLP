// Copy detection (migration 0027) against a real PostgreSQL: an in-memory
// PGlite database built from every migration in order (test/helpers/
// migratedDb.js), with real INSERTs into file_events so the actual
// classify_file_event_copy trigger and table constraints decide the
// outcome. Nothing here re-implements the trigger's rules.
//
// Fixed timestamps throughout -- the trigger works from each row's own
// occurred_at, never now(), so no test waits on the clock. Each test runs
// in a transaction rolled back afterwards; the database is built once.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');

const H = 'a'.repeat(64);
const H2 = 'b'.repeat(64);
const H3 = 'c'.repeat(64);
const H4 = 'd'.repeat(64);
const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

const BASE = Date.parse('2026-09-20T12:00:00.000Z');
const SECOND = 1000;
const MINUTE = 60 * SECOND;
const DAY = 24 * 60 * MINUTE;
const at = (offsetMs) => new Date(BASE + offsetMs).toISOString();

let db;
let applied;

before(async () => {
  ({ db, applied } = await createMigratedDb());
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

const COLUMNS = ['endpoint_id', 'event_type', 'file_path', 'file_name', 'location_type', 'occurred_at', 'old_path', 'file_hash', 'source_path'];

function params(ep, e) {
  return [
    ep,
    e.type ?? 'create',
    e.path,
    e.path.split('\\').pop(),
    'desktop',
    at(e.at ?? 0),
    e.oldPath ?? null,
    e.hash ?? null,
    e.sourcePath ?? null,
  ];
}

// One multi-row INSERT statement (the shape of an ingested batch); returns
// the stored rows in insertion order.
async function insertAll(ep, events) {
  const values = events.map((_, i) => `(${COLUMNS.map((__, j) => `$${i * COLUMNS.length + j + 1}`).join(', ')})`);
  const result = await db.query(
    `insert into public.file_events (${COLUMNS.join(', ')}) values ${values.join(', ')}
     returning event_type, file_path, source_path`,
    events.flatMap((e) => params(ep, e)),
  );
  return result.rows;
}

// Separate statements, one per event.
async function insertEach(ep, events) {
  const rows = [];
  for (const e of events) {
    rows.push(...(await insertAll(ep, [e])));
  }
  return rows;
}

const insert = async (ep, e) => (await insertAll(ep, [e]))[0];

// Runs the statement and reports whether PostgreSQL rejected it; a
// savepoint keeps the per-test transaction usable either way.
async function rejects(ep, e) {
  await db.query('savepoint attempt');
  try {
    await insertAll(ep, [e]);
    await db.query('release savepoint attempt');
    return false;
  } catch {
    await db.query('rollback to savepoint attempt');
    return true;
  }
}

describe('migrations build the schema from a clean database', () => {
  test('every migration applies in order, including 0026 and 0027, with no 0021', () => {
    assert.ok(applied.length > 0);
    assert.deepEqual(applied, [...applied].sort());
    assert.ok(applied.includes('0026_file_event_hash.sql'));
    assert.ok(applied.includes('0027_file_event_copy_detection.sql'));
    assert.equal(applied.some((f) => f.startsWith('0021')), false);
  });

  test('the copy trigger and its indexes exist on file_events', async () => {
    const trigger = (await db.query(
      `select tgenabled from pg_trigger where tgname = 'classify_file_event_copy_trigger' and tgrelid = 'public.file_events'::regclass`,
    )).rows;
    assert.equal(trigger.length, 1);
    assert.equal(trigger[0].tgenabled, 'O'); // enabled
    const indexes = (await db.query(`select indexname from pg_indexes where tablename = 'file_events'`)).rows.map((r) => r.indexname);
    for (const name of ['file_events_hash_lookup_idx', 'file_events_path_history_idx', 'file_events_old_path_history_idx']) {
      assert.ok(indexes.includes(name), `missing index ${name}`);
    }
  });
});

describe('copy detection trigger', () => {
  test('A. basic copy: same hash, same endpoint, different path -> copy from the source', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\Docs\\report.docx', hash: H, at: 0 });

    const dest = await insert(ep, { path: 'C:\\Desktop\\report.docx', hash: H, at: MINUTE });

    assert.equal(dest.event_type, 'copy');
    assert.equal(dest.source_path, 'C:\\Docs\\report.docx');
  });

  test('B. different hash -> create', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\a.txt', hash: H, at: 0 });

    const dest = await insert(ep, { path: 'C:\\b.txt', hash: H2, at: MINUTE });

    assert.equal(dest.event_type, 'create');
    assert.equal(dest.source_path, null);
  });

  test('C. same path and same hash -> create, never a copy of itself', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\a.txt', hash: H, at: 0 });

    const again = await insert(ep, { path: 'C:\\a.txt', hash: H, at: MINUTE });

    assert.equal(again.event_type, 'create');
    assert.equal(again.source_path, null);
  });

  test('D. a matching file on a different endpoint is never a source', async () => {
    const ep1 = await createEndpoint(db);
    const ep2 = await createEndpoint(db);
    await insert(ep2, { path: 'C:\\a.txt', hash: H, at: 0 });

    const dest = await insert(ep1, { path: 'C:\\b.txt', hash: H, at: MINUTE });

    assert.equal(dest.event_type, 'create');
    assert.equal(dest.source_path, null);
  });

  test('E. seven-day window: just inside and exactly 7 days qualify (inclusive), just outside does not', async () => {
    const ep = await createEndpoint(db);
    const dest = 10 * DAY;
    await insert(ep, { path: 'C:\\inside.txt', hash: H, at: dest - 7 * DAY + SECOND });
    await insert(ep, { path: 'C:\\boundary.txt', hash: H2, at: dest - 7 * DAY });
    await insert(ep, { path: 'C:\\outside.txt', hash: H3, at: dest - 7 * DAY - SECOND });

    const inside = await insert(ep, { path: 'C:\\d1.txt', hash: H, at: dest });
    const boundary = await insert(ep, { path: 'C:\\d2.txt', hash: H2, at: dest });
    const outside = await insert(ep, { path: 'C:\\d3.txt', hash: H3, at: dest });

    assert.deepEqual([inside.event_type, inside.source_path], ['copy', 'C:\\inside.txt']);
    assert.deepEqual([boundary.event_type, boundary.source_path], ['copy', 'C:\\boundary.txt']);
    assert.deepEqual([outside.event_type, outside.source_path], ['create', null]);
  });

  test("F. late upload: the window is measured from the destination's occurred_at, not the database clock", async () => {
    const ep = await createEndpoint(db);
    // Both occurred more than a year before these tests run; only their
    // distance from each other matters.
    const longAgo = Date.parse('2024-01-10T09:00:00.000Z') - BASE;
    await insert(ep, { path: 'C:\\src.txt', hash: H, at: longAgo });

    const dest = await insert(ep, { path: 'C:\\dst.txt', hash: H, at: longAgo + 3 * DAY });

    assert.equal(dest.event_type, 'copy');
    assert.equal(dest.source_path, 'C:\\src.txt');
  });

  test('F2. a matching row that occurred after the destination is not its source', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\later.txt', hash: H, at: 2 * MINUTE });

    const dest = await insert(ep, { path: 'C:\\earlier.txt', hash: H, at: MINUTE });

    assert.equal(dest.event_type, 'create');
  });

  test('G. deleted source is never a copy source (a Windows cross-folder move: delete, then create elsewhere)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.bin', hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: 'C:\\A\\f.bin', at: MINUTE });

    const dest = await insert(ep, { path: 'C:\\B\\f.bin', hash: H, at: MINUTE + 5 * SECOND });

    // Never a copy; since migration 0028 the pair is correlated as a move
    // (see test/fileEventsMoveDetection.test.js for the move rules).
    assert.notEqual(dest.event_type, 'copy');
    assert.equal(dest.source_path, null);
    assert.equal(dest.event_type, 'move');
  });

  test('G1. a delete too long before the create is neither a copy source nor a move origin', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\A\\f.bin', hash: H, at: 0 });
    await insert(ep, { type: 'delete', path: 'C:\\A\\f.bin', at: MINUTE });

    const dest = await insert(ep, { path: 'C:\\B\\f.bin', hash: H, at: 10 * MINUTE });

    assert.equal(dest.event_type, 'create');
    assert.equal(dest.source_path, null);
  });

  test('G2. a source deleted after the copy leaves the copy classified as a copy', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\src.txt', hash: H, at: 0 });
    const dest = await insert(ep, { path: 'C:\\dst.txt', hash: H, at: MINUTE });
    await insert(ep, { type: 'delete', path: 'C:\\src.txt', at: 2 * MINUTE });

    const stored = (await db.query(`select event_type, source_path from public.file_events where file_path = 'C:\\dst.txt'`)).rows[0];
    assert.equal(dest.event_type, 'copy');
    assert.deepEqual(stored, { event_type: 'copy', source_path: 'C:\\src.txt' });
  });

  test('H. modified source: other content or unknown (NULL) content disqualifies it; same content does not', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\changed.txt', hash: H, at: 0 });
    await insert(ep, { type: 'modify', path: 'C:\\changed.txt', hash: H2, at: MINUTE });
    await insert(ep, { path: 'C:\\unknown.txt', hash: H3, at: 0 });
    await insert(ep, { type: 'modify', path: 'C:\\unknown.txt', hash: null, at: MINUTE });
    await insert(ep, { path: 'C:\\same.txt', hash: H4, at: 0 });
    await insert(ep, { type: 'modify', path: 'C:\\same.txt', hash: H4, at: MINUTE });

    const fromChanged = await insert(ep, { path: 'C:\\d1.txt', hash: H, at: 2 * MINUTE });
    const fromUnknown = await insert(ep, { path: 'C:\\d2.txt', hash: H3, at: 2 * MINUTE });
    const fromSame = await insert(ep, { path: 'C:\\d3.txt', hash: H4, at: 2 * MINUTE });

    assert.equal(fromChanged.event_type, 'create');
    assert.equal(fromUnknown.event_type, 'create');
    assert.deepEqual([fromSame.event_type, fromSame.source_path], ['copy', 'C:\\same.txt']);
  });

  test('I. renamed or moved away: the old path is never the source, the new location can be', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\Docs\\a.txt', hash: H, at: 0 });
    await insert(ep, { type: 'rename', path: 'C:\\Docs\\a-final.txt', oldPath: 'C:\\Docs\\a.txt', hash: H, at: MINUTE });
    await insert(ep, { path: 'C:\\Docs\\m.txt', hash: H2, at: 0 });
    await insert(ep, { type: 'move', path: 'C:\\Archive\\m.txt', oldPath: 'C:\\Docs\\m.txt', hash: H2, at: MINUTE });
    // Renamed away with no hash on the rename: nothing still known to hold it.
    await insert(ep, { path: 'C:\\Docs\\x.txt', hash: H3, at: 0 });
    await insert(ep, { type: 'rename', path: 'C:\\Docs\\y.txt', oldPath: 'C:\\Docs\\x.txt', hash: null, at: MINUTE });

    const afterRename = await insert(ep, { path: 'C:\\Desktop\\a.txt', hash: H, at: 2 * MINUTE });
    const afterMove = await insert(ep, { path: 'C:\\Desktop\\m.txt', hash: H2, at: 2 * MINUTE });
    const noneLeft = await insert(ep, { path: 'C:\\Desktop\\x.txt', hash: H3, at: 2 * MINUTE });

    assert.deepEqual([afterRename.event_type, afterRename.source_path], ['copy', 'C:\\Docs\\a-final.txt']);
    assert.deepEqual([afterMove.event_type, afterMove.source_path], ['copy', 'C:\\Archive\\m.txt']);
    assert.deepEqual([noneLeft.event_type, noneLeft.source_path], ['create', null]);
  });

  test('I2. rename, move, modify and delete rows are never reclassified', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\src.txt', hash: H, at: 0 });

    const rows = await insertEach(ep, [
      { type: 'rename', path: 'C:\\r2.txt', oldPath: 'C:\\r1.txt', hash: H, at: MINUTE },
      { type: 'move', path: 'C:\\sub\\m.txt', oldPath: 'C:\\m.txt', hash: H, at: 2 * MINUTE },
      { type: 'modify', path: 'C:\\other.txt', hash: H, at: 3 * MINUTE },
      { type: 'delete', path: 'C:\\gone.txt', at: 4 * MINUTE },
    ]);

    assert.deepEqual(rows.map((r) => r.event_type), ['rename', 'move', 'modify', 'delete']);
    assert.ok(rows.every((r) => r.source_path === null));
  });

  test('J. multiple valid sources: one copy event, the most recent source, alphabetical tie-break', async () => {
    const ep = await createEndpoint(db);
    await insertEach(ep, [
      { path: 'C:\\Docs\\r.docx', hash: H, at: 0 },
      { path: 'C:\\Downloads\\r.docx', hash: H, at: 10 * MINUTE },
      { path: 'E:\\r.docx', hash: H, at: 20 * MINUTE },
    ]);
    const dest = await insert(ep, { path: 'C:\\Desktop\\r.docx', hash: H, at: 30 * MINUTE });

    await insertEach(ep, [
      { path: 'C:\\Y\\t.txt', hash: H2, at: 40 * MINUTE },
      { path: 'C:\\X\\t.txt', hash: H2, at: 40 * MINUTE },
      { path: 'C:\\Z\\t.txt', hash: H2, at: 40 * MINUTE },
    ]);
    const tied = await insert(ep, { path: 'C:\\W\\t.txt', hash: H2, at: 41 * MINUTE });

    assert.deepEqual([dest.event_type, dest.source_path], ['copy', 'E:\\r.docx']);
    const destRows = (await db.query(`select count(*)::int n from public.file_events where file_path = 'C:\\Desktop\\r.docx'`)).rows[0].n;
    assert.equal(destRows, 1);
    assert.deepEqual([tied.event_type, tied.source_path], ['copy', 'C:\\X\\t.txt']);
  });

  test('K. copy of a copy: the intermediate copy is the source', async () => {
    const ep = await createEndpoint(db);
    const [a, b, c] = await insertEach(ep, [
      { path: 'C:\\A.doc', hash: H, at: 0 },
      { path: 'C:\\B.doc', hash: H, at: MINUTE },
      { path: 'C:\\C.doc', hash: H, at: 2 * MINUTE },
    ]);

    assert.equal(a.event_type, 'create');
    assert.deepEqual([b.event_type, b.source_path], ['copy', 'C:\\A.doc']);
    assert.deepEqual([c.event_type, c.source_path], ['copy', 'C:\\B.doc']);
  });

  test('L. empty files are never copies of other empty files', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\New Text Document.txt', hash: EMPTY_SHA256, at: 0 });

    const other = await insert(ep, { path: 'C:\\placeholder.txt', hash: EMPTY_SHA256, at: MINUTE });

    assert.equal(other.event_type, 'create');
    assert.equal(other.source_path, null);
  });

  test('null hash -> create (a file the agent could not hash can never be matched)', async () => {
    const ep = await createEndpoint(db);
    await insert(ep, { path: 'C:\\a.txt', hash: H, at: 0 });

    const dest = await insert(ep, { path: 'C:\\b.txt', hash: null, at: MINUTE });

    assert.equal(dest.event_type, 'create');
  });

  test('N. source and destination in one INSERT statement: the later row sees the earlier one', async () => {
    const ep = await createEndpoint(db);

    const rows = await insertAll(ep, [
      { path: 'C:\\src.txt', hash: H, at: 0 },
      { path: 'C:\\dst.txt', hash: H, at: MINUTE },
    ]);

    assert.deepEqual(rows.map((r) => [r.event_type, r.source_path]), [['create', null], ['copy', 'C:\\src.txt']]);
  });
});

describe('file_events constraints (enforced by PostgreSQL)', () => {
  test('copy requires source_path', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(ep, { type: 'copy', path: 'C:\\a.txt', hash: H }), true);
  });

  test('source_path is rejected on every non-copy event type', async () => {
    const ep = await createEndpoint(db);
    // A create with no matching source stays a create, so its source_path is invalid.
    assert.equal(await rejects(ep, { type: 'create', path: 'C:\\a.txt', hash: H, sourcePath: 'C:\\x.txt' }), true);
    assert.equal(await rejects(ep, { type: 'modify', path: 'C:\\a.txt', hash: H, sourcePath: 'C:\\x.txt' }), true);
    assert.equal(await rejects(ep, { type: 'delete', path: 'C:\\a.txt', sourcePath: 'C:\\x.txt' }), true);
    assert.equal(await rejects(ep, { type: 'rename', path: 'C:\\b.txt', oldPath: 'C:\\a.txt', sourcePath: 'C:\\x.txt' }), true);
  });

  test('a well-formed copy row is accepted', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(ep, { type: 'copy', path: 'C:\\b.txt', hash: H, sourcePath: 'C:\\a.txt' }), false);
  });

  test('delete never carries a hash', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(ep, { type: 'delete', path: 'C:\\a.txt', hash: H }), true);
    assert.equal(await rejects(ep, { type: 'delete', path: 'C:\\a.txt', hash: null }), false);
  });

  test('file_hash must be 64 lowercase hex characters', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(ep, { path: 'C:\\a.txt', hash: H.toUpperCase() }), true);
    assert.equal(await rejects(ep, { path: 'C:\\a.txt', hash: H.slice(0, 63) }), true);
    assert.equal(await rejects(ep, { path: 'C:\\a.txt', hash: `${H}0` }), true);
    assert.equal(await rejects(ep, { path: 'C:\\a.txt', hash: 'g'.repeat(64) }), true);
    assert.equal(await rejects(ep, { path: 'C:\\a.txt', hash: EMPTY_SHA256 }), false);
  });

  test('old_path only on rename/move, and unknown event types are rejected (unchanged)', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(ep, { type: 'create', path: 'C:\\b.txt', oldPath: 'C:\\a.txt' }), true);
    assert.equal(await rejects(ep, { type: 'copy', path: 'C:\\b.txt', oldPath: 'C:\\a.txt', hash: H, sourcePath: 'C:\\a.txt' }), true);
    assert.equal(await rejects(ep, { type: 'bogus', path: 'C:\\a.txt' }), true);
  });
});

// M. The agent-facing route in front of the same database: the real
// Express router, whose supabase insert is executed against PGlite.
describe('POST /api/agents/file-events -> PostgreSQL', () => {
  const { supabase } = require('../src/lib/supabaseClient');
  const { router } = require('../src/routes/agents');
  let server;
  let baseUrl;
  let originalFrom;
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
    originalFrom = supabase.from;
    endpointId = await createEndpoint(db);
    // Same auth stub as test/fileEventsIngest.test.js; the file_events
    // insert runs for real, as one statement, inside this test's transaction.
    const chain = (result, onInsert) => {
      const c = {
        select: () => c,
        eq: () => c,
        maybeSingle: () => Promise.resolve(result),
        insert: async (rows) => {
          try {
            await onInsert(rows);
            return { data: null, error: null };
          } catch (err) {
            return { data: null, error: { message: err.message } };
          }
        },
      };
      return c;
    };
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') return chain({ data: { endpoint_id: endpointId }, error: null });
      if (table === 'endpoints') return chain({ data: { id: endpointId, group_id: null }, error: null });
      if (table === 'file_events') {
        return chain(null, async (rows) => {
          const cols = Object.keys(rows[0]);
          const values = rows.map((_, i) => `(${cols.map((__, j) => `$${i * cols.length + j + 1}`).join(', ')})`);
          await db.query(
            `insert into public.file_events (${cols.join(', ')}) values ${values.join(', ')}`,
            rows.flatMap((r) => cols.map((k) => r[k])),
          );
        });
      }
      throw new Error(`unexpected supabase.from("${table}") call`);
    };
  });

  afterEach(() => {
    supabase.from = originalFrom;
  });

  const event = (overrides) => ({
    event_type: 'create',
    file_path: 'C:\\Users\\alice\\Desktop\\report.docx',
    file_name: 'report.docx',
    extension: 'docx',
    location_type: 'desktop',
    file_size_bytes: 1024,
    occurred_at: at(0),
    ...overrides,
  });

  async function post(events) {
    const res = await fetch(`${baseUrl}/file-events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer edlp_unit-test-token' },
      body: JSON.stringify({ events }),
    });
    return { status: res.status, body: await res.json() };
  }

  const stored = async () =>
    (await db.query(`select event_type, file_path, source_path from public.file_events where endpoint_id = $1 order by occurred_at`, [endpointId])).rows;

  test("M. an agent claiming 'copy' is rejected and nothing reaches file_events", async () => {
    const { status } = await post([event({ event_type: 'copy', file_hash: H })]);
    assert.equal(status, 400);
    assert.deepEqual(await stored(), []);
  });

  test('M. an agent supplying source_path is rejected and nothing reaches file_events', async () => {
    const { status } = await post([event({ file_hash: H, source_path: 'C:\\Users\\alice\\Documents\\report.docx' })]);
    assert.equal(status, 400);
    assert.deepEqual(await stored(), []);
  });

  test('an agent batch of plain creates is classified by the database', async () => {
    const { status, body } = await post([
      event({ file_path: 'C:\\Users\\alice\\Documents\\report.docx', file_hash: H, occurred_at: at(0) }),
      event({ file_path: 'C:\\Users\\alice\\Desktop\\report.docx', file_hash: H, occurred_at: at(MINUTE) }),
    ]);

    assert.equal(status, 200);
    assert.equal(body.inserted, 2);
    assert.deepEqual(await stored(), [
      { event_type: 'create', file_path: 'C:\\Users\\alice\\Documents\\report.docx', source_path: null },
      { event_type: 'copy', file_path: 'C:\\Users\\alice\\Desktop\\report.docx', source_path: 'C:\\Users\\alice\\Documents\\report.docx' },
    ]);
  });
});
