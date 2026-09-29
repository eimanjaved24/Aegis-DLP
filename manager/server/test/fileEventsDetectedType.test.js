// detected_file_type (migration 0029): the file type the agent identified
// from the file's bytes. Checked against a real PostgreSQL (PGlite, every
// migration applied) and through the real ingestion route; plus a guard
// that the agent, the database and the route all agree on the same set of
// type names.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const { router, validateFileEventItem, VALID_DETECTED_FILE_TYPES } = require('../src/routes/agents');

const REPO = path.join(__dirname, '..', '..', '..');
const H = 'a'.repeat(64);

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

describe('one set of type names: agent, database, route', () => {
  test('FileTypeDetector.Types, the 0029 check constraint and the route agree exactly', () => {
    const cs = fs.readFileSync(path.join(REPO, 'agent', 'Services', 'FileTypeDetector.cs'), 'utf8');
    const csBlock = cs.match(/Types\s*=\s*\{([\s\S]*?)\};/)[1];
    const agentTypes = [...csBlock.matchAll(/"([a-z0-9_]+)"/g)].map((m) => m[1]).sort();

    const sql = fs.readFileSync(path.join(REPO, 'manager', 'supabase', 'migrations', '0029_file_event_detected_type.sql'), 'utf8');
    const sqlBlock = sql.match(/detected_file_type in \(([\s\S]*?)\)/)[1];
    const dbTypes = [...sqlBlock.matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1]).sort();

    assert.ok(agentTypes.length >= 10);
    assert.deepEqual(dbTypes, agentTypes);
    assert.deepEqual([...VALID_DETECTED_FILE_TYPES].sort(), agentTypes);
  });
});

describe('file_events.detected_file_type in PostgreSQL', () => {
  const insert = (ep, { type = 'create', detected, hash = null }) =>
    db.query(
      `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, file_hash, detected_file_type)
       values ($1, $2, 'C:\\report.txt', 'report.txt', 'txt', 'desktop', '2026-09-20T12:00:00Z', $3, $4)
       returning extension, detected_file_type`,
      [ep, type, hash, detected],
    );

  async function rejects(fn) {
    await db.query('savepoint s');
    try {
      await fn();
      await db.query('release savepoint s');
      return false;
    } catch {
      await db.query('rollback to savepoint s');
      return true;
    }
  }

  test('stores the detected type separately from the extension (renamed executable)', async () => {
    const ep = await createEndpoint(db);
    const { rows } = await insert(ep, { detected: 'exe', hash: H });
    assert.deepEqual(rows[0], { extension: 'txt', detected_file_type: 'exe' });
  });

  test('NULL is valid (older agents, unreadable files) and every declared type is accepted', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(() => insert(ep, { detected: null })), false);
    for (const t of VALID_DETECTED_FILE_TYPES) {
      assert.equal(await rejects(() => insert(ep, { detected: t })), false, `rejected ${t}`);
    }
  });

  test('rejects an undeclared type, and any type on a delete', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await rejects(() => insert(ep, { detected: 'EXE' })), true);
    assert.equal(await rejects(() => insert(ep, { detected: 'mp3' })), true);
    assert.equal(await rejects(() => insert(ep, { type: 'delete', detected: 'pdf' })), true);
    assert.equal(await rejects(() => insert(ep, { type: 'delete', detected: null })), false);
  });

  test('a copy keeps its detected type through copy classification', async () => {
    const ep = await createEndpoint(db);
    await db.query(
      `insert into public.file_events (endpoint_id, event_type, file_path, file_name, location_type, occurred_at, file_hash, detected_file_type)
       values ($1, 'create', 'C:\\a.exe', 'a.exe', 'desktop', '2026-09-20T12:00:00Z', $2, 'exe'),
              ($1, 'create', 'C:\\b.txt', 'b.txt', 'desktop', '2026-09-20T12:01:00Z', $2, 'exe')`,
      [ep, H],
    );
    const { rows } = await db.query(`select event_type, detected_file_type from public.file_events where file_path = 'C:\\b.txt'`);
    assert.deepEqual(rows[0], { event_type: 'copy', detected_file_type: 'exe' });
  });
});

describe('validateFileEventItem: detected_file_type', () => {
  const event = (o) => ({
    event_type: 'create', file_path: 'C:\\a.txt', file_name: 'a.txt', location_type: 'desktop', occurred_at: '2026-09-20T12:00:00Z', ...o,
  });

  test('accepts absent, null and every declared type', () => {
    assert.equal(validateFileEventItem(event({}), 0), null);
    assert.equal(validateFileEventItem(event({ detected_file_type: null }), 0), null);
    for (const t of VALID_DETECTED_FILE_TYPES) assert.equal(validateFileEventItem(event({ detected_file_type: t }), 0), null);
  });

  test('rejects undeclared values and a type on a delete', () => {
    assert.match(validateFileEventItem(event({ detected_file_type: 'PDF' }), 0), /detected_file_type must be one of/);
    assert.match(validateFileEventItem(event({ detected_file_type: 42 }), 0), /detected_file_type must be one of/);
    assert.match(validateFileEventItem(event({ event_type: 'delete', detected_file_type: 'pdf' }), 0), /not allowed on a delete/);
  });
});

describe('POST /api/agents/file-events -> PostgreSQL: detected_file_type', () => {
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

  async function post(events) {
    const res = await fetch(`${baseUrl}/file-events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer edlp_unit-test-token' },
      body: JSON.stringify({ events }),
    });
    return res.status;
  }

  const e = (o) => ({ event_type: 'create', file_name: 'report.txt', extension: 'txt', location_type: 'desktop', occurred_at: '2026-09-20T12:00:00Z', ...o });

  test('persists it, and an older agent without the field stores NULL', async () => {
    assert.equal(await post([
      e({ file_path: 'C:\\a\\report.txt', file_hash: H, detected_file_type: 'exe' }),
      e({ file_path: 'C:\\b\\old-agent.txt' }),
    ]), 200);

    const { rows } = await db.query(
      'select file_path, extension, detected_file_type from public.file_events where endpoint_id = $1 order by file_path', [endpointId]);
    assert.deepEqual(rows, [
      { file_path: 'C:\\a\\report.txt', extension: 'txt', detected_file_type: 'exe' },
      { file_path: 'C:\\b\\old-agent.txt', extension: 'txt', detected_file_type: null },
    ]);
  });

  test('an undeclared type is rejected before anything is stored', async () => {
    assert.equal(await post([e({ file_path: 'C:\\x.txt', detected_file_type: 'mp3' })]), 400);
    const { rows } = await db.query('select count(*)::int n from public.file_events where endpoint_id = $1', [endpointId]);
    assert.equal(rows[0].n, 0);
  });
});
