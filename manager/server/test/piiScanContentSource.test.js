// pii_scan_events.content_source (migration 0030): which path the scanned
// text came through -- 'text' or the DOCX/XLSX/PDF extractor. Validation,
// the PostgreSQL constraint (PGlite, every migration applied) and the real
// /api/agents/pii-scan-events route; older agents without the field still
// insert.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const { router, validatePiiScanEventItem } = require('../src/routes/agents');

const SOURCES = ['text', 'docx', 'xlsx', 'pdf'];

function detection(overrides = {}) {
  return {
    detection_type: 'card_number',
    masked_value: '4111 **** **** 1111',
    confidence: 0.95,
    risk_score: 90,
    has_checksum: true,
    checksum_valid: true,
    file_path: 'C:\\Users\\alice\\Documents\\statement.pdf',
    file_name: 'statement.pdf',
    extension: 'pdf',
    location_type: 'documents',
    occurred_at: '2026-09-20T12:00:00.000Z',
    ...overrides,
  };
}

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

describe('validatePiiScanEventItem: content_source', () => {
  test('accepts absent, null and every source', () => {
    assert.equal(validatePiiScanEventItem(detection(), 0), null);
    assert.equal(validatePiiScanEventItem(detection({ content_source: null }), 0), null);
    for (const s of SOURCES) assert.equal(validatePiiScanEventItem(detection({ content_source: s }), 0), null);
  });

  test('rejects anything else', () => {
    assert.match(validatePiiScanEventItem(detection({ content_source: 'pptx' }), 0), /content_source must be one of/);
    assert.match(validatePiiScanEventItem(detection({ content_source: 'PDF' }), 0), /content_source must be one of/);
  });
});

describe('pii_scan_events.content_source in PostgreSQL', () => {
  async function insert(ep, source) {
    await db.query('savepoint s');
    try {
      await db.query(
        `insert into public.pii_scan_events (endpoint_id, detection_type, masked_value, confidence, risk_score, file_path, file_name, location_type, content_source)
         values ($1, 'phone', '030*******67', 0.9, 60, 'C:\\a.docx', 'a.docx', 'desktop', $2)`,
        [ep, source],
      );
      await db.query('release savepoint s');
      return true;
    } catch {
      await db.query('rollback to savepoint s');
      return false;
    }
  }

  test('NULL and every declared source are accepted; anything else is rejected', async () => {
    const ep = await createEndpoint(db);
    assert.equal(await insert(ep, null), true);
    for (const s of SOURCES) assert.equal(await insert(ep, s), true, `rejected ${s}`);
    assert.equal(await insert(ep, 'pptx'), false);
    assert.equal(await insert(ep, 'Text'), false);
  });
});

describe('POST /api/agents/pii-scan-events -> PostgreSQL: content_source', () => {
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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['pii_scan_events']);
  });

  afterEach(() => restore());

  async function post(events) {
    const res = await fetch(`${baseUrl}/pii-scan-events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer edlp_unit-test-token' },
      body: JSON.stringify({ events }),
    });
    return res.status;
  }

  test('persists the source, and an older agent without it stores NULL', async () => {
    assert.equal(await post([
      detection({ file_name: 'a.pdf', content_source: 'pdf' }),
      detection({ file_name: 'b.csv', extension: 'csv', detection_type: 'phone', masked_value: '030*******67' }),
    ]), 200);

    const { rows } = await db.query(
      'select file_name, content_source, masked_value from public.pii_scan_events where endpoint_id = $1 order by file_name', [endpointId]);
    assert.deepEqual(rows.map((r) => [r.file_name, r.content_source]), [['a.pdf', 'pdf'], ['b.csv', null]]);
    assert.ok(rows.every((r) => r.masked_value.includes('*'))); // only masked values are stored
  });

  test('an undeclared source is rejected before anything is stored', async () => {
    assert.equal(await post([detection({ content_source: 'pptx' })]), 400);
    const { rows } = await db.query('select count(*)::int n from public.pii_scan_events where endpoint_id = $1', [endpointId]);
    assert.equal(rows[0].n, 0);
  });
});
