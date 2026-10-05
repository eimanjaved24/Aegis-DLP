// Sensitive file classification (migration 0033): the agent's per-scan
// summary through POST /api/agents/file-classifications into the real
// schema (PGlite, every migration applied), the "current level" view, the
// policy setting for clean files, scan_trigger on PII events, and how
// GET /api/file-events attaches a level to each row and filters by detected
// type. Dummy credentials; no live DB is touched.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const fileEventsRouter = require('../src/routes/fileEvents');
const { validateDiscoveryConfig } = require('../src/routes/policies');

const AT = '2026-10-05T12:00:00.000Z';
const LATER = '2026-10-05T12:05:00.000Z';
const EP1 = '11111111-1111-1111-1111-111111111111';
const EP2 = '22222222-2222-2222-2222-222222222222';

const clean = (o = {}) => ({
  file_path: 'C:\\Users\\Test\\Documents\\notes.txt',
  file_name: 'notes.txt',
  extension: 'txt',
  location_type: 'documents',
  classification: 'internal',
  finding_count: 0,
  max_risk_score: null,
  bulk: false,
  policy_id: null,
  scan_trigger: 'on_change',
  content_source: 'text',
  classified_at: AT,
  ...o,
});
const sensitive = (o = {}) => clean({ classification: 'confidential', finding_count: 2, max_risk_score: 65, ...o });

async function withServer(app, fn) {
  const server = app.listen(0);
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

describe('validateFileClassificationItem', () => {
  const v = (item) => agents.validateFileClassificationItem(item, 0);

  test('accepts each level with consistent findings', () => {
    assert.equal(v(clean()), null);
    assert.equal(v(clean({ classification: 'public' })), null);
    assert.equal(v(sensitive()), null);
    assert.equal(v(sensitive({ classification: 'restricted', max_risk_score: 95 })), null);
    assert.equal(v(sensitive({ classification: 'restricted', bulk: true, finding_count: 12 })), null);
    assert.equal(v(clean({ scan_trigger: 'on_demand' })), null);
  });

  test('the level must agree with the findings', () => {
    assert.match(v(clean({ classification: 'confidential' })), /does not match finding_count 0/);
    assert.match(v(sensitive({ classification: 'internal' })), /does not match/);
    assert.match(v(sensitive({ classification: 'public' })), /does not match/);
    assert.match(v(clean({ max_risk_score: 10 })), /must be null when there are no findings/);
    assert.match(v(sensitive({ max_risk_score: null })), /between 0 and 100 when there are findings/);
    assert.match(v(clean({ bulk: true })), /bulk requires findings/);
  });

  test('rejects unknown values and missing fields', () => {
    assert.match(v(clean({ classification: 'secret' })), /classification must be one of/);
    assert.match(v(clean({ scan_trigger: undefined })), /scan_trigger must be one of/);
    assert.match(v(clean({ scan_trigger: 'nightly' })), /scan_trigger/);
    assert.match(v(clean({ location_type: 'c_drive' })), /location_type/);
    assert.match(v(clean({ file_path: '' })), /file_path is required/);
    assert.match(v(clean({ finding_count: -1 })), /non-negative integer/);
    assert.match(v(clean({ classified_at: 'soon' })), /classified_at/);
    assert.match(v(clean({ policy_id: 'not-a-uuid' })), /policy_id/);
    assert.match(v(clean({ content_source: 'html' })), /content_source/);
    assert.match(v(null), /must be an object/);
  });
});

describe('PII events: scan_trigger', () => {
  const base = {
    detection_type: 'card_number', masked_value: '**** 1111', confidence: 0.95, risk_score: 95,
    file_path: 'C:\\x\\a.txt', file_name: 'a.txt', location_type: 'documents', occurred_at: AT,
  };
  test('optional; on_change / on_demand only', () => {
    assert.equal(agents.validatePiiScanEventItem(base, 0), null);
    assert.equal(agents.validatePiiScanEventItem({ ...base, scan_trigger: 'on_demand' }, 0), null);
    assert.match(agents.validatePiiScanEventItem({ ...base, scan_trigger: 'weekly' }, 0), /scan_trigger/);
  });
});

describe('pii_discovery policy: unmatched_classification', () => {
  const config = { location_types: ['documents'], detectors: ['card_number'] };
  test('optional, and absent stays absent (existing policies keep their stored config)', () => {
    const { value } = validateDiscoveryConfig(config);
    assert.equal('unmatched_classification' in value, false);
  });
  test('public or internal only -- never a sensitive level for clean files', () => {
    assert.equal(validateDiscoveryConfig({ ...config, unmatched_classification: 'public' }).value.unmatched_classification, 'public');
    assert.equal(validateDiscoveryConfig({ ...config, unmatched_classification: 'internal' }).value.unmatched_classification, 'internal');
    assert.match(validateDiscoveryConfig({ ...config, unmatched_classification: 'confidential' }).error, /unmatched_classification/);
    assert.match(validateDiscoveryConfig({ ...config, unmatched_classification: 'restricted' }).error, /unmatched_classification/);
  });
});

describe('file_classifications in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;
  before(async () => {
    ({ db } = await createMigratedDb());
    app = express();
    app.use(express.json());
    app.use('/api/agents', agents.router);
  });
  after(async () => {
    await db.close();
  });
  beforeEach(async () => {
    await db.query('begin');
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['file_classifications', 'pii_scan_events']);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  const post = (route, body) => withServer(app, async (base) => {
    const res = await fetch(`${base}/api/agents/${route}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' },
      body: JSON.stringify(body),
    });
    return { status: res.status, body: await res.json() };
  });

  test('a batch is stored under the authenticated endpoint; the latest scan is the current level', async () => {
    const res = await post('file-classifications', {
      classifications: [
        clean({ classified_at: AT }),
        sensitive({ classification: 'restricted', max_risk_score: 95, classified_at: LATER, scan_trigger: 'on_demand' }),
        clean({ file_path: 'C:\\Users\\Test\\Desktop\\b.txt', file_name: 'b.txt', location_type: 'desktop', classification: 'public' }),
      ],
    });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(res.body.inserted, 3);

    const history = (await db.query('select endpoint_id from public.file_classifications')).rows;
    assert.equal(history.length, 3);
    assert.ok(history.every((r) => r.endpoint_id === endpointId));

    const latest = (await db.query(
      'select file_path, classification, scan_trigger from public.file_classifications_latest where endpoint_id = $1 order by file_path',
      [endpointId])).rows;
    assert.deepEqual(latest, [
      { file_path: 'C:\\Users\\Test\\Desktop\\b.txt', classification: 'public', scan_trigger: 'on_change' },
      { file_path: 'C:\\Users\\Test\\Documents\\notes.txt', classification: 'restricted', scan_trigger: 'on_demand' },
    ]);
  });

  test('an older scan arriving late does not replace a newer level', async () => {
    await post('file-classifications', { classifications: [sensitive({ classified_at: LATER })] });
    await post('file-classifications', { classifications: [clean({ classified_at: AT })] });
    const latest = (await db.query('select classification from public.file_classifications_latest where endpoint_id = $1', [endpointId])).rows;
    assert.deepEqual(latest, [{ classification: 'confidential' }]);
  });

  test('an invalid item rejects the whole batch (nothing stored)', async () => {
    const res = await post('file-classifications', { classifications: [clean(), clean({ classification: 'restricted' })] });
    assert.equal(res.status, 400);
    assert.match(res.body.error, /classifications\[1\]/);
    assert.equal((await db.query('select count(*)::int as n from public.file_classifications')).rows[0].n, 0);
  });

  test('the table itself refuses a level that disagrees with its findings', async () => {
    for (const [level, count, risk] of [['confidential', 0, null], ['internal', 1, 65], ['restricted', 0, null]]) {
      await db.query('savepoint s');
      await assert.rejects(db.query(
        `insert into public.file_classifications (endpoint_id, file_path, file_name, location_type, classification, finding_count, max_risk_score, scan_trigger, classified_at)
         values ($1, 'C:\\x\\a.txt', 'a.txt', 'documents', $2, $3, $4, 'on_change', $5)`, [endpointId, level, count, risk, AT]));
      await db.query('rollback to savepoint s');
    }
  });

  test('the view runs with the reader\'s rights (RLS on the table still applies)', async () => {
    const { rows } = await db.query("select reloptions from pg_class where relname = 'file_classifications_latest'");
    assert.ok(rows[0].reloptions.includes('security_invoker=true'));
    const rls = (await db.query("select relrowsecurity from pg_class where relname = 'file_classifications'")).rows[0];
    assert.equal(rls.relrowsecurity, true);
  });

  test('PII events carry scan_trigger into the table', async () => {
    const res = await post('pii-scan-events', {
      events: [{
        detection_type: 'card_number', masked_value: '**** 1111', confidence: 0.95, risk_score: 95,
        file_path: 'C:\\x\\a.txt', file_name: 'a.txt', location_type: 'documents', occurred_at: AT, scan_trigger: 'on_demand',
      }],
    });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.deepEqual((await db.query('select scan_trigger from public.pii_scan_events')).rows, [{ scan_trigger: 'on_demand' }]);
  });
});

describe('attachClassifications', () => {
  const { attachClassifications, classificationLookupKeys } = fileEventsRouter;
  const cls = (endpoint, path, level, o = {}) => ({
    endpoint_id: endpoint, file_path: path, classification: level, finding_count: level === 'internal' ? 0 : 1,
    max_risk_score: level === 'internal' ? null : 65, bulk: false, scan_trigger: 'on_change', classified_at: AT, ...o,
  });

  test('own path, inherited from the old path for a move, never across endpoints, none for deletes or unscanned files', () => {
    const events = [
      { endpoint_id: EP1, event_type: 'create', file_path: 'C:\\a.txt' },
      { endpoint_id: EP1, event_type: 'move', file_path: 'C:\\D\\b.txt', old_path: 'C:\\b.txt' },
      { endpoint_id: EP2, event_type: 'create', file_path: 'C:\\a.txt' },
      { endpoint_id: EP1, event_type: 'delete', file_path: 'C:\\a.txt' },
      { endpoint_id: EP1, event_type: 'modify', file_path: 'C:\\never.txt' },
    ];
    const out = attachClassifications(events, [cls(EP1, 'C:\\a.txt', 'restricted'), cls(EP1, 'C:\\b.txt', 'confidential')]);
    assert.equal(out[0].classification.level, 'restricted');
    assert.equal(out[0].classification.inherited_from, undefined);
    assert.deepEqual([out[1].classification.level, out[1].classification.inherited_from], ['confidential', 'C:\\b.txt']);
    assert.equal(out[2].classification, null); // same path, other endpoint
    assert.equal(out[3].classification, null);
    assert.equal(out[4].classification, null);
  });

  test("a move's own (newer) scan wins over the old path's", () => {
    const out = attachClassifications(
      [{ endpoint_id: EP1, event_type: 'move', file_path: 'C:\\D\\b.txt', old_path: 'C:\\b.txt' }],
      [cls(EP1, 'C:\\b.txt', 'confidential'), cls(EP1, 'C:\\D\\b.txt', 'internal')],
    );
    assert.deepEqual([out[0].classification.level, out[0].classification.inherited_from], ['internal', undefined]);
  });

  test('a copy does not inherit (only move/rename keep the same file)', () => {
    const keys = classificationLookupKeys([{ endpoint_id: EP1, event_type: 'copy', file_path: 'C:\\c.txt', old_path: null, source_path: 'C:\\a.txt' }]);
    assert.deepEqual([...keys.get(EP1)], ['C:\\c.txt']);
  });
});

describe('GET /api/file-events (Supabase stubbed)', () => {
  let app;
  let calls;
  let originalFrom;
  let originalGetUser;
  let classificationError;

  // A chainable, awaitable stand-in for a PostgREST query builder that
  // records every filter applied to it.
  function builder(table, result) {
    const ops = [];
    calls.push({ table, ops });
    const b = new Proxy({}, {
      get(_, prop) {
        if (prop === 'then') return (resolve) => resolve(typeof result === 'function' ? result(ops) : result);
        if (prop === 'maybeSingle') return () => Promise.resolve({ data: { role: 'read_only' }, error: null });
        return (...args) => {
          ops.push([prop, ...args]);
          return b;
        };
      },
    });
    return b;
  }

  const EVENTS = [
    { id: 'e1', endpoint_id: EP1, event_type: 'create', file_path: 'C:\\a.txt', detected_file_type: 'text' },
    { id: 'e2', endpoint_id: EP1, event_type: 'move', file_path: 'C:\\D\\b.txt', old_path: 'C:\\b.txt', detected_file_type: 'pdf' },
  ];
  const LATEST = [
    { endpoint_id: EP1, file_path: 'C:\\a.txt', classification: 'restricted', finding_count: 3, max_risk_score: 95, bulk: false, scan_trigger: 'on_demand', classified_at: AT },
    { endpoint_id: EP1, file_path: 'C:\\b.txt', classification: 'internal', finding_count: 0, max_risk_score: null, bulk: false, scan_trigger: 'on_change', classified_at: AT },
  ];

  before(() => {
    app = express();
    app.use('/api', fileEventsRouter);
  });
  beforeEach(() => {
    calls = [];
    classificationError = null;
    originalFrom = supabase.from;
    originalGetUser = supabase.auth.getUser;
    supabase.auth.getUser = async () => ({ data: { user: { id: 'u1', email: 'r@example.test' } }, error: null });
    supabase.from = (table) => {
      if (table === 'profiles') return builder(table, null);
      if (table === 'file_events') return builder(table, { data: EVENTS, error: null, count: EVENTS.length });
      if (table === 'file_classifications_latest') {
        return builder(table, (ops) => {
          if (classificationError) return { data: null, error: { message: classificationError } };
          const ep = ops.find((o) => o[0] === 'eq')[2];
          const paths = ops.find((o) => o[0] === 'in')[2];
          return { data: LATEST.filter((r) => r.endpoint_id === ep && paths.includes(r.file_path)), error: null };
        });
      }
      throw new Error(`unexpected table ${table}`);
    };
  });
  afterEach(() => {
    supabase.from = originalFrom;
    supabase.auth.getUser = originalGetUser;
  });

  const get = (qs) => withServer(app, async (base) => {
    const res = await fetch(`${base}/api/file-events${qs}`, { headers: { authorization: 'Bearer t' } });
    return { status: res.status, body: await res.json() };
  });

  test('detected_file_type filters in the database query', async () => {
    const res = await get('?detected_file_type=pdf');
    assert.equal(res.status, 200);
    const fileEventsOps = calls.find((c) => c.table === 'file_events').ops;
    assert.deepEqual(fileEventsOps.filter((o) => o[0] === 'eq'), [['eq', 'detected_file_type', 'pdf']]);
  });

  test('an unknown detected_file_type is a 400, not an empty result', async () => {
    const res = await get('?detected_file_type=docm');
    assert.equal(res.status, 400);
    assert.match(res.body.error, /detected_file_type must be one of/);
  });

  test('each row carries its current level; a move inherits from its old path', async () => {
    const res = await get('');
    assert.equal(res.status, 200);
    assert.equal(res.body.data[0].classification.level, 'restricted');
    assert.equal(res.body.data[0].classification.scan_trigger, 'on_demand');
    assert.deepEqual([res.body.data[1].classification.level, res.body.data[1].classification.inherited_from], ['internal', 'C:\\b.txt']);
    assert.equal(res.body.classifications_unavailable, undefined);
  });

  test('a failed classification lookup still returns the events, flagged', async () => {
    classificationError = 'boom';
    const res = await get('');
    assert.equal(res.status, 200);
    assert.equal(res.body.data.length, 2);
    assert.equal(res.body.classifications_unavailable, true);
  });

  test('filter values come from the backend validation sets', async () => {
    const res = await withServer(app, async (base) => {
      const r = await fetch(`${base}/api/file-events/filters`, { headers: { authorization: 'Bearer t' } });
      return r.json();
    });
    assert.deepEqual(res.detected_file_types, [...agents.VALID_DETECTED_FILE_TYPES]);
    assert.deepEqual(res.classifications, ['public', 'internal', 'confidential', 'restricted']);
    assert.deepEqual(res.event_types, [...fileEventsRouter.VALID_EVENT_TYPES]);
  });
});
