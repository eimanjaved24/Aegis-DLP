// POST /api/agents/phishing-url-events: agent authentication is enforced
// before any insert, the endpoint a row is filed under comes from the
// bearer token (never the body), and the blocklist/typosquat field rules
// that mirror phishing_url_events' check constraints (migration 0025) are
// enforced. Same stubbed-supabase harness as test/fileEventsIngest.test.js
// -- no live DB is touched.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { supabase } = require('../src/lib/supabaseClient');
const { router } = require('../src/routes/agents');

const VALID_TOKEN = 'edlp_unit-test-token';
const ENDPOINT_ID = '550e8400-e29b-41d4-a716-446655440000';
const OTHER_ENDPOINT_ID = '11111111-2222-3333-4444-555555555555';

function makeChain(result, onInsert) {
  const chain = {
    select() { return chain; },
    eq() { return chain; },
    maybeSingle() { return Promise.resolve(result); },
    insert(rows) {
      if (onInsert) onInsert(rows);
      return Promise.resolve(result);
    },
    upsert(rows) {
      if (onInsert) onInsert(rows);
      return Promise.resolve(result);
    },
  };
  return chain;
}

// Returns the array capturing every row handed to
// supabase.from('phishing_url_events').insert(...).
function stubAuthenticatedSupabase({ insertResult = { data: null, error: null } } = {}) {
  const inserted = [];
  supabase.from = (table) => {
    if (table === 'endpoint_secrets') {
      return makeChain({ data: { endpoint_id: ENDPOINT_ID }, error: null });
    }
    if (table === 'endpoints') {
      return makeChain({ data: { id: ENDPOINT_ID, group_id: null }, error: null });
    }
    if (table === 'phishing_url_events') {
      return makeChain(insertResult, (rows) => inserted.push(...rows));
    }
    throw new Error(`unexpected supabase.from("${table}") call`);
  };
  return inserted;
}

function typosquatEvent(overrides = {}) {
  return {
    url: 'https://paypal-login-verify.example/signin',
    host: 'paypal-login-verify.example',
    browser_process_name: 'msedge',
    browser_process_id: 4242,
    match_type: 'typosquat',
    matched_brand: 'paypal.com',
    notes: 'brand + suspicious keyword',
    occurred_at: new Date().toISOString(),
    ...overrides,
  };
}

function blocklistEvent(overrides = {}) {
  return typosquatEvent({ match_type: 'blocklist', matched_brand: undefined, blocklist_source: 'urlhaus', ...overrides });
}

let server;
let baseUrl;
let originalFrom;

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

beforeEach(() => {
  originalFrom = supabase.from;
});

afterEach(() => {
  supabase.from = originalFrom;
});

async function post(events, { token = VALID_TOKEN, body } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token !== null) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${baseUrl}/phishing-url-events`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body ?? { events }),
  });
  return { status: res.status, body: await res.json() };
}

describe('POST /api/agents/phishing-url-events -- authentication', () => {
  test('rejects a request with no bearer token, before touching supabase', async () => {
    supabase.from = () => {
      throw new Error('supabase.from must not be called for an unauthenticated request');
    };

    const { status, body } = await post([typosquatEvent()], { token: null });

    assert.equal(status, 401);
    assert.equal(body.error, 'missing bearer token');
  });

  test('rejects an unknown token without ever inserting', async () => {
    let insertAttempted = false;
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') return makeChain({ data: null, error: null });
      if (table === 'phishing_url_events') insertAttempted = true;
      throw new Error(`unexpected supabase.from("${table}") call`);
    };

    const { status, body } = await post([typosquatEvent()], { token: 'edlp_bogus' });

    assert.equal(status, 401);
    assert.equal(body.error, 'invalid token');
    assert.equal(insertAttempted, false);
  });

  test('files rows under the authenticated endpoint, ignoring any endpoint_id in the body', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status } = await post([typosquatEvent({ endpoint_id: OTHER_ENDPOINT_ID })]);

    assert.equal(status, 200);
    assert.equal(inserted.length, 1);
    assert.equal(inserted[0].endpoint_id, ENDPOINT_ID);
  });
});

describe('POST /api/agents/phishing-url-events -- ingestion', () => {
  test('persists a typosquat and a blocklist detection with their exclusive fields', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status, body } = await post([typosquatEvent(), blocklistEvent()]);

    assert.equal(status, 200);
    assert.equal(body.inserted, 2);
    assert.deepEqual(
      inserted.map((r) => [r.match_type, r.matched_brand, r.blocklist_source]),
      [['typosquat', 'paypal.com', null], ['blocklist', null, 'urlhaus']],
    );
    assert.equal(inserted[0].url, 'https://paypal-login-verify.example/signin');
  });

  test('empty batch inserts nothing', async () => {
    const inserted = stubAuthenticatedSupabase();
    const { status, body } = await post([]);
    assert.equal(status, 200);
    assert.equal(body.inserted, 0);
    assert.equal(inserted.length, 0);
  });

  test('rejects a batch over the per-request cap', async () => {
    const inserted = stubAuthenticatedSupabase();
    // Minimal items: the cap is checked before per-item validation, and
    // 1001 full events would exceed express.json()'s 100kb default body
    // limit (413) before the route ever ran -- same approach as
    // piiScanEventsIngest.test.js.
    const { status, body } = await post(new Array(1001).fill({}));
    assert.equal(status, 400);
    assert.match(body.error, /must not exceed 1000/);
    assert.equal(inserted.length, 0);
  });

  test('rejects a non-array events field', async () => {
    stubAuthenticatedSupabase();
    const { status } = await post(null, { body: { events: 'nope' } });
    assert.equal(status, 400);
  });

  test('surfaces a 500 when the insert fails', async () => {
    stubAuthenticatedSupabase({ insertResult: { data: null, error: { message: 'boom' } } });
    const { status, body } = await post([typosquatEvent()]);
    assert.equal(status, 500);
    assert.equal(body.error, 'internal error');
  });
});

describe('POST /api/agents/phishing-url-events -- validation mirrors the DB constraints', () => {
  const cases = [
    ['unknown match_type', typosquatEvent({ match_type: 'ml_model' }), /match_type must be one of/],
    ['typosquat without matched_brand', typosquatEvent({ matched_brand: undefined }), /matched_brand is required/],
    ['typosquat with blocklist_source', typosquatEvent({ blocklist_source: 'urlhaus' }), /blocklist_source must not be set/],
    ['blocklist without blocklist_source', blocklistEvent({ blocklist_source: undefined }), /blocklist_source is required/],
    ['blocklist with matched_brand', blocklistEvent({ matched_brand: 'paypal.com' }), /matched_brand must not be set/],
    ['missing url', typosquatEvent({ url: undefined }), /url is required/],
    ['negative browser_process_id', typosquatEvent({ browser_process_id: -1 }), /browser_process_id/],
    ['missing notes', typosquatEvent({ notes: '' }), /notes is required/],
    ['bad occurred_at', typosquatEvent({ occurred_at: 'not a date' }), /occurred_at/],
  ];

  for (const [name, event, expected] of cases) {
    test(`rejects ${name} without inserting`, async () => {
      const inserted = stubAuthenticatedSupabase();
      const { status, body } = await post([event]);
      assert.equal(status, 400);
      assert.match(body.error, expected);
      assert.equal(inserted.length, 0);
    });
  }
});
