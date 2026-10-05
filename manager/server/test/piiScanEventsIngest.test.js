// Dummy credentials so requiring agents.js (which transitively loads
// supabaseClient.js) doesn't throw at import time -- same pattern as
// test/agents.test.js. supabase-js's createClient is lazy (no network
// contact until a query runs), and every query in this file is stubbed via
// supabase.from below, so no live DB is ever touched.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { supabase } = require('../src/lib/supabaseClient');
const { router, validatePiiScanEventItem } = require('../src/routes/agents');
const { hashApiToken } = require('../src/lib/token');

const VALID_TOKEN = 'edlp_unit-test-token';
const ENDPOINT_ID = '550e8400-e29b-41d4-a716-446655440000';

// Minimal fake Postgrest query-builder: chainable through
// select/eq/insert, terminal on maybeSingle()/insert() (both of which the
// real client treats as awaitable directly, no separate .then() call
// needed in the route handlers under test).
function makeChain(result) {
  const chain = {
    select() { return chain; },
    eq() { return chain; },
    maybeSingle() { return Promise.resolve(result); },
    insert() { return Promise.resolve(result); },
    upsert() { return Promise.resolve(result); },
  };
  return chain;
}

function stubAuthenticatedSupabase({ insertResult = { data: null, error: null } } = {}) {
  supabase.from = (table) => {
    if (table === 'endpoint_secrets') {
      return makeChain({ data: { endpoint_id: ENDPOINT_ID }, error: null });
    }
    if (table === 'endpoints') {
      return makeChain({ data: { id: ENDPOINT_ID, group_id: null }, error: null });
    }
    if (table === 'pii_scan_events') {
      return makeChain(insertResult);
    }
    throw new Error(`unexpected supabase.from("${table}") call`);
  };
}

function validEvent(overrides = {}) {
  return {
    detection_type: 'phone',
    masked_value: '030*******67',
    confidence: 0.9,
    risk_score: 60,
    file_path: 'C:\\Users\\test\\Desktop\\notes.csv',
    file_name: 'notes.csv',
    extension: 'csv',
    location_type: 'desktop',
    occurred_at: new Date().toISOString(),
    ...overrides,
  };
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

async function postPiiScanEvents(events, { token = VALID_TOKEN } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token !== null) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${baseUrl}/pii-scan-events`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ events }),
  });
  const body = await res.json();
  return { status: res.status, body };
}

describe('POST /api/agents/pii-scan-events', () => {
  test('rejects a request with no Authorization header, before ever touching supabase', async () => {
    supabase.from = () => {
      throw new Error('supabase.from must not be called for an unauthenticated request');
    };

    const { status, body } = await postPiiScanEvents([validEvent()], { token: null });

    assert.equal(status, 401);
    assert.equal(body.error, 'missing bearer token');
  });

  test('rejects an unknown/invalid bearer token', async () => {
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') {
        return makeChain({ data: null, error: null }); // no matching secret row
      }
      throw new Error(`unexpected supabase.from("${table}") call`);
    };

    const { status, body } = await postPiiScanEvents([validEvent()], { token: 'edlp_bogus-token' });

    assert.equal(status, 401);
    assert.equal(body.error, 'invalid token');
  });

  test('accepts a valid authenticated payload and inserts it', async () => {
    stubAuthenticatedSupabase();
    const hashedForSanityCheck = hashApiToken(VALID_TOKEN);
    assert.equal(typeof hashedForSanityCheck, 'string'); // exercised implicitly by authenticateAgent

    const { status, body } = await postPiiScanEvents([validEvent()]);

    assert.equal(status, 200);
    assert.deepEqual(body, { ok: true, inserted: 1 });
  });

  test('returns inserted: 0 for an empty events array without calling insert', async () => {
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') {
        return makeChain({ data: { endpoint_id: ENDPOINT_ID }, error: null });
      }
      if (table === 'endpoints') {
        return makeChain({ data: { id: ENDPOINT_ID, group_id: null }, error: null });
      }
      throw new Error(`pii_scan_events must not be touched for an empty batch (table: ${table})`);
    };

    const { status, body } = await postPiiScanEvents([]);

    assert.equal(status, 200);
    assert.deepEqual(body, { ok: true, inserted: 0 });
  });

  test('rejects a non-array events field, before ever touching supabase for the insert', async () => {
    stubAuthenticatedSupabase();

    const headers = { 'Content-Type': 'application/json', Authorization: `Bearer ${VALID_TOKEN}` };
    const res = await fetch(`${baseUrl}/pii-scan-events`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ events: 'not-an-array' }),
    });
    const body = await res.json();

    assert.equal(res.status, 400);
    assert.equal(body.error, 'events must be an array');
  });

  test('rejects a batch over the per-request cap', async () => {
    stubAuthenticatedSupabase();
    const oversized = new Array(1001).fill({});

    const { status, body } = await postPiiScanEvents(oversized);

    assert.equal(status, 400);
    assert.match(body.error, /must not exceed 1000/);
  });

  test('rejects a malformed item (missing masked_value) without ever attempting the insert', async () => {
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') {
        return makeChain({ data: { endpoint_id: ENDPOINT_ID }, error: null });
      }
      if (table === 'endpoints') {
        return makeChain({ data: { id: ENDPOINT_ID, group_id: null }, error: null });
      }
      throw new Error(`pii_scan_events insert must not be attempted for a malformed payload (table: ${table})`);
    };

    const { status, body } = await postPiiScanEvents([validEvent({ masked_value: undefined })]);

    assert.equal(status, 400);
    assert.match(body.error, /masked_value/);
  });

  test('rejects an unknown detection_type', async () => {
    stubAuthenticatedSupabase();

    const { status, body } = await postPiiScanEvents([validEvent({ detection_type: 'ssn' })]);

    assert.equal(status, 400);
    assert.match(body.error, /detection_type/);
  });

  test('surfaces a 500 when the insert itself fails', async () => {
    stubAuthenticatedSupabase({ insertResult: { data: null, error: { message: 'boom' } } });

    const { status, body } = await postPiiScanEvents([validEvent()]);

    assert.equal(status, 500);
    assert.equal(body.error, 'internal error');
  });
});

describe('validatePiiScanEventItem', () => {
  test('returns null for a fully valid item', () => {
    assert.equal(validatePiiScanEventItem(validEvent(), 0), null);
  });

  test('rejects a missing/unknown detection_type', () => {
    assert.match(validatePiiScanEventItem(validEvent({ detection_type: undefined }), 0), /detection_type/);
    assert.match(validatePiiScanEventItem(validEvent({ detection_type: 'ssn' }), 0), /detection_type/);
  });

  test('requires rule_name for custom_regex/custom_keyword detections', () => {
    const err = validatePiiScanEventItem(
      validEvent({ detection_type: 'custom_regex', rule_name: undefined }),
      2
    );
    assert.match(err, /events\[2\]\.rule_name is required/);

    assert.equal(
      validatePiiScanEventItem(validEvent({ detection_type: 'custom_regex', rule_name: 'Employee ID' }), 0),
      null
    );
  });

  test('rejects a missing masked_value', () => {
    assert.match(validatePiiScanEventItem(validEvent({ masked_value: undefined }), 0), /masked_value/);
    assert.match(validatePiiScanEventItem(validEvent({ masked_value: '' }), 0), /masked_value/);
  });

  test('rejects confidence outside [0, 1]', () => {
    assert.match(validatePiiScanEventItem(validEvent({ confidence: 1.5 }), 0), /confidence/);
    assert.match(validatePiiScanEventItem(validEvent({ confidence: -0.1 }), 0), /confidence/);
    assert.match(validatePiiScanEventItem(validEvent({ confidence: 'high' }), 0), /confidence/);
  });

  test('rejects a non-integer or out-of-range risk_score', () => {
    assert.match(validatePiiScanEventItem(validEvent({ risk_score: 60.5 }), 0), /risk_score/);
    assert.match(validatePiiScanEventItem(validEvent({ risk_score: 101 }), 0), /risk_score/);
    assert.match(validatePiiScanEventItem(validEvent({ risk_score: -1 }), 0), /risk_score/);
  });

  test('rejects a missing file_path or file_name', () => {
    assert.match(validatePiiScanEventItem(validEvent({ file_path: undefined }), 0), /file_path/);
    assert.match(validatePiiScanEventItem(validEvent({ file_name: undefined }), 0), /file_name/);
  });

  test('rejects an unknown location_type', () => {
    assert.match(validatePiiScanEventItem(validEvent({ location_type: 'cloud_drive' }), 0), /location_type/);
  });

  test('rejects a policy_id that is not a valid UUID, but allows null', () => {
    assert.match(validatePiiScanEventItem(validEvent({ policy_id: 'not-a-uuid' }), 0), /policy_id/);
    assert.equal(validatePiiScanEventItem(validEvent({ policy_id: null }), 0), null);
    assert.equal(
      validatePiiScanEventItem(validEvent({ policy_id: '550e8400-e29b-41d4-a716-446655440000' }), 0),
      null
    );
  });

  test('rejects a missing or unparseable occurred_at', () => {
    assert.match(validatePiiScanEventItem(validEvent({ occurred_at: undefined }), 0), /occurred_at/);
    assert.match(validatePiiScanEventItem(validEvent({ occurred_at: 'not-a-date' }), 0), /occurred_at/);
  });

  test('rejects a non-object item', () => {
    assert.match(validatePiiScanEventItem(null, 3), /events\[3\]/);
    assert.match(validatePiiScanEventItem('nope', 3), /events\[3\]/);
  });
});
