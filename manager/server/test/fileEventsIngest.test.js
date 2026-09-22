// POST /api/agents/file-events: user_name / old_path (migration 0023)
// are validated and persisted, older-agent payloads without them still
// insert (as NULL), and auth is unchanged. Same stubbed-supabase harness
// as test/piiScanEvents.test.js -- no live DB is touched.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { supabase } = require('../src/lib/supabaseClient');
const { router, validateFileEventItem } = require('../src/routes/agents');

const VALID_TOKEN = 'edlp_unit-test-token';
const ENDPOINT_ID = '550e8400-e29b-41d4-a716-446655440000';

function makeChain(result, onInsert) {
  const chain = {
    select() { return chain; },
    eq() { return chain; },
    maybeSingle() { return Promise.resolve(result); },
    insert(rows) {
      if (onInsert) onInsert(rows);
      return Promise.resolve(result);
    },
  };
  return chain;
}

// Returns the array that captures every row handed to
// supabase.from('file_events').insert(...).
function stubAuthenticatedSupabase() {
  const inserted = [];
  supabase.from = (table) => {
    if (table === 'endpoint_secrets') {
      return makeChain({ data: { endpoint_id: ENDPOINT_ID }, error: null });
    }
    if (table === 'endpoints') {
      return makeChain({ data: { id: ENDPOINT_ID, group_id: null }, error: null });
    }
    if (table === 'file_events') {
      return makeChain({ data: null, error: null }, (rows) => inserted.push(...rows));
    }
    throw new Error(`unexpected supabase.from("${table}") call`);
  };
  return inserted;
}

function validEvent(overrides = {}) {
  return {
    event_type: 'create',
    file_path: 'C:\\Users\\alice\\Desktop\\report.docx',
    file_name: 'report.docx',
    extension: 'docx',
    location_type: 'desktop',
    file_size_bytes: 1024,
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

async function postFileEvents(events, { token = VALID_TOKEN } = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (token !== null) {
    headers.Authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${baseUrl}/file-events`, {
    method: 'POST',
    headers,
    body: JSON.stringify({ events }),
  });
  return { status: res.status, body: await res.json() };
}

describe('POST /api/agents/file-events -- user_name / old_path', () => {
  test('persists user_name and old_path for a rename', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status, body } = await postFileEvents([
      validEvent({
        event_type: 'rename',
        file_path: 'C:\\Users\\alice\\Desktop\\final.docx',
        file_name: 'final.docx',
        old_path: 'C:\\Users\\alice\\Desktop\\draft.docx',
        user_name: 'CONTOSO\\alice',
      }),
    ]);

    assert.equal(status, 200);
    assert.equal(body.inserted, 1);
    assert.equal(inserted.length, 1);
    assert.equal(inserted[0].endpoint_id, ENDPOINT_ID);
    assert.equal(inserted[0].old_path, 'C:\\Users\\alice\\Desktop\\draft.docx');
    assert.equal(inserted[0].file_path, 'C:\\Users\\alice\\Desktop\\final.docx');
    assert.equal(inserted[0].user_name, 'CONTOSO\\alice');
  });

  test('persists old_path for a move', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status } = await postFileEvents([
      validEvent({ event_type: 'move', old_path: 'C:\\Users\\alice\\Desktop\\report.docx', user_name: 'CONTOSO\\alice' }),
    ]);

    assert.equal(status, 200);
    assert.equal(inserted[0].event_type, 'move');
    assert.equal(inserted[0].old_path, 'C:\\Users\\alice\\Desktop\\report.docx');
  });

  test('create/delete get user_name and an explicit NULL old_path', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status } = await postFileEvents([
      validEvent({ event_type: 'create', user_name: 'CONTOSO\\alice', old_path: null }),
      validEvent({ event_type: 'delete', user_name: 'CONTOSO\\alice', file_size_bytes: null }),
    ]);

    assert.equal(status, 200);
    assert.deepEqual(inserted.map((r) => r.old_path), [null, null]);
    assert.deepEqual(inserted.map((r) => r.user_name), ['CONTOSO\\alice', 'CONTOSO\\alice']);
  });

  test('an older agent payload with neither field still inserts, as NULLs', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status, body } = await postFileEvents([validEvent({ event_type: 'rename' })]);

    assert.equal(status, 200);
    assert.equal(body.inserted, 1);
    assert.equal(inserted[0].old_path, null);
    assert.equal(inserted[0].user_name, null);
  });

  test('rejects old_path on a non-rename/move event instead of storing a fabricated value', async () => {
    const inserted = stubAuthenticatedSupabase();

    const { status, body } = await postFileEvents([
      validEvent({ event_type: 'create', old_path: 'C:\\somewhere\\else.docx' }),
    ]);

    assert.equal(status, 400);
    assert.match(body.error, /old_path is only allowed for rename\/move events/);
    assert.equal(inserted.length, 0);
  });

  test('rejects a non-string user_name or old_path', async () => {
    stubAuthenticatedSupabase();

    const badUser = await postFileEvents([validEvent({ user_name: 42 })]);
    const badOldPath = await postFileEvents([validEvent({ event_type: 'rename', old_path: { x: 1 } })]);
    const emptyOldPath = await postFileEvents([validEvent({ event_type: 'rename', old_path: '' })]);

    assert.equal(badUser.status, 400);
    assert.match(badUser.body.error, /user_name must be a string or null/);
    assert.equal(badOldPath.status, 400);
    assert.equal(emptyOldPath.status, 400);
  });

  test('still requires authentication before touching supabase', async () => {
    supabase.from = () => {
      throw new Error('supabase.from must not be called for an unauthenticated request');
    };

    const { status } = await postFileEvents([validEvent({ user_name: 'CONTOSO\\alice' })], { token: null });

    assert.equal(status, 401);
  });
});

describe('validateFileEventItem', () => {
  test('existing validation is unchanged: bad event_type still rejected', () => {
    assert.match(validateFileEventItem(validEvent({ event_type: 'copy' }), 0), /event_type must be one of/);
  });

  test('accepts undefined and null for both new fields', () => {
    assert.equal(validateFileEventItem(validEvent(), 0), null);
    assert.equal(validateFileEventItem(validEvent({ user_name: null, old_path: null }), 0), null);
  });
});
