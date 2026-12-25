'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { syncSource } = require('../src/lib/ueba/sync');

test('an error recorded on an empty source is cleared by the next clean pass', async () => {
  const { db } = await createMigratedDb();
  try {
    const client = makeRpcClient(db);
    const lastError = async () => (await db.query("select last_error from public.ueba_sync_state where source = 'browser_upload_events'")).rows[0]?.last_error ?? null;
    await client.rpc('ueba_ingest_batch', { p_source: 'browser_upload_events', p_events: [], p_cursor_ts: null, p_cursor_id: null, p_rejected: 0, p_error: 'cursor: TypeError: fetch failed' });
    assert.equal(await lastError(), 'cursor: TypeError: fetch failed');
    const result = await syncSource('browser_upload_events', { client, now: new Date('2026-10-06T12:00:00Z') });
    assert.equal(result.error, undefined);
    assert.equal(result.read, 0);
    assert.equal(await lastError(), null);
  } finally {
    await db.close();
  }
});
