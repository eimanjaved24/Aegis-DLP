// GET /api/file-events filter: 'copy' (migration 0027) is a filterable
// event type alongside the five the agent reports. Dummy credentials as in
// test/piiScanEvents.test.js; no live DB is touched.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const router = require('../src/routes/fileEvents');

describe('GET /api/file-events event_type filter', () => {
  test("accepts 'copy' and every agent-reported type", () => {
    assert.deepEqual(
      [...router.VALID_EVENT_TYPES].sort(),
      ['copy', 'create', 'delete', 'modify', 'move', 'rename'],
    );
  });

  test('the module still exports the router itself', () => {
    assert.equal(typeof router, 'function');
    assert.equal(typeof router.use, 'function');
  });
});
