// Dummy credentials so requiring agents.js (which transitively loads
// supabaseClient.js) doesn't throw at import time. supabase-js's createClient
// is lazy -- it makes no network contact until a query is run -- and this test
// only exercises the pure buildUpdateCheckFilter function, so no live DB is
// needed and no real secret is ever used.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { buildUpdateCheckFilter } = require('../src/routes/agents');

const UUID = '550e8400-e29b-41d4-a716-446655440000';
const OTHER_UUID = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';

describe('buildUpdateCheckFilter', () => {
  test('returns the all + device filter for an endpoint with no group_id', () => {
    const filter = buildUpdateCheckFilter({ id: UUID, group_id: null });
    assert.equal(
      filter,
      'target_type.eq.all,and(target_type.eq.device,target_id.eq.550e8400-e29b-41d4-a716-446655440000)'
    );
  });

  test('includes the group clause when group_id is present', () => {
    const filter = buildUpdateCheckFilter({ id: UUID, group_id: OTHER_UUID });
    assert.equal(
      filter,
      'target_type.eq.all,and(target_type.eq.device,target_id.eq.550e8400-e29b-41d4-a716-446655440000),and(target_type.eq.group,target_id.eq.6ba7b810-9dad-11d1-80b4-00c04fd430c8)'
    );
  });

  test('treats undefined group_id like null (no group clause)', () => {
    const filter = buildUpdateCheckFilter({ id: UUID });
    assert.equal(
      filter,
      'target_type.eq.all,and(target_type.eq.device,target_id.eq.550e8400-e29b-41d4-a716-446655440000)'
    );
  });

  test('returns null for a missing/undefined endpoint', () => {
    assert.equal(buildUpdateCheckFilter(undefined), null);
    assert.equal(buildUpdateCheckFilter(null), null);
  });

  test('returns null when endpoint.id is not a valid UUID', () => {
    assert.equal(buildUpdateCheckFilter({ id: 'not-a-uuid', group_id: null }), null);
  });

  test('returns null when endpoint.group_id is present but not a valid UUID', () => {
    assert.equal(buildUpdateCheckFilter({ id: UUID, group_id: 'not-a-uuid' }), null);
  });

  // Regression: these strings contain PostgREST filter-special characters
  // (,) !&|*.:) that, if interpolated unchecked, would break out of the
  // `target_id.eq.<value>` clause and alter query semantics. The function
  // must reject them rather than embedding them in the raw filter string.
  test('rejects an id containing PostgREST-special characters', () => {
    const malicious = 'x),target_type.eq.all --';
    assert.equal(buildUpdateCheckFilter({ id: malicious, group_id: null }), null);
  });

  test('rejects a group_id containing PostgREST-special characters', () => {
    const malicious = 'x),target_id.eq.evil';
    assert.equal(buildUpdateCheckFilter({ id: UUID, group_id: malicious }), null);
  });

  test('malicious input never leaks special chars into the filter string', () => {
    const maliciousId = 'a),injected.eq.1';
    const result = buildUpdateCheckFilter({ id: maliciousId, group_id: null });
    // Either a valid UUID-based filter is returned, or null -- never a string
    // that embeds the attacker-controlled payload.
    if (result !== null) {
      assert.ok(!result.includes('injected'), 'filter must not embed the malicious payload');
      assert.ok(!result.includes(')'), 'filter must not embed breakout characters');
    } else {
      assert.equal(result, null);
    }
  });
});
