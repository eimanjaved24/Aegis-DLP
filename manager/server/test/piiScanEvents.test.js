// Dummy credentials so requiring piiScanEvents.js (which transitively loads
// supabaseClient.js) doesn't throw at import time -- same reasoning as
// test/agents.test.js. This file only exercises the pure
// parsePiiScanEventsQuery function, so no live DB is needed.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { parsePiiScanEventsQuery } = require('../src/routes/piiScanEvents');

const UUID = '550e8400-e29b-41d4-a716-446655440000';

describe('parsePiiScanEventsQuery', () => {
  test('defaults page/pageSize when the query is empty', () => {
    const result = parsePiiScanEventsQuery({});
    assert.equal(result.error, undefined);
    assert.equal(result.page, 1);
    assert.equal(result.pageSize, 50);
  });

  test('accepts a fully-specified valid query', () => {
    const result = parsePiiScanEventsQuery({
      page: '2',
      pageSize: '25',
      endpoint_id: UUID,
      detection_type: 'card_number',
      location_type: 'downloads',
      checksum_valid: 'true',
      policy_id: UUID,
      risk_min: '50',
      risk_max: '90',
      from: '2026-01-01T00:00:00Z',
      to: '2026-02-01T00:00:00Z',
    });
    assert.equal(result.error, undefined);
    assert.equal(result.page, 2);
    assert.equal(result.pageSize, 25);
    assert.deepEqual(result.filters, {
      endpointId: UUID,
      detectionType: 'card_number',
      locationType: 'downloads',
      checksumValid: true,
      policyId: UUID,
      riskMin: 50,
      riskMax: 90,
      fromDate: '2026-01-01T00:00:00Z',
      toDate: '2026-02-01T00:00:00Z',
    });
  });

  test('clamps pageSize to the 1-200 range', () => {
    assert.equal(parsePiiScanEventsQuery({ pageSize: '9999' }).pageSize, 200);
    // '0' is falsy, so (like GET /api/browser-upload-events) it falls back
    // to the 50 default rather than clamping to 1.
    assert.equal(parsePiiScanEventsQuery({ pageSize: '0' }).pageSize, 50);
    assert.equal(parsePiiScanEventsQuery({ pageSize: '-5' }).pageSize, 1);
  });

  test('floors page at 1', () => {
    assert.equal(parsePiiScanEventsQuery({ page: '0' }).page, 1);
    assert.equal(parsePiiScanEventsQuery({ page: '-5' }).page, 1);
  });

  test('rejects an invalid endpoint_id', () => {
    const result = parsePiiScanEventsQuery({ endpoint_id: 'not-a-uuid' });
    assert.match(result.error, /endpoint_id must be a valid id/);
  });

  test('rejects an invalid detection_type', () => {
    const result = parsePiiScanEventsQuery({ detection_type: 'ssn' });
    assert.match(result.error, /detection_type must be one of/);
  });

  test('rejects an invalid location_type', () => {
    const result = parsePiiScanEventsQuery({ location_type: 'cloud_drive' });
    assert.match(result.error, /location_type must be one of/);
  });

  test('rejects an invalid checksum_valid value', () => {
    const result = parsePiiScanEventsQuery({ checksum_valid: 'yes' });
    assert.match(result.error, /checksum_valid must be "true" or "false"/);
  });

  test('rejects an invalid policy_id', () => {
    const result = parsePiiScanEventsQuery({ policy_id: 'not-a-uuid' });
    assert.match(result.error, /policy_id must be a valid id/);
  });

  test('rejects a non-integer or out-of-range risk_min', () => {
    assert.match(parsePiiScanEventsQuery({ risk_min: 'abc' }).error, /risk_min must be an integer/);
    assert.match(parsePiiScanEventsQuery({ risk_min: '-1' }).error, /risk_min must be an integer/);
    assert.match(parsePiiScanEventsQuery({ risk_min: '101' }).error, /risk_min must be an integer/);
  });

  test('rejects a non-integer or out-of-range risk_max', () => {
    assert.match(parsePiiScanEventsQuery({ risk_max: 'abc' }).error, /risk_max must be an integer/);
    assert.match(parsePiiScanEventsQuery({ risk_max: '101' }).error, /risk_max must be an integer/);
  });

  test('rejects risk_min greater than risk_max', () => {
    const result = parsePiiScanEventsQuery({ risk_min: '80', risk_max: '20' });
    assert.match(result.error, /risk_min must not be greater than risk_max/);
  });

  test('rejects an invalid from date', () => {
    const result = parsePiiScanEventsQuery({ from: 'not-a-date' });
    assert.match(result.error, /from must be a valid date/);
  });

  test('rejects an invalid to date', () => {
    const result = parsePiiScanEventsQuery({ to: 'not-a-date' });
    assert.match(result.error, /to must be a valid date/);
  });
});
