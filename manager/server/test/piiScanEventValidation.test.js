// Dummy credentials so requiring agents.js (which transitively loads
// supabaseClient.js) doesn't throw at import time -- same reasoning as
// test/agents.test.js. This file only exercises the pure
// validatePiiScanEventItem function, so no live DB is needed.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { validatePiiScanEventItem } = require('../src/routes/agents');

const UUID = '550e8400-e29b-41d4-a716-446655440000';

// A minimal valid item matching the pii_scan_events check constraints
// (migration 0022) and the synthetic fixture shape used throughout this
// feature's own verification report.
function validItem(overrides = {}) {
  return {
    detection_type: 'card_number',
    masked_value: '************1111',
    confidence: 0.96,
    risk_score: 85,
    has_checksum: true,
    checksum_valid: true,
    file_path: 'C:\\Users\\synthetic\\Documents\\employee_records.txt',
    file_name: 'employee_records.txt',
    extension: 'txt',
    location_type: 'documents',
    policy_id: UUID,
    occurred_at: '2026-01-01T12:00:00Z',
    ...overrides,
  };
}

describe('validatePiiScanEventItem', () => {
  test('accepts a fully-specified valid item', () => {
    assert.equal(validatePiiScanEventItem(validItem(), 0), null);
  });

  test('accepts a valid item with only the required fields', () => {
    const minimal = {
      detection_type: 'iban',
      masked_value: '**** **** **** 1234',
      confidence: 0.65,
      risk_score: 40,
      file_path: '/home/synthetic/notes.csv',
      file_name: 'notes.csv',
      location_type: 'desktop',
      occurred_at: '2026-01-01T12:00:00Z',
    };
    assert.equal(validatePiiScanEventItem(minimal, 0), null);
  });

  test('rejects a non-object item', () => {
    assert.match(validatePiiScanEventItem(null, 2), /events\[2\] must be an object/);
    assert.match(validatePiiScanEventItem('nope', 2), /events\[2\] must be an object/);
  });

  test('rejects a missing/invalid detection_type', () => {
    assert.match(
      validatePiiScanEventItem(validItem({ detection_type: undefined }), 0).toString(),
      /detection_type must be one of/
    );
    assert.match(
      validatePiiScanEventItem(validItem({ detection_type: 'ssn' }), 0).toString(),
      /detection_type must be one of/
    );
  });

  test('requires rule_name for custom_regex/custom_keyword detections', () => {
    const missingRuleName = validatePiiScanEventItem(
      validItem({ detection_type: 'custom_regex', rule_name: undefined }),
      1
    );
    assert.match(missingRuleName, /rule_name is required when detection_type is "custom_regex"/);

    const withRuleName = validatePiiScanEventItem(
      validItem({ detection_type: 'custom_keyword', rule_name: 'internal-project-codenames' }),
      1
    );
    assert.equal(withRuleName, null);
  });

  test('rejects a non-string rule_name for a non-custom detection type', () => {
    const result = validatePiiScanEventItem(validItem({ rule_name: 123 }), 0);
    assert.match(result, /rule_name must be a string or null/);
  });

  test('rejects a missing masked_value', () => {
    const result = validatePiiScanEventItem(validItem({ masked_value: '' }), 0);
    assert.match(result, /masked_value is required/);
  });

  test('rejects confidence outside 0-1 or non-numeric', () => {
    assert.match(validatePiiScanEventItem(validItem({ confidence: 1.5 }), 0), /confidence must be a number between 0 and 1/);
    assert.match(validatePiiScanEventItem(validItem({ confidence: -0.1 }), 0), /confidence must be a number between 0 and 1/);
    assert.match(validatePiiScanEventItem(validItem({ confidence: '0.9' }), 0), /confidence must be a number between 0 and 1/);
  });

  test('rejects a non-integer or out-of-range risk_score', () => {
    assert.match(validatePiiScanEventItem(validItem({ risk_score: 150 }), 0), /risk_score must be an integer between 0 and 100/);
    assert.match(validatePiiScanEventItem(validItem({ risk_score: -1 }), 0), /risk_score must be an integer between 0 and 100/);
    assert.match(validatePiiScanEventItem(validItem({ risk_score: 42.5 }), 0), /risk_score must be an integer between 0 and 100/);
  });

  test('rejects non-boolean has_checksum/checksum_valid', () => {
    assert.match(validatePiiScanEventItem(validItem({ has_checksum: 'yes' }), 0), /has_checksum must be a boolean/);
    assert.match(validatePiiScanEventItem(validItem({ checksum_valid: 'yes' }), 0), /checksum_valid must be a boolean/);
  });

  test('rejects missing file_path or file_name', () => {
    assert.match(validatePiiScanEventItem(validItem({ file_path: '' }), 0), /file_path is required/);
    assert.match(validatePiiScanEventItem(validItem({ file_name: '' }), 0), /file_name is required/);
  });

  test('rejects a missing/invalid location_type', () => {
    assert.match(validatePiiScanEventItem(validItem({ location_type: 'cloud_drive' }), 0), /location_type must be one of/);
  });

  test('rejects an invalid policy_id', () => {
    assert.match(validatePiiScanEventItem(validItem({ policy_id: 'not-a-uuid' }), 0), /policy_id must be a valid id or null/);
  });

  test('accepts a null policy_id', () => {
    assert.equal(validatePiiScanEventItem(validItem({ policy_id: null }), 0), null);
  });

  test('rejects a missing/invalid occurred_at', () => {
    assert.match(validatePiiScanEventItem(validItem({ occurred_at: undefined }), 0), /occurred_at must be a valid timestamp/);
    assert.match(validatePiiScanEventItem(validItem({ occurred_at: 'not-a-date' }), 0), /occurred_at must be a valid timestamp/);
  });
});
