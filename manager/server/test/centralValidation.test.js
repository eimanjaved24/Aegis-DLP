// Central Security Event Processing Engine, Phase 1: canonical event validation.
// Pure; SYNTHETIC events.

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');

const { normalizeSourceRow, validateCanonicalEvent, rejectionReason, EVENT_FIELDS } = require('../src/lib/central');

const NOW = new Date('2026-12-14T12:00:00.000Z');
const EP = '22222222-2222-4222-8222-222222222222';
const ID = '00000000-0000-4000-8000-000000000001';

function good(overrides = {}) {
  const r = normalizeSourceRow('file_events', {
    id: ID, endpoint_id: EP, event_type: 'copy', file_path: 'E:\\a.docx', extension: 'docx', location_type: 'usb', file_hash: 'ab'.repeat(32),
    user_name: 'ACME\\Alice', occurred_at: '2026-12-01T09:00:00Z', synced_at: '2026-12-01T09:00:02Z',
  }, { now: NOW });
  assert.equal(r.ok, true);
  return { ...r.event, ...overrides };
}
const codes = (e) => (validateCanonicalEvent(e, { now: NOW }).errors || []).map((x) => `${x.field}:${x.code}`);

describe('validateCanonicalEvent', () => {
  test('a normalizer-produced event is valid and declares every column exactly once', () => {
    assert.deepEqual(validateCanonicalEvent(good(), { now: NOW }), { ok: true });
    assert.deepEqual(Object.keys(good()).sort(), [...EVENT_FIELDS].sort());
  });

  test('identity of the event and its source is checked', () => {
    assert.deepEqual(codes(good({ event_id: 'nope' })), ['event_id:invalid_uuid']);
    assert.deepEqual(codes(good({ source_row_id: null })), ['source_row_id:invalid_uuid']);
    assert.deepEqual(codes(good({ endpoint_id: '' })), ['endpoint_id:invalid_uuid']);
    assert.deepEqual(codes(good({ source_event_id: 'x' })), ['source_event_id:invalid_uuid']);
    assert.deepEqual(codes(good({ source_table: 'evil_table' })), ['source_table:unknown_source_table']);
    assert.deepEqual(codes(good({ source_module: 'usb' })), ['source_module:module_not_valid_for_table']);
    assert.deepEqual(codes(good({ event_type: 'File.Copy' })), ['event_type:invalid']);
    assert.deepEqual(codes(good({ event_type: 'copy' })), ['event_type:invalid'], 'an event type is always namespaced');
    assert.deepEqual(codes(good({ schema_version: 0 })), ['schema_version:invalid']);
  });

  test('timestamps must parse, be plausible and not be in the future', () => {
    assert.deepEqual(codes(good({ event_timestamp: 'yesterday' })), ['event_timestamp:invalid']);
    assert.deepEqual(codes(good({ event_timestamp: null })), ['event_timestamp:invalid']);
    assert.deepEqual(codes(good({ event_timestamp: '1999-01-01T00:00:00Z' })), ['event_timestamp:implausible']);
    assert.deepEqual(codes(good({ event_timestamp: '2026-12-14T12:30:00Z' })), ['event_timestamp:in_the_future']);
    assert.deepEqual(codes(good({ event_timestamp: '2026-12-14T12:03:00Z' })), [], 'small clock skew is tolerated');
    assert.deepEqual(codes(good({ ingestion_timestamp: 'x' })), ['ingestion_timestamp:invalid']);
    assert.deepEqual(codes(good({ ingestion_timestamp: null })), [], 'unknown receipt time is allowed (and flagged by the normalizer)');
  });

  test('attribution must be internally consistent (no false certainty)', () => {
    const inferred = good();
    assert.deepEqual(codes({ ...inferred, user_attribution: 'confirmed' }), ['attribution_basis:inconsistent_with_attribution']);
    assert.deepEqual(codes({ ...inferred, attribution_confidence: 'high' }), ['attribution_confidence:inconsistent_with_basis']);
    assert.deepEqual(codes({ ...inferred, user_id: null }), ['user_id:required_for_attribution']);
    assert.deepEqual(codes({ ...inferred, user_attribution: 'bogus' }).includes('user_attribution:invalid'), true);
    const device = good({ user_id: null, user_attribution: 'device_level', attribution_basis: 'none', attribution_confidence: 'none' });
    assert.deepEqual(codes(device), []);
    assert.deepEqual(codes({ ...device, user_id: 'acme\\alice' }), ['user_id:not_allowed_without_attribution']);
    assert.deepEqual(codes({ ...device, user_sid: 'S-1-5-21-1-2-3-1001' }), ['user_id:not_allowed_without_attribution']);
    assert.deepEqual(codes({ ...inferred, user_sid: 'S-1-oops' }), ['user_sid:invalid']);
    assert.deepEqual(codes({ ...inferred, windows_session_id: -1 }), ['windows_session_id:invalid']);
  });

  test('process, file and network fields are bounded and path-free', () => {
    assert.deepEqual(codes(good({ process_name: 'C:\\Windows\\x.exe' })), ['process_name:invalid_or_contains_path']);
    assert.deepEqual(codes(good({ process_name: 'a/b.exe' })), ['process_name:invalid_or_contains_path']);
    assert.deepEqual(codes(good({ process_id: -5 })), ['process_id:invalid']);
    assert.deepEqual(codes(good({ file_content_hash: 'ABC' })), ['file_content_hash:invalid']);
    assert.deepEqual(codes(good({ file_path_hash: 'C:\\raw\\path.docx' })), ['file_path_hash:invalid'], 'a raw path can never pass as a path hash');
    assert.deepEqual(codes(good({ file_extension: '.docx' })), ['file_extension:invalid']);
    assert.deepEqual(codes(good({ source_address: '10.0.0.1/24' })), ['source_address:invalid_ip']);
    assert.deepEqual(codes(good({ destination_address: 'example.com' })), ['destination_address:invalid_ip']);
    assert.deepEqual(codes(good({ destination_port: 70000 })), ['destination_port:invalid_port']);
    assert.deepEqual(codes(good({ destination_host: 'Files.Example.com' })), ['destination_host:invalid']);
  });

  test('what the source reported is range-checked, and later-phase fields stay constrained', () => {
    assert.deepEqual(codes(good({ source_risk_score: 101 })), ['source_risk_score:out_of_range']);
    assert.deepEqual(codes(good({ source_risk_score: 7.5 })), ['source_risk_score:out_of_range']);
    assert.deepEqual(codes(good({ source_risk_band: 'extreme' })), ['source_risk_band:invalid']);
    assert.deepEqual(codes(good({ classification: 'secret' })), ['classification:invalid']);
    assert.deepEqual(codes(good({ severity: 'catastrophic' })), ['severity:invalid']);
    assert.deepEqual(codes(good({ severity: 'high' })), [], 'the five-level scale is accepted for Phase 4');
    assert.deepEqual(codes(good({ risk_indicators: ['Has Space'] })), ['risk_indicators:invalid']);
    assert.deepEqual(codes(good({ risk_indicators: Array(17).fill('a') })), ['risk_indicators:invalid']);
    assert.deepEqual(codes(good({ risk_indicators: 'blocked' })), ['risk_indicators:invalid']);
    assert.deepEqual(codes(good({ quality_flags: ['OK'] })), ['quality_flags:invalid']);
  });

  test('metadata: bounded, scalar, and free of forbidden keys', () => {
    assert.deepEqual(codes(good({ metadata: { file_path: 'C:\\x' } })), ['metadata:forbidden_key']);
    assert.deepEqual(codes(good({ metadata: { url: 'https://x' } })), ['metadata:forbidden_key']);
    assert.deepEqual(codes(good({ metadata: { masked_value: '4111' } })), ['metadata:forbidden_key']);
    assert.deepEqual(codes(good({ metadata: { nested: { a: 1 } } })), ['metadata:non_scalar_value']);
    assert.deepEqual(codes(good({ metadata: { list: [1] } })), ['metadata:non_scalar_value']);
    assert.deepEqual(codes(good({ metadata: { source_keys: { file_path: 'x' } } })), ['metadata:invalid_source_keys']);
    assert.deepEqual(codes(good({ metadata: { source_keys: { a: 1 } } })), ['metadata:invalid_source_keys']);
    assert.deepEqual(codes(good({ metadata: { blob: 'x'.repeat(5000) } })), ['metadata:too_large']);
    assert.deepEqual(codes(good({ metadata: [] })), ['metadata:not_an_object']);
    assert.deepEqual(codes(good({ metadata: null })), ['metadata:not_an_object']);
    assert.deepEqual(codes(good({ metadata: { source_keys: { device_key: 'dev-1' }, n: 1, b: true, s: 'x' } })), []);
  });

  test('unknown fields are refused (no smuggling extra data past the schema)', () => {
    assert.deepEqual(codes(good({ file_path: 'C:\\secret.docx' })), ['file_path:unknown_field']);
    assert.deepEqual(codes(good({ masked_value: '4111' })), ['masked_value:unknown_field']);
  });

  test('it never throws, whatever it is given', () => {
    for (const v of [null, undefined, 1, 'x', [], () => {}, Symbol('s'), { metadata: { get x() { throw new Error('boom'); } } }]) {
      let r;
      try { r = validateCanonicalEvent(v, { now: NOW }); } catch (err) { assert.fail(`threw on ${String(v)}: ${err.message}`); }
      assert.equal(r.ok, false);
    }
    const circular = good();
    circular.metadata = {}; circular.metadata.self = circular.metadata;
    assert.equal(validateCanonicalEvent(circular, { now: NOW }).ok, false);
  });

  test('rejectionReason is a short, storable token', () => {
    const r = validateCanonicalEvent(good({ event_timestamp: 'bad' }), { now: NOW });
    assert.equal(rejectionReason(r), 'validation:event_timestamp:invalid');
    assert.match(rejectionReason(validateCanonicalEvent(good({ 'Weird Key!': 1 }), { now: NOW })), /^[a-z0-9_:.-]+$/);
  });
});
