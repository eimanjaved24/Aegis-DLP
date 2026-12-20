'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { fromCanonicalEvent } = require('../src/lib/ueba/risk/canonicalAdapter');
const { scoreEvent } = require('../src/lib/ueba/risk/eventRisk');

const base = { event_id: 'c1', source: 'usb', occurred_at: '2026-01-10T10:00:00Z', device_id: 'd1', severity: 'High', confidence: 'confirmed' };

test('maps canonical fields and keeps absent ones absent', () => {
  const e = fromCanonicalEvent({ ...base, correlation_key: 'k', windows_session_id: 2, incident_ids: [7] });
  assert.deepStrictEqual([e.severity, e.groupKey, e.windowsSessionId, e.incidentIds, e.userId], ['high', 'k', 2, ['7'], null]);
  assert.strictEqual(e.policyViolation, undefined); // not "false"
  assert.strictEqual(scoreEvent(e).score, 78); // 65 x 1.2 x 1.0 confirmed
  assert.strictEqual(fromCanonicalEvent({ ...base, severity: 'info' }).severity, 'informational');
});

test('rejects what it cannot trust', () => {
  for (const bad of [null, { ...base, event_id: '' }, { ...base, source: 'nope' }, { ...base, occurred_at: 'x' }, { ...base, severity: 'urgent' }]) {
    assert.throws(() => fromCanonicalEvent(bad), TypeError);
  }
});
