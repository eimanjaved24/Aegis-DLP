'use strict';
// Synthetic data only.
const test = require('node:test');
const assert = require('node:assert');
const { toRiskEvent } = require('../src/lib/ueba/risk/eventRiskAdapters');

test('agreed severity rules', () => {
  const sev = (source, row) => toRiskEvent(source, row).severity;
  assert.strictEqual(sev('print', { outcome: 'blocked', decision_reason: 'sensitive_content' }), 'high');
  assert.strictEqual(sev('print', { outcome: 'blocked' }), 'medium');
  assert.strictEqual(sev('print', { outcome: 'attempted' }), 'high');
  assert.strictEqual(sev('print', { outcome: 'allowed' }), 'informational');
  assert.strictEqual(sev('usb', { decision: 'block' }), 'high');
  assert.strictEqual(sev('usb', { decision: 'allow', would_block: true }), 'medium');
  assert.strictEqual(sev('file', { event_type: 'move', location_type: 'usb' }), 'medium');
  assert.strictEqual(sev('file', { event_type: 'create', location_type: 'network_drive' }), 'low');
  assert.strictEqual(sev('file', { event_type: 'delete', location_type: 'usb' }), 'informational');
  assert.strictEqual(toRiskEvent('browser_upload', { confidence: 'high' }).confidence, 'high');
});
test('rows without event_id get a stable id', () => {
  const row = { event_type: 'create', file_path: 'synthetic.txt' };
  assert.strictEqual(toRiskEvent('file', row).id, toRiskEvent('file', { ...row }).id);
});

test('a failed block outranks an enforced one', () => {
  const { scoreEvent } = require('../src/lib/ueba/risk/eventRisk');
  const score = (source, row) => scoreEvent(toRiskEvent(source, { event_id: 'x', ...row })).score;
  assert.strictEqual(score('print', { outcome: 'blocked', decision_reason: 'sensitive_content' }), 65);
  assert.strictEqual(score('print', { outcome: 'attempted', decision_reason: 'sensitive_content' }), 85);
  assert.strictEqual(score('usb', { decision: 'block', enforcement_status: 'disabled_confirmed' }), 48);
  assert.strictEqual(score('usb', { decision: 'block', enforcement_status: 'disable_failed' }), 78);
});
