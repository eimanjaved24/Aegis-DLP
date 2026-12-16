'use strict';
// Synthetic data only.
const test = require('node:test');
const assert = require('node:assert');
const r = require('../src/lib/ueba/risk/eventRisk');
const ev = (o) => ({ id: 'e1', source: 'usb', severity: 'high', confidence: 'confirmed', ...o });

test('severity order and informational cap', () => {
  const s = ['informational', 'low', 'medium', 'high', 'critical'].map((severity) => r.scoreEvent(ev({ severity })).score);
  assert.deepStrictEqual([...s].sort((a, b) => a - b), s);
  assert.ok(r.scoreEvent(ev({ severity: 'informational', threatIntel: true, criticalDevice: true, policyViolation: true })).score < 25);
});
test('weights, sensitivity, confidence, version', () => {
  const x = r.scoreEvent(ev({ sensitivity: 'confidential' }));
  assert.strictEqual(x.score, 94); // 65 * 1.2 * 1.2
  assert.strictEqual(x.formula_version, 2);
  assert.ok(r.scoreEvent(ev({ confidence: 'low' })).score < r.scoreEvent(ev()).score);
  assert.notStrictEqual(r.scoreEvent(ev(), r.resolveEventConfig({ sourceWeights: { usb: 1 } })).config_hash, x.config_hash);
});
test('missing evidence is not zero risk', () => {
  const x = r.scoreEvent(ev({ severity: undefined }));
  assert.deepStrictEqual([x.status, x.score], ['insufficient_data', null]);
});
test('duplicates, bad config', () => {
  assert.strictEqual(r.scoreEvents([ev(), ev()]).length, 1);
  assert.throws(() => r.resolveEventConfig({ sourceWeights: { usb: 9 } }));
  assert.throws(() => r.resolveEventConfig({ levels: { high: 10 } }));
});
test('bluetooth keeps its own score basis, unattributed', () => {
  const x = r.scoreEvent(r.fromBluetoothRow({ id: 'b1', risk_score: 20, identity_status: 'address' }));
  assert.deepStrictEqual([x.score, x.level, x.user_attributed], [16, 'low', false]);
});
