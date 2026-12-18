'use strict';
// Synthetic data. The agent supplies the Bluetooth risk_score (allow/block rules,
// capabilities); the server weights it, it does not re-classify the device.
const test = require('node:test');
const assert = require('node:assert');
const { scoreEvent, scoreEvents, fromBluetoothRow } = require('../src/lib/ueba/risk/eventRisk');
const { computeCompositeRisk, resolveCompositeConfig } = require('../src/lib/ueba/risk/compositeRisk');

const row = (o = {}) => ({ id: 'b1', risk_score: 15, identity_status: 'address', occurred_at: '2026-01-10T10:00:00Z', endpoint_id: 'd1', ...o });
const score = (o) => scoreEvent(fromBluetoothRow(row(o)));

test('allowlisted, blocklisted and unknown devices', () => {
  assert.deepStrictEqual([score().score, score().level], [12, 'low']); // 15 x 0.9 x 0.9
  assert.deepStrictEqual([score({ risk_score: 75 }).score, score({ risk_score: 75 }).level], [61, 'high']);
  const unknown = score({ risk_score: 40, identity_status: 'name_only' });
  assert.ok(unknown.score < score({ risk_score: 40 }).score, 'weak identity lowers confidence');
  assert.ok(unknown.score > 0, 'unknown is not zero risk');
});

test('bluetooth is never attributed to a user', () => {
  assert.strictEqual(score({ risk_score: 75 }).user_attributed, false);
});

test('no score from the agent means insufficient data, not zero', () => {
  const r = score({ risk_score: undefined });
  assert.deepStrictEqual([r.status, r.score], ['insufficient_data', null]);
});

test('repeated connections: duplicates collapse, many low ones do not escalate', () => {
  assert.strictEqual(scoreEvents([fromBluetoothRow(row()), fromBluetoothRow(row())]).length, 1);
  const events = Array.from({ length: 50 }, (_, n) => ({ ...scoreEvent(fromBluetoothRow(row({ id: `c${n}` }))), key: `bluetooth:c${n}` }));
  const result = computeCompositeRisk({ events: events.map((e) => ({ key: e.key, score: e.score, source: 'bluetooth', occurredAt: '2026-01-10T10:00:00Z' })) },
    resolveCompositeConfig(), { asOf: '2026-01-10T10:00:00Z' });
  assert.deepStrictEqual([result.status, result.score], ['insufficient_data', null]);
});
