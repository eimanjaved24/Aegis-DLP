'use strict';
// Synthetic data only.
const test = require('node:test');
const assert = require('node:assert');
const { computeCompositeRisk: run, resolveCompositeConfig } = require('../src/lib/ueba/risk/compositeRisk');
const asOf = '2026-01-10T00:00:00Z';
const ev = (key, o = {}) => ({ key, score: 60, source: 'usb', occurredAt: asOf, ...o });
const calc = (input) => run(input, resolveCompositeConfig(), { asOf });
const behaviour = { status: 'scored', score: 40 };

test('behaviour only is preserved; combined is damped', () => {
  assert.strictEqual(calc({ behaviour }).score, 40);
  assert.strictEqual(calc({ behaviour, events: [ev('a')] }).score, 64);
});
test('insufficient data is never zero', () => {
  for (const events of [[], [ev('a', { score: 10 })]]) assert.strictEqual(calc({ events }).score, null);
  const only = calc({ events: [ev('a')] });
  assert.deepStrictEqual([only.score, only.behaviour_status], [60, 'insufficient_data']);
});
test('duplicates, groups and incidents are not counted twice', () => {
  assert.strictEqual(calc({ events: [ev('a'), ev('a')] }).score, 60);
  assert.strictEqual(calc({ events: [ev('a', { groupKey: 'j' }), ev('b', { groupKey: 'j' })] }).score, 60);
  const i = calc({ events: [ev('a')], incidents: [{ id: 'i', score: 70, occurredAt: asOf, eventKeys: ['a'] }] });
  assert.deepStrictEqual([i.score, i.event_part], [70, null]);
});
test('many low or repeated events do not become critical; old ones decay', () => {
  const many = Array.from({ length: 200 }, (_, n) => ev(String(n), { score: 40 }));
  assert.strictEqual(calc({ events: many }).score, 52);
  assert.strictEqual(calc({ events: [ev('a', { occurredAt: '2026-01-07T00:00:00Z' })] }).score, 30);
});
