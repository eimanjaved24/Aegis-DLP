'use strict';
// Synthetic data only. One file copy must count as one activity.
const test = require('node:test');
const assert = require('node:assert');
const { recordRisk } = require('../src/lib/ueba/risk/eventRiskStore');
const { computeCompositeRisk } = require('../src/lib/ueba/risk/compositeRisk');

const DEVICE = '11111111-1111-4111-8111-111111111111';
const row = (o = {}) => ({ endpoint_id: DEVICE, occurred_at: '2026-01-10T10:00:00.000Z', event_type: 'create',
  location_type: 'usb', file_path: 'E:\\Plan.docx', file_name: 'Plan.docx', user_name: 'LAB\\Alice', ...o });
const modify = (o = {}) => row({ event_type: 'modify', occurred_at: '2026-01-10T10:00:01.000Z', ...o });

// Each inner array is one uploaded batch.
async function score(...batches) {
  const stored = [];
  const client = { from: () => ({ upsert: async (rows) => { stored.push(...rows); return { error: null }; } }) };
  for (const b of batches) assert.strictEqual(await recordRisk(client, 'file', b), true);
  const result = computeCompositeRisk({ events: stored.map((r) => ({ key: r.source_event_id, score: r.score, source: r.source,
    groupKey: r.group_key, formulaVersion: r.formula_version, occurredAt: r.occurred_at })) }, undefined, { asOf: '2026-01-10T10:00:01.000Z' });
  return { stored, activities: result.sources[0].activities, part: result.event_part };
}

test('the create and modify of one copy are two stored scores but one activity', async () => {
  const one = await score([modify()]);
  const pair = await score([row(), modify()]);
  assert.strictEqual(pair.stored.length, 2);
  assert.strictEqual(pair.activities, 1);
  assert.strictEqual(pair.part, one.part);
});

test('the pair is matched across batches and whatever the path case', async () => {
  assert.strictEqual((await score([row()], [modify({ file_path: 'e:\\PLAN.docx' })])).activities, 1);
});

test('different files, devices and days stay separate activities', async () => {
  assert.strictEqual((await score([row(), row({ file_path: 'E:\\Other.docx' })])).activities, 2);
  assert.strictEqual((await score([row(), row({ endpoint_id: DEVICE.replace(/1$/, '2') })])).activities, 2);
  assert.strictEqual((await score([row({ occurred_at: '2026-01-09T10:00:00.000Z' }), row()])).activities, 2);
});

test('the group key does not reveal the file path', async () => {
  const { stored } = await score([row()]);
  assert.match(stored[0].group_key, /^file:[0-9a-f-]{36}:2026-01-10:[0-9a-f]{32}$/);
});
