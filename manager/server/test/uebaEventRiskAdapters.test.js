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
  assert.strictEqual(sev('print', { outcome: 'allowed', would_block: true }), 'medium');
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

test('PII, clipboard, phishing, screenshot and network rules', () => {
  const { scoreEvent } = require('../src/lib/ueba/risk/eventRisk');
  const score = (source, row) => { const e = toRiskEvent(source, { event_id: 'x', ...row }); return e && scoreEvent(e).score; };
  assert.strictEqual(score('pii', { risk_score: 80, confidence: 0.95 }), 58); // 80 x 0.8 x 0.9
  assert.strictEqual(score('clipboard', { risk_score: 50, confidence: 0.5 }), 20); // 50 x 0.8 x 0.5
  // data that has not left the device is never critical from one event, even at the agent's maximum
  for (const s of ['pii', 'clipboard']) assert.strictEqual(score(s, { risk_score: 100, confidence: 0.95 }), 72);
  assert.strictEqual(score('phishing', { match_type: 'blocklist' }), 55);
  assert.strictEqual(score('phishing', { match_type: 'typosquat' }), 34);
  assert.strictEqual(score('phishing', { match_type: 'ml_suspicious', risk_score: 20 }), null); // a warning adds no score
  assert.strictEqual(score('screenshot', { event_type: 'screenshot_detected', sensitive_status: 'classified', sensitive_categories: ['pii'] }), 46);
  assert.strictEqual(score('screenshot', { event_type: 'screenshot_detected', sensitive_status: 'none_found', sensitive_categories: [] }), 28);
  assert.strictEqual(score('screenshot', { event_type: 'shortcut_blocked' }), 14);
  assert.strictEqual(score('network', { risk_score: 60, baseline: false }), 42);
  assert.strictEqual(score('network', { risk_score: 10 }), null); // below medium: not recorded
  assert.strictEqual(score('network', { risk_score: 90, baseline: true }), null); // baseline snapshot
});

test('events a source does not record are skipped without error', async () => {
  const { recordRisk } = require('../src/lib/ueba/risk/eventRiskStore');
  let upserts = 0;
  const client = { from: () => ({ upsert: async () => { upserts += 1; return { error: null }; },
    select: () => ({ order: () => ({ limit: async () => ({ data: [], error: null }) }) }) }) };
  assert.strictEqual(await recordRisk(client, 'network', [{ event_id: 'n1', endpoint_id: 'e', observed_at: new Date().toISOString(), risk_score: 5 }]), true);
  assert.strictEqual(upserts, 0);
});
