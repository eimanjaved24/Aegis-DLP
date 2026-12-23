// Bluetooth device security (migration 0040) against the real schema
// (PGlite, every migration applied): bluetooth_config validation (API and
// table), event validation including forged remediation claims, risk-factor
// arithmetic and address privacy, idempotent ingest through the agent route,
// the bluetooth_devices inventory, incidents/alerts, delivery of
// bluetooth_config to the agent, console query parsing / key redaction, and
// the agent <-> server field contract. Synthetic data; dummy credentials.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { validatePolicyInput } = require('../src/routes/policies');
const { parseBluetoothQuery, redact } = require('../src/routes/bluetoothDevices');
const {
  validateBluetoothConfig, validateBluetoothEventItem, normalizeBluetoothRule, deviceKeyForAddress, toBluetoothRow,
  BT_CATEGORIES, BT_ENFORCEMENT_STATUSES, BT_DECISION_REASONS, BT_EVENT_TYPES,
} = require('../src/lib/bluetoothSecurity');

const AT = '2026-10-11T09:00:00.000Z';
const ADDRESS = 'D0B1C2D3E4F5'; // synthetic
const KEY = deviceKeyForAddress(ADDRESS);

function device(o = {}) {
  return {
    identity_status: 'address', address_suffix: '…:E4:F5', transport: 'classic', name: 'Phone', vendor_id: '004c',
    vendor_id_source: 'bluetooth_sig', product_id: '7111', manufacturer: 'Bluetooth SIG vendor 004c', class_of_device: '5a020c',
    categories: ['file_transfer', 'network', 'phone'],
    capabilities: [{ category: 'phone', evidence: 'class_of_device' }, { category: 'file_transfer', evidence: 'service:1105' }],
    service_uuids: ['00001105-0000-1000-8000-00805f9b34fb'], paired: 'yes', connected: 'no', protected: false,
    first_seen_at: AT, last_seen_at: AT, last_changed_at: AT, metadata_sources: ['bluetooth_api', 'device_tree'],
    metadata_status: 'complete', metadata_errors: [], ...o,
  };
}

// A remediated phone: blocked rule 60 + file transfer 10 + network 5 = 75.
function btEvent(o = {}, d = {}) {
  return {
    event_id: crypto.randomUUID(), event_type: 'paired', device_key: KEY, occurred_at: AT, reconciled: false, seen_before: false,
    device: device(d), previous_state: null, decision: 'block', decision_reason: 'blocked_device_rule', matched_rule: KEY,
    would_block: false, policy_source: 'block_bluetooth_devices', policy_hash: 'h1', policy_id: null,
    enforcement_stage: 'post_pairing_remediation', remediation_action: 'disable_device', enforcement_status: 'remediated_confirmed',
    enforcement_detail: 'device node disabled after pairing (post-pairing remediation)', risk_score: 75, risk_band: 'critical',
    risk_factors: [
      { code: 'rule:blocked_device', points: 60, description: 'matches a block rule' },
      { code: 'capability:file_transfer', points: 10, description: 'can send or receive files (OBEX)' },
      { code: 'capability:network_or_serial', points: 5, description: 'offers a network or serial connection' },
    ],
    alert: true, ...o,
  };
}

const allowedEvent = (o = {}, d = {}) => btEvent({
  decision: 'allow', decision_reason: 'default_allow', matched_rule: null, policy_source: 'monitor_bluetooth_devices',
  enforcement_stage: 'none', remediation_action: 'none', enforcement_status: 'not_requested', enforcement_detail: null,
  risk_score: 15, risk_band: 'low',
  risk_factors: [{ code: 'capability:file_transfer', points: 10, description: 'x' }, { code: 'capability:network_or_serial', points: 5, description: 'y' }],
  alert: false, ...o,
}, d);

const keyboard = { categories: ['keyboard'], capabilities: [{ category: 'keyboard', evidence: 'class_of_device' }], protected: true, name: 'Keyboard',
  class_of_device: '002540', service_uuids: [], vendor_id: '046d', vendor_id_source: 'usb_if', product_id: 'b342', manufacturer: 'USB-IF vendor 046d' };

describe('bluetooth_config validation (API)', () => {
  test('defaults mean nothing stored; addresses become device keys; nothing raw is stored', () => {
    assert.deepEqual(validateBluetoothConfig(null), { value: null });
    assert.deepEqual(validateBluetoothConfig({ unknown_device_action: 'alert', alert_min_risk: 50, require_approval: false }), { value: null });
    const { value, error } = validateBluetoothConfig({
      allowed_devices: ['address=a0:b1:c2:d3:e4:f5', 'vendor:USB:045E:0B13'],
      blocked_devices: [`address=${ADDRESS}`, KEY.toUpperCase().replace('BT-', 'bt-')],
      blocked_categories: ['file_transfer', 'serial'],
      allowed_categories: ['audio'],
      require_approval: true,
      unapproved_device_action: 'block',
      remediation: 'remove_pairing',
      alert_min_risk: 40,
      apply_to_paired_devices: false,
    }, 'block_bluetooth_devices');
    assert.equal(error, undefined);
    assert.deepEqual(value, {
      allowed_devices: ['bt-5a7743b953ea01053df74e99', 'vendor:usb:045e:0b13'],
      blocked_devices: [KEY],
      allowed_categories: ['audio'],
      blocked_categories: ['file_transfer', 'serial'],
      unapproved_device_action: 'block',
      require_approval: true,
      apply_to_paired_devices: false,
      remediation: 'remove_pairing',
      alert_min_risk: 40,
    });
    assert.doesNotMatch(JSON.stringify(value), /a0:b1|A0B1C2|D0B1C2/i);
  });

  test('the device key is the agent\'s (same vector as BluetoothSecurityTests)', () => {
    assert.equal(deviceKeyForAddress('A0B1C2D3E4F5'), 'bt-5a7743b953ea01053df74e99');
    assert.equal(normalizeBluetoothRule('address=A0-B1-C2-D3-E4-F5'), 'bt-5a7743b953ea01053df74e99');
    assert.equal(normalizeBluetoothRule('address=00:00:00:00:00:00'), null);
    assert.equal(normalizeBluetoothRule('address=a0:b1-c2:d3:e4:f5'), null);
  });

  test('invalid, unsafe and conflicting settings are refused with a specific message', () => {
    const bad = [
      [[], 'must be an object'],
      [{ block_before_pairing: true }, 'not a recognized setting'],
      [{ blocked_devices: ['A0:B1:C2:D3:E4:F5'] }, 'invalid rule'],
      [{ blocked_devices: ['vendor:apple'] }, 'invalid rule'],
      [{ blocked_devices: '0781' }, 'must be an array'],
      [{ allowed_devices: [KEY], blocked_devices: [KEY] }, 'in both'],
      [{ allowed_categories: ['audio'], blocked_categories: ['audio'] }, 'in both'],
      [{ blocked_categories: ['keyboard'] }, 'cannot be blocked'],
      [{ blocked_categories: ['mouse'] }, 'cannot be blocked'],
      [{ blocked_categories: ['input'] }, 'cannot be blocked'],
      [{ blocked_categories: ['drone'] }, 'invalid category'],
      [{ unknown_device_action: 'quarantine' }, 'must be one of'],
      [{ unapproved_device_action: 'allow' }, 'alert, block'],
      [{ remediation: 'block_pairing' }, 'no pre-pairing block'],
      [{ alert_min_risk: 101 }, 'between 0 and 100'],
      [{ require_approval: 'yes' }, 'must be a boolean'],
    ];
    for (const [cfg, message] of bad) {
      const { error } = validateBluetoothConfig(cfg, 'block_bluetooth_devices');
      assert.ok(error && error.includes(message), `${JSON.stringify(cfg).slice(0, 60)} -> ${error}`);
    }
    assert.match(validateBluetoothConfig({ remediation: 'remove_pairing' }, 'monitor_bluetooth_devices').error, /only applies to a block_bluetooth_devices/);
    assert.doesNotMatch(validateBluetoothConfig({ blocked_devices: ['address=zz:b1:c2:d3:e4:f5 A0:B1:C2:D3:E4:F5'] }).error, /A0:B1:C2/);
  });

  test('bluetooth_config only on the two Bluetooth types', async () => {
    const base = { name: 'BT', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_bluetooth_devices', bluetooth_config: { require_approval: true } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_bluetooth_devices', bluetooth_config: { blocked_categories: ['file_transfer'] } }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'block_usb_devices', bluetooth_config: { require_approval: true } }),
      /only be set on a monitor_bluetooth_devices or block_bluetooth_devices/);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_bluetooth_devices', bluetooth_config: { remediation: 'disable_device' } }),
      /only applies to a block_bluetooth_devices/);
  });
});

describe('Bluetooth event validation (API)', () => {
  test('remediated, allowed, would-block, protected, unsupported, restored and removed events are accepted', () => {
    const ok = [
      btEvent(),
      allowedEvent(),
      allowedEvent({ event_type: 'connected', previous_state: { paired: 'yes', connected: 'no', categories: ['phone'] } }),
      allowedEvent({ decision: 'block', decision_reason: 'blocked_category', matched_rule: 'category:file_transfer', would_block: true, alert: true,
        risk_score: 50, risk_band: 'high', risk_factors: [{ code: 'rule:blocked_category', points: 45, description: 'x' }, { code: 'capability:network_or_serial', points: 5, description: 'y' }] }),
      btEvent({ enforcement_status: 'protected_input', enforcement_stage: 'none', remediation_action: 'none', risk_score: 60, risk_band: 'high',
        risk_factors: [{ code: 'rule:blocked_device', points: 60, description: 'x' }] }, keyboard),
      btEvent({ enforcement_status: 'remediation_unsupported', remediation_action: 'disable_device', enforcement_detail: 'Bluetooth address unavailable',
        decision_reason: 'unknown_device', matched_rule: null, risk_score: 40, risk_band: 'medium',
        risk_factors: [{ code: 'identity:no_address', points: 15, description: 'a' }, { code: 'identity:unknown_category', points: 10, description: 'b' },
          { code: 'enforcement:not_remediated', points: 15, description: 'c' }] },
      { identity_status: 'instance_only', address_suffix: null, categories: ['unknown'], capabilities: [], service_uuids: [], class_of_device: null,
        vendor_id: null, vendor_id_source: null, product_id: null, manufacturer: 'unknown', metadata_status: 'unavailable', name: 'Mystery' }),
      allowedEvent({ event_type: 'policy_applied', enforcement_status: 'restored', enforcement_stage: 'post_pairing_remediation', remediation_action: 'disable_device' }),
      btEvent({ event_type: 'removed', remediation_action: 'remove_pairing' }, { identity_status: 'address', address_suffix: null, paired: 'no' }),
    ];
    for (const [i, e] of ok.entries()) assert.equal(validateBluetoothEventItem(e, i), null, `#${i}: ${validateBluetoothEventItem(e, i)}`);
  });

  test('addresses, device paths and secrets are refused', () => {
    assert.match(validateBluetoothEventItem(btEvent({}, { address_suffix: 'D0:B1:C2:D3:E4:F5' }), 0), /last two bytes only/);
    assert.match(validateBluetoothEventItem(btEvent({}, { name: 'Tracker D0:B1:C2:D3:E4:F5' }), 0), /no Bluetooth address/);
    assert.match(validateBluetoothEventItem(btEvent({}, { name: `Tag-${ADDRESS}` }), 0), /no Bluetooth address/);
    assert.match(validateBluetoothEventItem(btEvent({ enforcement_detail: `disabled BTHENUM\\DEV_${ADDRESS}\\7&1` }), 0), /no address or device path/);
    assert.match(validateBluetoothEventItem({ ...btEvent(), link_key: 'abc' }, 0), /not an accepted field/);
    assert.match(validateBluetoothEventItem(btEvent({ device_key: ADDRESS }), 0), /device key/);
  });

  test('forged or inconsistent remediation claims and risk are refused', () => {
    const forged = [
      [btEvent({}, keyboard), /inconsistent/],                                                  // "remediated" a keyboard
      [btEvent({ policy_source: 'monitor_bluetooth_devices' }), /inconsistent/],               // remediated under monitoring
      [btEvent({ decision: 'allow', decision_reason: 'default_allow', matched_rule: null }), /inconsistent/],
      [btEvent({ would_block: true }), /inconsistent|would_block/],
      [btEvent({ enforcement_stage: 'none' }), /no pre-pairing stage/],
      [btEvent({ remediation_action: 'none' }), /inconsistent/],
      [btEvent({ risk_score: 90, risk_band: 'critical' }), /add up to 75/],
      [btEvent({ risk_band: 'high' }), /must be critical/],
      [btEvent({ alert: false }), /must raise an alert/],
      [allowedEvent({ enforcement_status: 'remediation_failed', enforcement_stage: 'post_pairing_remediation', remediation_action: 'disable_device' }), /inconsistent/],
      [btEvent({}, { protected: true }), /must match its categories/],
    ];
    for (const [i, [e, re]] of forged.entries()) assert.match(validateBluetoothEventItem(e, i) || 'accepted', re, `#${i}`);
  });

  test('console query parsing and key redaction by role', () => {
    assert.equal(parseBluetoothQuery({}).value.pageSize, 50);
    assert.match(parseBluetoothQuery({ category: 'drone' }).error, /category must be one of/);
    assert.match(parseBluetoothQuery({ risk_band: 'extreme' }).error, /risk_band/);
    assert.match(parseBluetoothQuery({ device_key: ADDRESS }).error, /device key/);
    const rows = [{ device_key: KEY, name: 'Phone' }];
    assert.equal(redact(rows, 'read_only')[0].device_key, `${KEY.slice(0, 11)}…`);
    assert.equal(redact(rows, 'auditor')[0].device_key.length, 12);
    assert.equal(redact(rows, 'admin')[0].device_key, KEY);
  });

  test('the fields and vocabularies match the agent and the migration', () => {
    const root = path.join(__dirname, '../../..');
    const model = fs.readFileSync(path.join(root, 'agent/Models/BluetoothModels.cs'), 'utf8');
    const names = new Set([...model.matchAll(/JsonPropertyName\("([a-z_]+)"\)/g)].map((m) => m[1]));
    const sample = btEvent({ previous_state: { paired: 'yes', connected: 'no', categories: ['phone'] } });
    for (const k of [...Object.keys(sample), ...Object.keys(sample.device), ...Object.keys(sample.previous_state), 'category', 'evidence', 'code', 'points', 'description']) {
      assert.ok(names.has(k), `agent model lacks ${k}`);
    }
    const security = fs.readFileSync(path.join(root, 'agent/Services/BluetoothSecurity.cs'), 'utf8');
    const block = (cls) => security.slice(security.indexOf(`public static class ${cls}`), security.indexOf('}', security.indexOf(`public static class ${cls}`)));
    const consts = (cls) => [...block(cls).matchAll(/= "([a-z_]+)";/g)].map((m) => m[1]).sort();
    assert.deepEqual(consts('BluetoothEnforcementStatuses'), [...BT_ENFORCEMENT_STATUSES].sort());
    assert.deepEqual(consts('BluetoothDecisionReasons'), [...BT_DECISION_REASONS].sort());
    assert.deepEqual(consts('BluetoothEventTypes'), [...BT_EVENT_TYPES].sort());
    assert.deepEqual(consts('BluetoothCategories'), [...BT_CATEGORIES].sort());
    const migration = fs.readFileSync(path.join(root, 'manager/supabase/migrations/0040_bluetooth_security.sql'), 'utf8');
    for (const s of BT_ENFORCEMENT_STATUSES) assert.ok(migration.includes(`'${s}'`), s);
  });
});

describe('migration 0040 in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;

  before(async () => {
    ({ db } = await createMigratedDb());
    app = express();
    app.use(express.json());
    app.use('/api/agents', agents.router);
  });
  after(async () => {
    await db.close();
  });
  beforeEach(async () => {
    await db.query('begin');
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['bluetooth_device_events']);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  async function withServer(fn) {
    const server = app.listen(0);
    try {
      return await fn(`http://127.0.0.1:${server.address().port}`);
    } finally {
      server.close();
    }
  }
  const post = (events, token = 'test-token') => withServer(async (base) => {
    const res = await fetch(`${base}/api/agents/bluetooth-events`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ events }),
    });
    return { status: res.status, body: await res.json() };
  });
  async function tryQuery(sql, params) {
    await db.query('savepoint s');
    try {
      await db.query(sql, params);
      await db.query('release savepoint s');
      return true;
    } catch {
      await db.query('rollback to savepoint s');
      return false;
    }
  }
  const incidents = async () => (await db.query(
    `select i.summary, i.action_taken, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.endpoint_id = $1 and i.source = 'bluetooth' order by i.created_at`, [endpointId])).rows;

  test('agent authentication is required', async () => {
    const original = supabase.from;
    supabase.from = () => ({ select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }) }) });
    try {
      const r = await withServer(async (base) => (await fetch(`${base}/api/agents/bluetooth-events`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ events: [btEvent()] }) })).status);
      assert.equal(r, 401);
    } finally {
      supabase.from = original;
    }
  });

  test('a spoofed keyboard (0072) is stored as blocked and remediated, not as a protected input device', async () => {
    const spoof = btEvent({
      decision_reason: 'spoofed_device', matched_rule: null, risk_score: 65, risk_band: 'high',
      risk_factors: [
        { code: 'identity:class_mismatch', points: 50, description: 'declares keyboard but offers file_transfer (service:1105), serial (service:1101)' },
        { code: 'capability:file_transfer', points: 10, description: 'can send or receive files (OBEX)' },
        { code: 'capability:network_or_serial', points: 5, description: 'offers a network or serial connection' },
      ],
    }, {
      name: 'Keyboard', class_of_device: '002540', categories: ['file_transfer', 'keyboard', 'serial'], protected: false,
      capabilities: [{ category: 'keyboard', evidence: 'class_of_device' }, { category: 'serial', evidence: 'service:1101' }, { category: 'file_transfer', evidence: 'service:1105' }],
      service_uuids: ['00001101-0000-1000-8000-00805f9b34fb', '00001105-0000-1000-8000-00805f9b34fb', '00001124-0000-1000-8000-00805f9b34fb'],
    });
    assert.equal(validateBluetoothEventItem(spoof, 0), null);
    const r = await post([spoof]);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const row = (await db.query('select decision, decision_reason, protected, enforcement_status from public.bluetooth_device_events where endpoint_id = $1', [endpointId])).rows[0];
    assert.deepEqual(row, { decision: 'block', decision_reason: 'spoofed_device', protected: false, enforcement_status: 'remediated_confirmed' });
    assert.ok(BT_DECISION_REASONS.includes('spoofed_device'));
    assert.equal(await tryQuery("update public.policies set bluetooth_config = '{}' where false"), true);
    assert.equal(await tryQuery(`insert into public.policies (name, type, enabled, target_type, bluetooth_config)
      values ('s', 'monitor_bluetooth_devices', false, 'all', '{"spoofed_device_action":"alert"}')`), true);
    assert.equal(await tryQuery(`insert into public.policies (name, type, enabled, target_type, bluetooth_config)
      values ('s', 'monitor_bluetooth_devices', false, 'all', '{"spoofed_device_action":"allow"}')`), false);
  });

  test('decision provenance (0060): stored when sent, optional, and validated', async () => {
    const h = 'd'.repeat(64);
    const decision = '7a1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';
    const ok = await post([btEvent({ occurred_at: '2026-12-14T09:00:01.000Z', policy_version: 2, policy_content_hash: h, policy_decision_id: decision })]);
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    const row = (await db.query('select policy_version, policy_content_hash, policy_decision_id from public.bluetooth_device_events where endpoint_id = $1', [endpointId])).rows[0];
    assert.deepEqual([row.policy_version, row.policy_content_hash, row.policy_decision_id], [2, h, decision]);
    const bad = await post([btEvent({ occurred_at: '2026-12-14T09:00:02.000Z', policy_version: 2 })]);
    assert.equal(bad.status, 400);
    assert.match(bad.body.error, /need the policy_decision_id/);
  });

  test('events are stored once; incidents only for alerting discovered / paired / policy_applied rows', async () => {
    const t = (n) => `2026-10-11T09:00:0${n}.000Z`;
    const k = (n) => `bt-${String(n).repeat(24).slice(0, 24)}`;
    const batch = [
      btEvent({ occurred_at: t(1) }),
      btEvent({ occurred_at: t(2), device_key: k(1), enforcement_status: 'remediation_failed', enforcement_detail: 'access denied',
        risk_score: 90, risk_band: 'critical', risk_factors: [...btEvent().risk_factors, { code: 'enforcement:not_remediated', points: 15, description: 'z' }] }),
      allowedEvent({ occurred_at: t(3), device_key: k(2) }),
      allowedEvent({ occurred_at: t(4), device_key: k(3), decision: 'alert', decision_reason: 'unknown_device', alert: true, risk_score: 25, risk_band: 'medium',
        risk_factors: [{ code: 'identity:no_address', points: 15, description: 'a' }, { code: 'identity:unknown_category', points: 10, description: 'b' }] },
      { identity_status: 'instance_only', address_suffix: null, categories: ['unknown'], capabilities: [], service_uuids: [], class_of_device: null,
        vendor_id: null, vendor_id_source: null, product_id: null, manufacturer: 'unknown', metadata_status: 'unavailable' }),
      btEvent({ occurred_at: t(5), device_key: k(4), enforcement_status: 'protected_input', enforcement_stage: 'none', remediation_action: 'none',
        risk_score: 60, risk_band: 'high', risk_factors: [{ code: 'rule:blocked_device', points: 60, description: 'x' }] }, keyboard),
      btEvent({ occurred_at: t(6), event_type: 'connected' }),       // alerting, but a connection change: no incident
      btEvent({ occurred_at: t(7), event_type: 'removed', remediation_action: 'disable_device' }, { address_suffix: null, paired: 'no' }),
    ];
    assert.deepEqual(await post(batch), { status: 200, body: { ok: true, inserted: 7 } });
    assert.equal((await post(batch)).status, 200);
    assert.equal((await db.query('select count(*)::int n from public.bluetooth_device_events where endpoint_id = $1', [endpointId])).rows[0].n, 7);
    const inc = await incidents();
    assert.deepEqual(inc.map((i) => [i.action_taken, i.severity]), [['blocked', 'warning'], ['logged', 'critical'], ['allowed', 'info'], ['logged', 'warning']]);
    assert.match(inc[0].summary, /^Bluetooth Classic device "Phone" \(file transfer, network, phone\) was disabled after pairing \(post-pairing remediation\)/);
    assert.match(inc[1].summary, /it failed -- the device may still work/);
    assert.match(inc[2].summary, /was flagged \[unknown device; risk 25 medium\]/);
    assert.match(inc[3].summary, /not remediated \(input device\)/);
    const all = JSON.stringify([(await db.query('select * from public.bluetooth_device_events')).rows, inc]);
    assert.doesNotMatch(all, /D0B1C2D3E4F5|D0:B1:C2/i);
  });

  test('the inventory keeps the latest state, survives removal and ignores late events', async () => {
    await post([allowedEvent({ occurred_at: '2026-10-11T09:00:01.000Z', event_type: 'discovered' })]);
    await post([allowedEvent({ occurred_at: '2026-10-11T09:00:05.000Z', event_type: 'removed' },
      { paired: 'no', last_seen_at: '2026-10-11T09:00:05.000Z', name: null, transport: 'unknown', address_suffix: null })]);
    await post([allowedEvent({ occurred_at: '2026-10-11T09:00:03.000Z', event_type: 'metadata_updated' }, { name: 'Late', last_seen_at: '2026-10-11T09:00:03.000Z' })]);
    const inv = (await db.query('select * from public.bluetooth_devices where endpoint_id = $1', [endpointId])).rows;
    assert.equal(inv.length, 1);
    assert.equal(inv[0].paired, 'no');
    assert.equal(inv[0].last_event_type, 'removed');
    assert.equal(inv[0].name, 'Phone');        // kept from before the removal; the late event did not win
    assert.equal(inv[0].transport, 'classic');
    assert.equal(inv[0].address_suffix, '…:E4:F5');
  });

  test('the table refuses forged claims, risk mismatches and raw addresses even without the API', async () => {
    const insert = (row) => tryQuery(
      `insert into public.bluetooth_device_events (${Object.keys(row).join(', ')}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(', ')})`,
      Object.values(row));
    assert.equal(await insert(toBluetoothRow(endpointId, btEvent())), true);
    assert.equal(await insert(toBluetoothRow(endpointId, btEvent({}, keyboard))), false);
    assert.equal(await insert(toBluetoothRow(endpointId, btEvent({ policy_source: 'monitor_bluetooth_devices' }))), false);
    assert.equal(await insert(toBluetoothRow(endpointId, btEvent({ enforcement_stage: 'none' }))), false);
    assert.equal(await insert(toBluetoothRow(endpointId, btEvent({ risk_score: 90, risk_band: 'critical' }))), false);
    assert.equal(await insert(toBluetoothRow(endpointId, btEvent({ alert: false }))), false);
    assert.equal(await insert({ ...toBluetoothRow(endpointId, btEvent()), address_suffix: 'D0:B1:C2:D3:E4:F5' }), false);
    assert.equal(await insert({ ...toBluetoothRow(endpointId, btEvent()), device_key: ADDRESS }), false);
  });

  test('policies.bluetooth_config: shape enforced in the table; remediation only on the block type', async () => {
    const add = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, bluetooth_config) values ('b', $1, true, 'all', $2::jsonb)`,
      [type, cfg === null ? null : JSON.stringify(cfg)]);
    assert.equal(await add('monitor_bluetooth_devices', null), true);
    assert.equal(await add('block_bluetooth_devices', { blocked_categories: ['file_transfer'], allowed_devices: [KEY, 'vendor:sig:004c'], remediation: 'remove_pairing', alert_min_risk: 40 }), true);
    assert.equal(await add('block_bluetooth_devices', { blocked_categories: ['keyboard'] }), false);
    assert.equal(await add('block_bluetooth_devices', { allowed_devices: ['address=A0:B1:C2:D3:E4:F5'] }), false);
    assert.equal(await add('monitor_bluetooth_devices', { remediation: 'disable_device' }), false);
    assert.equal(await add('block_bluetooth_devices', { alert_min_risk: 40.5 }), false);
    assert.equal(await add('block_usb_devices', { require_approval: true }), false);
  });

  test('the agent receives bluetooth_config; a change gives a new resolved hash', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, bluetooth_config, updated_at) values ('bt', 'block_bluetooth_devices', true, 'all', $1::jsonb, $2) returning id`,
      [JSON.stringify({ blocked_categories: ['file_transfer'] }), AT])).rows[0].id;
    const original = supabase.from;
    const chain = (result) => {
      const c = { select: () => c, eq: () => c, maybeSingle: () => Promise.resolve(result) };
      return c;
    };
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') return chain({ data: { endpoint_id: endpointId }, error: null });
      if (table === 'endpoints') return chain({ data: { id: endpointId, group_id: null }, error: null });
      if (table === 'policies') return { select: async () => ({ data: (await db.query('select * from public.policies')).rows, error: null }) };
      throw new Error(`unexpected supabase.from("${table}")`);
    };
    try {
      const get = () => withServer(async (b) => (await fetch(`${b}/api/agents/policy`, { headers: { authorization: 'Bearer test-token' } })).json());
      const first = await get();
      assert.deepEqual(first.policies.find((x) => x.id === policyId).bluetooth_config, { blocked_categories: ['file_transfer'] });
      await db.query(`update public.policies set bluetooth_config = $1::jsonb, updated_at = $2 where id = $3`,
        [JSON.stringify({ blocked_categories: ['file_transfer'], require_approval: true }), '2026-10-11T10:00:00.000Z', policyId]);
      const second = await get();
      assert.equal(second.policies.find((x) => x.id === policyId).bluetooth_config.require_approval, true);
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});
