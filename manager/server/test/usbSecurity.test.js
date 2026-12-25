// USB device security (migration 0039) against the real schema (PGlite,
// every migration applied): usb_config validation (API and table), device
// event validation including enforcement-claim consistency and identifier
// privacy, idempotent ingest through the agent route, the usb_devices
// inventory, incident/alert conversion, delivery of usb_config to the agent,
// console query parsing / serial-hash redaction, and the agent <-> server
// field contract. Synthetic data; dummy credentials.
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
const { parseUsbQuery, redact } = require('../src/routes/usbDevices');
const {
  validateUsbConfig, validateUsbEventItem, normalizeUsbRule, serialHash, toUsbRow,
  USB_CLASSES, USB_ENFORCEMENT_STATUSES, USB_DECISION_REASONS, USB_EVENT_TYPES,
} = require('../src/lib/usbSecurity');

const AT = '2026-10-11T09:00:00.000Z';
const SERIAL = '4C530001230101117493'; // synthetic
const KEY = 'dev-0123456789abcdef01234567';

function device(o = {}) {
  return {
    vendor_id: '0781', product_id: '5581', revision: '0100', serial_status: 'device_reported',
    serial_hash: serialHash('0781', '5581', SERIAL), serial_suffix: '…7493', device_class: 'mass_storage', classes: ['mass_storage'],
    interfaces: [{ number: null, class: 'mass_storage', class_code: '08', subclass_code: '06', protocol_code: '50', service: 'USBSTOR', essential: false }],
    is_composite: false, is_hub: false, parent_device_key: 'dev-fedcba9876543210fedcba98', friendly_name: 'USB Mass Storage Device',
    manufacturer: 'Compatible USB storage device', service: 'USBSTOR', setup_class: 'USB', storage_driver: 'usbstor',
    is_system_disk: false, essential: false, essential_reasons: [], problem_code: 0, metadata_source: 'windows_device_record',
    descriptor_access: 'not_attempted', metadata_status: 'complete', metadata_errors: [], ...o,
  };
}

function usbEvent(o = {}, d = {}) {
  return {
    event_id: crypto.randomUUID(), event_type: 'connected', device_key: KEY, connection_id: crypto.randomUUID(), occurred_at: AT,
    device: device(d), decision: 'block', decision_reason: 'blocked_class', matched_rule: 'class:mass_storage', would_block: false,
    policy_source: 'block_usb_devices', policy_hash: 'hash-1', policy_id: null, enforcement_status: 'disabled_confirmed',
    enforcement_detail: 'device node', enforcement_scope: 'device',
    mount_prevention: 'disabled_after_arrival_volume_may_have_mounted_briefly',
    charging_status: 'data_disabled_port_power_unchanged_charging_not_guaranteed', ...o,
  };
}

const allowedEvent = (o = {}, d = {}) => usbEvent({
  decision: 'allow', decision_reason: 'default_allow', matched_rule: null, policy_source: 'monitor_usb_devices',
  enforcement_status: 'not_requested', enforcement_detail: null, enforcement_scope: 'none', mount_prevention: 'none', charging_status: 'not_affected', ...o,
}, d);

const keyboard = { vendor_id: '046d', product_id: 'c31c', serial_status: 'not_reported', serial_hash: null, serial_suffix: null,
  device_class: 'hid', classes: ['hid'], interfaces: [{ number: null, class: 'hid', class_code: '03', subclass_code: '01', protocol_code: '01', service: 'HidUsb', essential: true }],
  service: 'HidUsb', setup_class: 'HIDClass', storage_driver: null, essential: true, essential_reasons: ['input_device'], friendly_name: 'USB Input Device' };

// ---------------------------------------------------------------------------
// usb_config (API)
// ---------------------------------------------------------------------------

describe('usb_config validation (API)', () => {
  test('defaults mean nothing stored; rules and classes are normalized', () => {
    assert.deepEqual(validateUsbConfig(null), { value: null });
    assert.deepEqual(validateUsbConfig({ unknown_device_action: 'alert', apply_to_connected_devices: true }), { value: null });
    const { value, error } = validateUsbConfig({
      allowed_devices: ['0781:5581:serial=4c530001230101117493', ' 0951 ', KEY.toUpperCase().replace('DEV', 'dev')],
      blocked_devices: ['ABCD:1234', 'abcd:1234'],
      blocked_classes: ['mass_storage', 'communication', 'mass_storage'],
      allowed_classes: ['hid'],
      unknown_device_action: 'block',
      apply_to_connected_devices: false,
    });
    assert.equal(error, undefined);
    assert.deepEqual(value, {
      allowed_devices: ['0781:5581:sn-52f7ed7350e4b281fc40219e3c900003', '0951', KEY],
      blocked_devices: ['abcd:1234'],
      allowed_classes: ['hid'],
      blocked_classes: ['mass_storage', 'communication'],
      unknown_device_action: 'block',
      apply_to_connected_devices: false,
    });
    // The raw serial is never stored.
    assert.doesNotMatch(JSON.stringify(value), /4c53000123/i);
  });

  test('the serial hash is the agent\'s (same vector as UsbSecurityTests)', () => {
    assert.equal(serialHash('0781', '5581', SERIAL), '52f7ed7350e4b281fc40219e3c900003');
    assert.equal(normalizeUsbRule('0781:5581:serial= 4c530001230101117493 '), '0781:5581:sn-52f7ed7350e4b281fc40219e3c900003');
  });

  test('invalid or unsafe settings are refused with a specific message', () => {
    const bad = [
      [[], 'must be an object'],
      [{ block_all: true }, 'not a recognized setting'],
      [{ blocked_devices: ['SanDisk'] }, 'invalid rule'],
      [{ blocked_devices: ['0781:*'] }, 'invalid rule'],
      [{ blocked_devices: '0781' }, 'must be an array'],
      [{ allowed_devices: ['0781'], blocked_devices: ['0781'] }, 'in both'],
      [{ blocked_classes: ['hid'] }, 'cannot be blocked'],
      [{ blocked_classes: ['hub'] }, 'cannot be blocked'],
      [{ blocked_classes: ['wireless_controller'] }, 'cannot be blocked'],
      [{ blocked_classes: ['floppy'] }, 'invalid class'],
      [{ unknown_device_action: 'quarantine' }, 'must be one of'],
      [{ apply_to_connected_devices: 'yes' }, 'must be a boolean'],
      [{ allowed_devices: Array.from({ length: 501 }, (_, i) => i.toString(16).padStart(4, '0')) }, 'at most 500'],
    ];
    for (const [cfg, message] of bad) {
      const { error } = validateUsbConfig(cfg);
      assert.ok(error && error.includes(message), `${JSON.stringify(cfg).slice(0, 60)} -> ${error}`);
    }
    // An invalid serial rule's message does not echo the serial.
    assert.doesNotMatch(validateUsbConfig({ allowed_devices: ['zzzz:5581:serial=SECRET123'] }).error, /SECRET123/);
  });

  test('usb_config only on the two USB device types; block_usb_storage still takes none', async () => {
    const base = { name: 'USB', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_usb_devices', usb_config: { unknown_device_action: 'block' } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_usb_devices', usb_config: { blocked_classes: ['mass_storage'] } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_usb_storage' }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'block_usb_storage', usb_config: { blocked_classes: ['mass_storage'] } }),
      /only be set on a monitor_usb_devices or block_usb_devices/);
    assert.match(await validatePolicyInput({ ...base, type: 'block_usb_devices', usb_config: { blocked_classes: ['hid'] } }), /cannot be blocked/);
  });
});

// ---------------------------------------------------------------------------
// Events (API)
// ---------------------------------------------------------------------------

describe('USB event validation (API)', () => {
  test('blocked, allowed, removed, would-block, protected, legacy and restored events are accepted', () => {
    const ok = [
      usbEvent(),
      allowedEvent(),
      allowedEvent({ event_type: 'removed' }),
      allowedEvent({ decision: 'block', decision_reason: 'blocked_class', matched_rule: 'class:mass_storage', would_block: true }),
      usbEvent({ enforcement_status: 'protected_essential', enforcement_scope: 'none', matched_rule: '046d', decision_reason: 'blocked_device_rule',
        mount_prevention: 'not_storage', charging_status: 'not_affected' }, keyboard),
      allowedEvent({ decision: 'block', decision_reason: 'legacy_usbstor_driver', matched_rule: 'block_usb_storage', policy_source: 'block_usb_storage',
        enforcement_status: 'legacy_driver_disabled', enforcement_scope: 'driver_wide', mount_prevention: 'pre_enumeration_driver_block',
        charging_status: 'storage_driver_disabled_device_powered_charging_not_guaranteed' }),
      allowedEvent({ policy_source: 'block_usb_storage', enforcement_status: 'legacy_not_covered', enforcement_detail: 'uses uaspstor' }, { storage_driver: 'uaspstor', service: 'UASPStor' }),
      allowedEvent({ event_type: 'policy_applied', enforcement_status: 'restored' }),
      // A keyboard that also exposes storage: only its storage interface is disabled.
      usbEvent({ enforcement_scope: 'partial', enforcement_detail: '1 interface(s) disabled; 1 essential interface(s) kept' },
        { device_class: 'composite', classes: ['hid', 'mass_storage'], is_composite: true, essential: true, essential_reasons: ['input_device'] }),
      allowedEvent({ decision: 'alert', decision_reason: 'unknown_device' }, { vendor_id: null, product_id: null, revision: null, serial_status: 'unavailable',
        serial_hash: null, serial_suffix: null, device_class: 'unknown', classes: ['unknown'], metadata_status: 'unavailable', metadata_errors: ['vendor/product id not in the hardware ids'],
        storage_driver: null, interfaces: [{ number: null, class: 'unknown', class_code: null, subclass_code: null, protocol_code: null, service: null, essential: false }] }),
    ];
    for (const [i, e] of ok.entries()) assert.equal(validateUsbEventItem(e, i), null, `#${i}: ${validateUsbEventItem(e, i)}`);
  });

  test('raw serials and device instance paths are refused', () => {
    assert.match(validateUsbEventItem(usbEvent({}, { serial_suffix: SERIAL }), 0), /at most 5 characters/);
    assert.match(validateUsbEventItem(usbEvent({}, { serial_hash: SERIAL }), 0), /32 hex digits/);
    assert.match(validateUsbEventItem(usbEvent({}, { friendly_name: `USB\\VID_0781&PID_5581\\${SERIAL}` }), 0), /instance path/);
    assert.match(validateUsbEventItem(usbEvent({ enforcement_detail: `USBSTOR\\Disk&Ven_X\\${SERIAL}&0 disabled` }), 0), /instance path/);
    assert.match(validateUsbEventItem(usbEvent({ device_key: 'USB\\VID_0781' }), 0), /device key/);
    assert.match(validateUsbEventItem({ ...usbEvent(), instance_id: 'USB\\VID_0781' }, 0), /not an accepted field/);
    assert.match(validateUsbEventItem(usbEvent({}, { serial_status: 'not_reported' }), 0), /only for a device-reported serial/);
    assert.match(validateUsbEventItem(usbEvent({}, { descriptor_access: 'read' }), 0), /not_attempted/);
  });

  test('unsupported or inconsistent enforcement claims are refused', () => {
    const inconsistent = [
      usbEvent({}, keyboard),                                               // "disabled" an essential device
      usbEvent({}, { is_hub: true }),                                       // "disabled" a hub
      usbEvent({ policy_source: 'monitor_usb_devices' }),                  // disabled under monitoring only
      usbEvent({ decision: 'allow', decision_reason: 'default_allow' }),   // disabled an allowed device
      usbEvent({ would_block: true }),                                     // would_block yet disabled
      usbEvent({ enforcement_scope: 'none' }),                             // disabled with no scope
      allowedEvent({ enforcement_status: 'legacy_driver_disabled', enforcement_scope: 'driver_wide' }, { storage_driver: 'uaspstor' }), // legacy doesn't cover UASP
      allowedEvent({ enforcement_status: 'legacy_not_covered' }),          // usbstor IS covered
      usbEvent({ enforcement_status: 'protected_essential', enforcement_scope: 'none' }), // protected but not essential
      allowedEvent({ enforcement_status: 'restored', decision: 'block', decision_reason: 'blocked_class' }),
      allowedEvent({ would_block: true }),                                 // would_block on an allowed device
    ];
    for (const [i, e] of inconsistent.entries()) assert.match(validateUsbEventItem(e, i) || 'accepted', /inconsistent|would_block/, `#${i}`);
  });

  test('console list query is validated', () => {
    assert.equal(parseUsbQuery({}).value.pageSize, 50);
    assert.match(parseUsbQuery({ class: 'floppy' }).error, /class must be one of/);
    assert.match(parseUsbQuery({ device_key: 'USB\\VID' }).error, /device key/);
    assert.match(parseUsbQuery({ present: 'yes' }).error, /true or false/);
    assert.equal(parseUsbQuery({ class: 'mass_storage', present: 'true', pageSize: '1000' }).value.pageSize, 200);
  });

  test('serial hashes are only returned to admin roles', () => {
    const rows = [{ device_key: KEY, serial_hash: 'x'.repeat(32), serial_suffix: '…7493' }];
    assert.equal(redact(rows, 'read_only')[0].serial_hash, undefined);
    assert.equal(redact(rows, 'auditor')[0].serial_suffix, '…7493');
    assert.equal(redact(rows, 'admin')[0].serial_hash, 'x'.repeat(32));
  });

  test('the fields and vocabularies match the agent and the migration', () => {
    const root = path.join(__dirname, '../../..');
    const model = fs.readFileSync(path.join(root, 'agent/Models/UsbModels.cs'), 'utf8');
    const names = new Set([...model.matchAll(/JsonPropertyName\("([a-z_]+)"\)/g)].map((m) => m[1]));
    const sample = usbEvent();
    for (const k of [...Object.keys(sample), ...Object.keys(sample.device), ...Object.keys(sample.device.interfaces[0]), 'events', 'ok', 'inserted']) {
      assert.ok(names.has(k), `agent model lacks ${k}`);
    }
    const security = fs.readFileSync(path.join(root, 'agent/Services/UsbSecurity.cs'), 'utf8');
    const block = (cls) => security.slice(security.indexOf(`public static class ${cls}`), security.indexOf('}', security.indexOf(`public static class ${cls}`)));
    const consts = (cls) => [...block(cls).matchAll(/= "([a-z_]+)";/g)].map((m) => m[1]).sort();
    assert.deepEqual(consts('UsbEnforcementStatuses'), [...USB_ENFORCEMENT_STATUSES].sort());
    assert.deepEqual(consts('UsbDecisionReasons'), [...USB_DECISION_REASONS].sort());
    assert.deepEqual(consts('UsbEventTypes'), [...USB_EVENT_TYPES].sort());
    assert.deepEqual(consts('UsbClasses').filter((c) => c !== 'composite'), [...USB_CLASSES].sort());
    const migration = fs.readFileSync(path.join(root, 'manager/supabase/migrations/0039_usb_security.sql'), 'utf8');
    for (const s of USB_ENFORCEMENT_STATUSES) assert.ok(migration.includes(`'${s}'`), s);
  });
});

// ---------------------------------------------------------------------------
// PostgreSQL
// ---------------------------------------------------------------------------

describe('migration 0039 in PostgreSQL', () => {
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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['usb_device_events']);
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
  const post = (events) => withServer(async (base) => {
    const res = await fetch(`${base}/api/agents/usb-events`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' }, body: JSON.stringify({ events }),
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
  const events = async () => (await db.query('select * from public.usb_device_events where endpoint_id = $1 order by occurred_at', [endpointId])).rows;
  const incidents = async () => (await db.query(
    `select i.summary, i.action_taken, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.endpoint_id = $1 and i.source = 'usb' order by i.created_at, i.summary`, [endpointId])).rows;

  test('decision provenance (0060): stored when sent, optional, and validated', async () => {
    const h = 'c'.repeat(64);
    const decision = '6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';
    const ok = await post([
      usbEvent({ occurred_at: '2026-12-14T09:00:01.000Z', policy_version: 4, policy_content_hash: h, policy_decision_id: decision }),
      allowedEvent({ occurred_at: '2026-12-14T09:00:02.000Z', device_key: 'dev-666666666666666666666666' }),
    ]);
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    const rows = await events();
    assert.deepEqual(rows.map((r) => [r.policy_version, r.policy_content_hash, r.policy_decision_id]), [[4, h, decision], [null, null, null]]);

    for (const [bad, msg] of [
      [{ policy_version: 0, policy_decision_id: decision }, /policy_version/],
      [{ policy_content_hash: 'ABC', policy_decision_id: decision }, /policy_content_hash/],
      [{ policy_decision_id: 'not-a-uuid' }, /policy_decision_id/],
      [{ policy_version: 2, policy_content_hash: h }, /need the policy_decision_id/],
    ]) {
      const r = await post([usbEvent({ occurred_at: '2026-12-14T09:00:03.000Z', device_key: 'dev-777777777777777777777777', ...bad })]);
      assert.equal(r.status, 400);
      assert.match(r.body.error, msg);
    }
    assert.equal(await tryQuery(
      "update public.usb_device_events set policy_decision_id = null where policy_version = 4",
    ), false, 'the table refuses a version without its decision id');
  });

  test('events are stored once; incidents only for blocks, failures, protected, uncovered, would-block and alerts', async () => {
    const t = (n) => `2026-10-11T09:00:0${n}.000Z`;
    const batch = [
      usbEvent({ occurred_at: t(1) }),
      usbEvent({ occurred_at: t(2), device_key: 'dev-111111111111111111111111', enforcement_status: 'disable_failed', enforcement_detail: 'Windows refused: the device is in use',
        charging_status: 'not_affected', mount_prevention: 'none' }),
      allowedEvent({ occurred_at: t(3), device_key: 'dev-222222222222222222222222' }, keyboard),
      allowedEvent({ occurred_at: t(4), device_key: 'dev-333333333333333333333333', decision: 'block', decision_reason: 'blocked_class',
        matched_rule: 'class:mass_storage', would_block: true }),
      allowedEvent({ occurred_at: t(5), device_key: 'dev-444444444444444444444444', policy_source: 'block_usb_storage',
        enforcement_status: 'legacy_not_covered', enforcement_detail: 'block_usb_storage disables USBSTOR only' }, { storage_driver: 'uaspstor', service: 'UASPStor' }),
      usbEvent({ occurred_at: t(6), device_key: 'dev-555555555555555555555555', enforcement_status: 'protected_essential', enforcement_scope: 'none',
        decision_reason: 'blocked_device_rule', matched_rule: '046d', mount_prevention: 'not_storage', charging_status: 'not_affected' }, keyboard),
      allowedEvent({ occurred_at: t(7), event_type: 'removed' }),
    ];
    const first = await post(batch);
    assert.deepEqual(first, { status: 200, body: { ok: true, inserted: 7 } });
    const again = await post(batch);
    assert.equal(again.status, 200);
    assert.equal((await events()).length, 7);

    const inc = await incidents();
    assert.deepEqual(inc.map((i) => [i.action_taken, i.severity]), [
      ['blocked', 'warning'], ['logged', 'critical'], ['allowed', 'info'], ['logged', 'warning'], ['logged', 'warning'],
    ]);
    assert.match(inc[0].summary, /^USB device 0781:5581 "USB Mass Storage Device" \(mass storage\) was blocked \(disabled\) \[blocked class; class:mass_storage\]/);
    assert.match(inc[1].summary, /could not be disabled -- it may still work/);
    assert.match(inc[2].summary, /policy would block it/);
    assert.match(inc[3].summary, /not covered by block_usb_storage/);
    assert.match(inc[4].summary, /not disabled \(essential device\)/);
    // Nothing raw anywhere.
    const all = JSON.stringify([await events(), inc]);
    assert.doesNotMatch(all, new RegExp(SERIAL));
  });

  test('block_usb_storage (0087): a connected drive with the driver off is a blocked incident; discovery and removal are not', async () => {
    const legacy = (o) => usbEvent({
      decision_reason: 'legacy_usbstor_driver', matched_rule: 'block_usb_storage', policy_source: 'block_usb_storage',
      enforcement_status: 'legacy_driver_disabled', enforcement_detail: 'block_usb_storage: the USBSTOR driver is disabled',
      enforcement_scope: 'driver_wide', mount_prevention: 'pre_enumeration_driver_block',
      charging_status: 'storage_driver_disabled_device_powered_charging_not_guaranteed', ...o,
    });
    const before = (await incidents()).length;
    const r = await post([
      legacy({ occurred_at: '2026-10-12T09:00:01.000Z', device_key: 'dev-a00000000000000000000001' }),
      legacy({ occurred_at: '2026-10-12T09:00:02.000Z', device_key: 'dev-a00000000000000000000002', event_type: 'discovered' }),
      legacy({ occurred_at: '2026-10-12T09:00:03.000Z', device_key: 'dev-a00000000000000000000001', event_type: 'removed' }),
    ]);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    const added = (await incidents()).slice(before);
    assert.deepEqual(added.map((i) => [i.action_taken, i.severity]), [['blocked', 'warning']]);
    assert.match(added[0].summary, /was blocked \(USB storage driver off\) \[legacy usbstor driver; block_usb_storage\]/);
  });

  test('the inventory keeps the latest state per device, including removal and out-of-order arrival', async () => {
    const conn = crypto.randomUUID();
    await post([allowedEvent({ occurred_at: '2026-10-11T09:00:01.000Z', connection_id: conn, event_type: 'discovered' })]);
    await post([allowedEvent({ occurred_at: '2026-10-11T09:00:05.000Z', connection_id: conn, event_type: 'removed' })]);
    await post([allowedEvent({ occurred_at: '2026-10-11T09:00:03.000Z', connection_id: conn, event_type: 'metadata_updated' }, { friendly_name: 'Older name' })]);
    const inv = (await db.query('select * from public.usb_devices where endpoint_id = $1', [endpointId])).rows;
    assert.equal(inv.length, 1);
    assert.equal(inv[0].present, false);
    assert.equal(inv[0].last_event_type, 'removed');
    assert.equal(inv[0].friendly_name, 'USB Mass Storage Device');
    assert.equal(inv[0].first_seen_at.toISOString(), '2026-10-11T09:00:01.000Z');
  });

  test('the table refuses inconsistent claims and raw identifiers even without the API', async () => {
    const insert = (row) => tryQuery(
      `insert into public.usb_device_events (${Object.keys(row).join(', ')}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(', ')})`,
      Object.values(row));
    assert.equal(await insert(toUsbRow(endpointId, usbEvent())), true);
    assert.equal(await insert(toUsbRow(endpointId, usbEvent({}, keyboard))), false);
    assert.equal(await insert(toUsbRow(endpointId, usbEvent({ would_block: true }))), false);
    assert.equal(await insert(toUsbRow(endpointId, usbEvent({ policy_source: 'monitor_usb_devices' }))), false);
    assert.equal(await insert({ ...toUsbRow(endpointId, usbEvent()), serial_hash: SERIAL }), false);
    assert.equal(await insert({ ...toUsbRow(endpointId, usbEvent()), serial_suffix: SERIAL }), false);
    assert.equal(await insert({ ...toUsbRow(endpointId, usbEvent()), device_key: `USB\\VID_0781&PID_5581\\${SERIAL}` }), false);
    assert.equal(await insert(toUsbRow(endpointId, allowedEvent({ enforcement_status: 'legacy_driver_disabled', enforcement_scope: 'driver_wide' }, { storage_driver: 'uaspstor' }))), false);
  });

  test('policies.usb_config: shape enforced in the table, USB types only; new types accepted', async () => {
    const add = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, usb_config) values ('u', $1, true, 'all', $2::jsonb)`,
      [type, cfg === null ? null : JSON.stringify(cfg)]);
    assert.equal(await add('monitor_usb_devices', null), true);
    assert.equal(await add('block_usb_devices', { blocked_classes: ['mass_storage'], allowed_devices: ['0781:5581:sn-52f7ed7350e4b281fc40219e3c900003', KEY] }), true);
    assert.equal(await add('block_usb_devices', { blocked_classes: ['hid'] }), false);
    assert.equal(await add('block_usb_devices', { allowed_devices: ['0781:5581:serial=RAW'] }), false);
    assert.equal(await add('block_usb_devices', { block_everything: true }), false);
    assert.equal(await add('block_usb_storage', { blocked_classes: ['mass_storage'] }), false);
    assert.equal(await add('block_usb_storage', null), true);
  });

  test('the agent receives usb_config; a change gives a new resolved hash', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, usb_config, updated_at) values ('usb', 'block_usb_devices', true, 'all', $1::jsonb, $2) returning id`,
      [JSON.stringify({ blocked_classes: ['mass_storage'] }), AT])).rows[0].id;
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
      assert.deepEqual(first.policies.find((x) => x.id === policyId).usb_config, { blocked_classes: ['mass_storage'] });
      await db.query(`update public.policies set usb_config = $1::jsonb, updated_at = $2 where id = $3`,
        [JSON.stringify({ blocked_classes: ['mass_storage'], allowed_devices: ['0781'] }), '2026-10-11T10:00:00.000Z', policyId]);
      const second = await get();
      assert.deepEqual(second.policies.find((x) => x.id === policyId).usb_config.allowed_devices, ['0781']);
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});
