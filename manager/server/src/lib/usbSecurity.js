// USB device security (migration 0039): usb_config validation for the two
// policy types, and validation / row mapping for the agent's device events.
//
// Privacy: the agent never sends a Windows instance path (device_key is a
// hash of it) or a raw serial (serial_hash + the last 4 characters). The
// API accepts a raw serial only inside a policy rule ("vvvv:pppp:serial=X"),
// converts it to the same hash the agent computes, and never stores it.
// Every check here mirrors a table constraint, so a bad event is refused
// with a clear message instead of a database error.

const crypto = require('crypto');

const USB_POLICY_TYPES = ['monitor_usb_devices', 'block_usb_devices'];
const USB_CLASSES = [
  'mass_storage', 'hid', 'communication', 'hub', 'audio', 'video', 'image', 'printer', 'smart_card',
  'wireless_controller', 'vendor_specific', 'other', 'unknown',
];
// Never disabled: keyboards/mice (HID), hubs, Bluetooth radios.
const USB_PROTECTED_CLASSES = ['hid', 'hub', 'wireless_controller'];
const USB_BLOCKABLE_CLASSES = USB_CLASSES.filter((c) => !USB_PROTECTED_CLASSES.includes(c));
const USB_DEVICE_CLASSES = [...USB_CLASSES, 'composite'];
const USB_ACTIONS = ['allow', 'alert', 'block'];
const USB_EVENT_TYPES = ['discovered', 'connected', 'removed', 'metadata_updated', 'policy_applied'];
const USB_DECISION_REASONS = [
  'blocked_device_rule', 'allowed_device_rule', 'blocked_class', 'allowed_class', 'unknown_device',
  'legacy_usbstor_driver', 'default_allow', 'not_monitored',
];
const USB_ENFORCEMENT_STATUSES = [
  'not_requested', 'disabled_confirmed', 'already_disabled', 'disable_unconfirmed', 'disable_failed',
  'protected_essential', 'unsupported', 'legacy_driver_disabled', 'legacy_not_covered', 'restored', 'restore_failed',
];
const USB_SCOPES = ['none', 'device', 'interfaces', 'partial', 'driver_wide'];
const USB_POLICY_SOURCES = ['monitor_usb_devices', 'block_usb_devices', 'block_usb_storage', 'none'];
const USB_MOUNT = [
  'not_storage', 'none', 'pre_enumeration_driver_block',
  'disabled_after_arrival_volume_may_have_mounted_briefly', 'disabled_while_connected_volume_dismounted',
];
const USB_CHARGING = [
  'not_affected', 'data_disabled_port_power_unchanged_charging_not_guaranteed',
  'storage_driver_disabled_device_powered_charging_not_guaranteed',
];
const SERIAL_STATUSES = ['device_reported', 'not_reported', 'unavailable'];
const METADATA_STATUSES = ['complete', 'partial', 'unavailable'];
const STORAGE_DRIVERS = ['usbstor', 'uaspstor', 'other'];
const ESSENTIAL_REASONS = ['hub', 'input_device', 'wireless_controller', 'system_disk'];

const MAX_RULES = 500;
const RULE_RE = /^(?:[0-9a-f]{4}(?::[0-9a-f]{4}(?::sn-[0-9a-f]{32})?)?|dev-[0-9a-f]{24})$/;
const SERIAL_INPUT_RE = /^([0-9a-f]{4}):([0-9a-f]{4}):serial=(.+)$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_KEY_RE = /^dev-[0-9a-f]{24}$/;
const HEX4_RE = /^[0-9a-f]{4}$/;
const HEX2_RE = /^[0-9A-F]{2}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
// A Windows device instance path ("USB\VID_..\SERIAL", "USBSTOR\Disk&..\..") in any text field.
const INSTANCE_PATH_RE = /\b(?:USB|USBSTOR|SCSI|HID|STORAGE)\\[^\s]*\\/i;

// Same function as the agent's UsbIdentifiers.SerialHash.
function serialHash(vid, pid, serial) {
  const input = `usb-serial:${vid.toUpperCase()}:${pid.toUpperCase()}:${serial.trim().toUpperCase()}`;
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex').slice(0, 32);
}

// "0781", "0781:5581", "0781:5581:sn-<hash>", "dev-<key>", or the input-only
// "0781:5581:serial=<serial>" (converted to the hash). Returns null if invalid.
function normalizeUsbRule(raw) {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  const serial = SERIAL_INPUT_RE.exec(trimmed);
  if (serial) {
    const value = serial[3].trim();
    if (!value || value.length > 126 || CONTROL_RE.test(value)) return null;
    return `${serial[1].toLowerCase()}:${serial[2].toLowerCase()}:sn-${serialHash(serial[1], serial[2], value)}`;
  }
  const v = trimmed.toLowerCase();
  return RULE_RE.test(v) ? v : null;
}

// Returns { error } or { value } (null / {} -> null: everything at its default).
function validateUsbConfig(rawConfig) {
  if (rawConfig === undefined || rawConfig === null) return { value: null };
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) return { error: 'usb_config must be an object' };
  const allowed = new Set(['allowed_devices', 'blocked_devices', 'allowed_classes', 'blocked_classes', 'unknown_device_action', 'apply_to_connected_devices']);
  for (const key of Object.keys(rawConfig)) {
    if (!allowed.has(key)) return { error: `usb_config.${key} is not a recognized setting` };
  }
  const value = {};

  for (const key of ['allowed_devices', 'blocked_devices']) {
    const list = rawConfig[key];
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) return { error: `usb_config.${key} must be an array` };
    if (list.length > MAX_RULES) return { error: `usb_config.${key} must have at most ${MAX_RULES} entries` };
    const out = [];
    for (const entry of list) {
      const rule = normalizeUsbRule(entry);
      if (!rule) {
        return { error: `usb_config.${key} contains an invalid rule: ${String(entry).replace(/serial=.*/i, 'serial=…').slice(0, 60)} (use vvvv, vvvv:pppp, vvvv:pppp:serial=<serial> or a dev-… device key)` };
      }
      if (!out.includes(rule)) out.push(rule);
    }
    if (out.length > 0) value[key] = out;
  }
  const both = (value.allowed_devices || []).filter((r) => (value.blocked_devices || []).includes(r));
  if (both.length > 0) return { error: `usb_config: ${both[0]} is in both allowed_devices and blocked_devices` };

  for (const key of ['allowed_classes', 'blocked_classes']) {
    const list = rawConfig[key];
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) return { error: `usb_config.${key} must be an array` };
    const out = [];
    for (const c of list) {
      if (!USB_CLASSES.includes(c)) return { error: `usb_config.${key} contains an invalid class: ${String(c).slice(0, 40)}` };
      if (key === 'blocked_classes' && USB_PROTECTED_CLASSES.includes(c)) {
        return { error: `usb_config.blocked_classes: ${c} cannot be blocked -- keyboards, mice and other input devices, hubs and Bluetooth radios are protected so a policy can never lock users out` };
      }
      if (!out.includes(c)) out.push(c);
    }
    if (out.length > 0) value[key] = out;
  }

  const unknown = rawConfig.unknown_device_action;
  if (unknown !== undefined && unknown !== null) {
    if (!USB_ACTIONS.includes(unknown)) return { error: `usb_config.unknown_device_action must be one of: ${USB_ACTIONS.join(', ')}` };
    if (unknown !== 'alert') value.unknown_device_action = unknown;
  }
  const apply = rawConfig.apply_to_connected_devices;
  if (apply !== undefined && apply !== null) {
    if (typeof apply !== 'boolean') return { error: 'usb_config.apply_to_connected_devices must be a boolean' };
    if (apply === false) value.apply_to_connected_devices = false;
  }
  return { value: Object.keys(value).length === 0 ? null : value };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const EVENT_KEYS = [
  'event_id', 'event_type', 'device_key', 'connection_id', 'occurred_at', 'device', 'decision', 'decision_reason', 'matched_rule',
  'would_block', 'policy_source', 'policy_hash', 'policy_id', 'enforcement_status', 'enforcement_detail', 'enforcement_scope',
  'mount_prevention', 'charging_status',
];
const DEVICE_KEYS = [
  'vendor_id', 'product_id', 'revision', 'serial_status', 'serial_hash', 'serial_suffix', 'device_class', 'classes', 'interfaces',
  'is_composite', 'is_hub', 'parent_device_key', 'friendly_name', 'manufacturer', 'service', 'setup_class', 'storage_driver',
  'is_system_disk', 'essential', 'essential_reasons', 'problem_code', 'metadata_source', 'descriptor_access', 'metadata_status',
  'metadata_errors',
];
const INTERFACE_KEYS = ['number', 'class', 'class_code', 'subclass_code', 'protocol_code', 'service', 'essential'];

const isNull = (v) => v === undefined || v === null;
function text(v, max) {
  return isNull(v) || (typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v) && !INSTANCE_PATH_RE.test(v));
}
const oneOf = (v, list) => list.includes(v);

function validateDevice(d, at) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return `${at}.device must be an object`;
  for (const k of Object.keys(d)) if (!DEVICE_KEYS.includes(k)) return `${at}.device.${k} is not an accepted field`;
  for (const k of ['vendor_id', 'product_id', 'revision']) {
    if (!isNull(d[k]) && !(typeof d[k] === 'string' && HEX4_RE.test(d[k]))) return `${at}.device.${k} must be 4 lowercase hex digits or null`;
  }
  if (!oneOf(d.serial_status, SERIAL_STATUSES)) return `${at}.device.serial_status must be one of: ${SERIAL_STATUSES.join(', ')}`;
  if (!isNull(d.serial_hash) && !(typeof d.serial_hash === 'string' && /^[0-9a-f]{32}$/.test(d.serial_hash))) {
    return `${at}.device.serial_hash must be 32 hex digits (a hash, never the serial)`;
  }
  if (!isNull(d.serial_suffix) && !(typeof d.serial_suffix === 'string' && d.serial_suffix.length <= 5)) {
    return `${at}.device.serial_suffix must be at most 5 characters (never the full serial)`;
  }
  if ((d.serial_status === 'device_reported') !== !isNull(d.serial_suffix) || (!isNull(d.serial_hash) && d.serial_status !== 'device_reported')) {
    return `${at}.device: serial_hash/serial_suffix are only for a device-reported serial`;
  }
  if (!oneOf(d.device_class, USB_DEVICE_CLASSES)) return `${at}.device.device_class is not a known class`;
  if (!Array.isArray(d.classes) || d.classes.length > 32 || !d.classes.every((c) => USB_CLASSES.includes(c))) {
    return `${at}.device.classes must be an array of known classes`;
  }
  if (!Array.isArray(d.interfaces) || d.interfaces.length > 32) return `${at}.device.interfaces must be an array (at most 32)`;
  for (const [j, f] of d.interfaces.entries()) {
    const fa = `${at}.device.interfaces[${j}]`;
    if (!f || typeof f !== 'object') return `${fa} must be an object`;
    for (const k of Object.keys(f)) if (!INTERFACE_KEYS.includes(k)) return `${fa}.${k} is not an accepted field`;
    if (!isNull(f.number) && !(Number.isInteger(f.number) && f.number >= 0 && f.number <= 255)) return `${fa}.number must be 0-255 or null`;
    if (!oneOf(f.class, USB_CLASSES)) return `${fa}.class is not a known class`;
    for (const k of ['class_code', 'subclass_code', 'protocol_code']) {
      if (!isNull(f[k]) && !(typeof f[k] === 'string' && HEX2_RE.test(f[k]))) return `${fa}.${k} must be 2 hex digits or null`;
    }
    if (!text(f.service, 64)) return `${fa}.service is invalid`;
    if (typeof f.essential !== 'boolean') return `${fa}.essential must be a boolean`;
  }
  for (const k of ['is_composite', 'is_hub', 'is_system_disk', 'essential']) {
    if (typeof d[k] !== 'boolean') return `${at}.device.${k} must be a boolean`;
  }
  if (!isNull(d.parent_device_key) && !DEVICE_KEY_RE.test(d.parent_device_key)) return `${at}.device.parent_device_key must be a device key`;
  for (const [k, max] of [['friendly_name', 128], ['manufacturer', 128], ['service', 64], ['setup_class', 64]]) {
    if (!text(d[k], max)) return `${at}.device.${k} must be printable text of at most ${max} characters with no device instance path`;
  }
  if (!isNull(d.storage_driver) && !oneOf(d.storage_driver, STORAGE_DRIVERS)) return `${at}.device.storage_driver is not known`;
  if (!Array.isArray(d.essential_reasons) || !d.essential_reasons.every((r) => ESSENTIAL_REASONS.includes(r))) {
    return `${at}.device.essential_reasons contains an unknown reason`;
  }
  if (d.essential !== d.essential_reasons.length > 0) return `${at}.device.essential must match essential_reasons`;
  if (!Number.isInteger(d.problem_code) || d.problem_code < 0 || d.problem_code > 1000) return `${at}.device.problem_code must be 0-1000`;
  if (!oneOf(d.metadata_source, ['windows_device_record', 'linux_sysfs'])) return `${at}.device.metadata_source must be windows_device_record or linux_sysfs`;
  if (d.descriptor_access !== 'not_attempted') return `${at}.device.descriptor_access must be not_attempted (descriptors are not read)`;
  if (!oneOf(d.metadata_status, METADATA_STATUSES)) return `${at}.device.metadata_status is not known`;
  if (!Array.isArray(d.metadata_errors) || d.metadata_errors.length > 8 || !d.metadata_errors.every((e) => typeof e === 'string' && text(e, 160))) {
    return `${at}.device.metadata_errors must be up to 8 short strings`;
  }
  return null;
}

// Mirrors usb_device_events_enforcement_shape / _would_block_shape: an
// agent can't claim a device was disabled unless the decision, the policy and
// the device allow it.
function enforcementClaimError(e, at) {
  const d = e.device;
  const s = e.enforcement_status;
  const perDevice = ['device', 'interfaces', 'partial'].includes(e.enforcement_scope);
  let ok;
  switch (s) {
    case 'disabled_confirmed':
    case 'already_disabled':
    case 'disable_unconfirmed':
      // A whole device only when nothing on it is essential; otherwise
      // interface by interface; a hub never.
      ok = e.decision === 'block' && !e.would_block && e.policy_source === 'block_usb_devices' && !d.is_hub
        && ((e.enforcement_scope === 'device' && !d.essential) || ['interfaces', 'partial'].includes(e.enforcement_scope));
      break;
    case 'disable_failed':
      ok = (e.decision === 'block' && !e.would_block && perDevice) || (e.enforcement_scope === 'driver_wide' && d.storage_driver === 'usbstor');
      break;
    case 'protected_essential':
      ok = e.decision === 'block' && (d.essential || d.is_hub) && e.enforcement_scope === 'none';
      break;
    case 'unsupported':
      ok = e.decision === 'block' && e.enforcement_scope === 'none';
      break;
    case 'legacy_driver_disabled':
      ok = d.storage_driver === 'usbstor' && e.enforcement_scope === 'driver_wide';
      break;
    case 'legacy_not_covered':
      ok = ['uaspstor', 'other'].includes(d.storage_driver) && e.enforcement_scope === 'none';
      break;
    case 'restored':
    case 'restore_failed':
      ok = (e.decision !== 'block' || e.would_block) && e.enforcement_scope === 'none';
      break;
    default:
      ok = e.enforcement_scope === 'none';
  }
  if (!ok) return `${at}: enforcement_status ${s} (scope ${e.enforcement_scope}) is inconsistent with the decision, policy or device`;
  if (e.would_block && !(e.decision === 'block' && e.policy_source !== 'block_usb_devices'
    && !['disabled_confirmed', 'already_disabled', 'disable_unconfirmed', 'protected_essential', 'unsupported'].includes(s))) {
    return `${at}: would_block means "decided block, blocking off, nothing disabled"`;
  }
  return null;
}

function validateUsbEventItem(e, index) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.includes(k)) return `${at}.${k} is not an accepted field`;
  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  if (!oneOf(e.event_type, USB_EVENT_TYPES)) return `${at}.event_type must be one of: ${USB_EVENT_TYPES.join(', ')}`;
  if (typeof e.device_key !== 'string' || !DEVICE_KEY_RE.test(e.device_key)) return `${at}.device_key must be a device key (dev-<24 hex>)`;
  if (typeof e.connection_id !== 'string' || !UUID_RE.test(e.connection_id)) return `${at}.connection_id must be a UUID`;
  if (!e.occurred_at || Number.isNaN(Date.parse(e.occurred_at))) return `${at}.occurred_at must be a valid timestamp`;
  const deviceError = validateDevice(e.device, at);
  if (deviceError) return deviceError;
  if (!oneOf(e.decision, USB_ACTIONS)) return `${at}.decision must be one of: ${USB_ACTIONS.join(', ')}`;
  if (!oneOf(e.decision_reason, USB_DECISION_REASONS)) return `${at}.decision_reason is not known`;
  if (!isNull(e.matched_rule) && !(typeof e.matched_rule === 'string' && e.matched_rule.length <= 100
    && (RULE_RE.test(e.matched_rule) || /^class:[a-z_]+$/.test(e.matched_rule) || e.matched_rule === 'block_usb_storage'))) {
    return `${at}.matched_rule must be a device rule, class:<class> or block_usb_storage`;
  }
  if (typeof e.would_block !== 'boolean') return `${at}.would_block must be a boolean`;
  if (!oneOf(e.policy_source, USB_POLICY_SOURCES)) return `${at}.policy_source is not known`;
  if (!text(e.policy_hash, 128)) return `${at}.policy_hash is invalid`;
  if (!isNull(e.policy_id) && !(typeof e.policy_id === 'string' && UUID_RE.test(e.policy_id))) return `${at}.policy_id must be a UUID or null`;
  if (!oneOf(e.enforcement_status, USB_ENFORCEMENT_STATUSES)) return `${at}.enforcement_status is not known`;
  if (!text(e.enforcement_detail, 300)) return `${at}.enforcement_detail must be printable text of at most 300 characters with no device instance path`;
  if (!oneOf(e.enforcement_scope, USB_SCOPES)) return `${at}.enforcement_scope is not known`;
  if (!oneOf(e.mount_prevention, USB_MOUNT)) return `${at}.mount_prevention is not known`;
  if (!oneOf(e.charging_status, USB_CHARGING)) return `${at}.charging_status is not known`;
  return enforcementClaimError(e, at);
}

function toUsbRow(endpointId, e) {
  const d = e.device;
  return {
    endpoint_id: endpointId,
    event_id: e.event_id,
    event_type: e.event_type,
    device_key: e.device_key,
    connection_id: e.connection_id,
    occurred_at: e.occurred_at,
    vendor_id: d.vendor_id ?? null,
    product_id: d.product_id ?? null,
    revision: d.revision ?? null,
    serial_status: d.serial_status,
    serial_hash: d.serial_hash ?? null,
    serial_suffix: d.serial_suffix ?? null,
    device_class: d.device_class,
    classes: d.classes,
    interfaces: d.interfaces,
    is_composite: d.is_composite,
    is_hub: d.is_hub,
    parent_device_key: d.parent_device_key ?? null,
    friendly_name: d.friendly_name ?? null,
    manufacturer: d.manufacturer ?? null,
    service: d.service ?? null,
    setup_class: d.setup_class ?? null,
    storage_driver: d.storage_driver ?? null,
    is_system_disk: d.is_system_disk,
    essential: d.essential,
    essential_reasons: d.essential_reasons,
    problem_code: d.problem_code,
    metadata_source: d.metadata_source,
    descriptor_access: d.descriptor_access,
    metadata_status: d.metadata_status,
    metadata_errors: d.metadata_errors,
    decision: e.decision,
    decision_reason: e.decision_reason,
    matched_rule: e.matched_rule ?? null,
    would_block: e.would_block,
    policy_source: e.policy_source,
    policy_hash: e.policy_hash ?? null,
    policy_id: e.policy_id ?? null,
    enforcement_status: e.enforcement_status,
    enforcement_detail: e.enforcement_detail ?? null,
    enforcement_scope: e.enforcement_scope,
    mount_prevention: e.mount_prevention,
    charging_status: e.charging_status,
  };
}

module.exports = {
  USB_POLICY_TYPES,
  USB_CLASSES,
  USB_PROTECTED_CLASSES,
  USB_BLOCKABLE_CLASSES,
  USB_ACTIONS,
  USB_EVENT_TYPES,
  USB_DECISION_REASONS,
  USB_ENFORCEMENT_STATUSES,
  serialHash,
  normalizeUsbRule,
  validateUsbConfig,
  validateUsbEventItem,
  toUsbRow,
};
