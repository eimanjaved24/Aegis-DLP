// Bluetooth device security (migration 0040): bluetooth_config validation for
// the two policy types, and validation / row mapping for the agent's device
// events.
//
// Privacy: an agent never sends a Bluetooth address (device_key is a hash of
// it, address_suffix the last two bytes). The API accepts an address only
// inside a policy rule ("address=AA:BB:CC:DD:EE:FF"), converts it to the same
// key the agent computes, and never stores it. Every event check mirrors a
// table constraint, so a forged or inconsistent event (e.g. "remediated" for a
// keyboard, risk factors that don't add up) is refused with a clear message.

const crypto = require('crypto');

const BT_POLICY_TYPES = ['monitor_bluetooth_devices', 'block_bluetooth_devices'];
const BT_CATEGORIES = [
  'audio', 'keyboard', 'mouse', 'input', 'phone', 'file_transfer', 'serial', 'network', 'computer', 'imaging', 'wearable',
  'health', 'peripheral', 'unknown',
];
// Never remediated: a policy must not take away a keyboard or mouse.
const BT_PROTECTED_CATEGORIES = ['keyboard', 'mouse', 'input'];
// Agent's BluetoothSpoofCheck: an input class next to one of these is spoofed (0072).
const BT_DATA_CHANNEL_CATEGORIES = ['file_transfer', 'serial', 'network'];
const BT_BLOCKABLE_CATEGORIES = BT_CATEGORIES.filter((c) => !BT_PROTECTED_CATEGORIES.includes(c));
const BT_ACTIONS = ['allow', 'alert', 'block'];
const BT_EVENT_TYPES = ['discovered', 'paired', 'removed', 'connected', 'disconnected', 'metadata_updated', 'policy_applied'];
const BT_DECISION_REASONS = [
  'blocked_device_rule', 'allowed_device_rule', 'blocked_category', 'allowed_category', 'unknown_device', 'unapproved_device', 'default_allow',
  // 0072: declares keyboard / mouse / input but offers file transfer, serial or networking
  'spoofed_device',
];
const BT_ENFORCEMENT_STATUSES = [
  'not_requested', 'remediated_confirmed', 'already_remediated', 'remediation_unverified', 'remediation_failed',
  'remediation_unsupported', 'protected_input', 'backoff', 'restored', 'restore_failed',
];
const BT_REMEDIATIONS = ['disable_device', 'remove_pairing'];
const BT_POLICY_SOURCES = ['monitor_bluetooth_devices', 'block_bluetooth_devices', 'none'];
const TRI = ['yes', 'no', 'unknown'];

const MAX_RULES = 500;
const RULE_RE = /^(?:bt-[0-9a-f]{24}|vendor:(?:sig|usb):[0-9a-f]{4}(?::[0-9a-f]{4})?)$/;
const ADDRESS_INPUT_RE = /^address=([0-9a-f]{2}([:-]?)(?:[0-9a-f]{2}\2){4}[0-9a-f]{2})$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_KEY_RE = /^bt-[0-9a-f]{24}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
// A Bluetooth address, or a device instance path, in a text field.
const ADDRESS_RE = /(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])|(?<![0-9a-f])[0-9a-f]{12}(?![0-9a-f])/i;
const INSTANCE_PATH_RE = /\b(?:BTHENUM|BTHLE|BTHLEDEVICE|BTH)\\/i;

// Same function as the agent's BluetoothIdentifiers.DeviceKeyForAddress.
function deviceKeyForAddress(address) {
  const a = address.replace(/[:-]/g, '').toUpperCase();
  return `bt-${crypto.createHash('sha256').update(`bt-device:${a}`, 'utf8').digest('hex').slice(0, 24)}`;
}

// "bt-<key>", "vendor:sig:004c", "vendor:usb:045e[:0b13]", or the input-only
// "address=AA:BB:CC:DD:EE:FF" (converted to the device key). Null if invalid.
function normalizeBluetoothRule(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim();
  const addr = ADDRESS_INPUT_RE.exec(v);
  if (addr) {
    const a = addr[1].replace(/[:-]/g, '');
    return /^0{12}$/.test(a) ? null : deviceKeyForAddress(a);
  }
  const lower = v.toLowerCase();
  return RULE_RE.test(lower) ? lower : null;
}

// Returns { error } or { value } (null / {} -> null: every setting at its default).
// type: the policy type (remediation only means something for block_bluetooth_devices).
function validateBluetoothConfig(rawConfig, type) {
  if (rawConfig === undefined || rawConfig === null) return { value: null };
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) return { error: 'bluetooth_config must be an object' };
  const allowed = new Set(['allowed_devices', 'blocked_devices', 'allowed_categories', 'blocked_categories', 'unknown_device_action',
    'require_approval', 'unapproved_device_action', 'remediation', 'alert_min_risk', 'apply_to_paired_devices', 'spoofed_device_action']);
  for (const key of Object.keys(rawConfig)) {
    if (!allowed.has(key)) return { error: `bluetooth_config.${key} is not a recognized setting` };
  }
  const value = {};

  for (const key of ['allowed_devices', 'blocked_devices']) {
    const list = rawConfig[key];
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) return { error: `bluetooth_config.${key} must be an array` };
    if (list.length > MAX_RULES) return { error: `bluetooth_config.${key} must have at most ${MAX_RULES} entries` };
    const out = [];
    for (const entry of list) {
      const rule = normalizeBluetoothRule(entry);
      if (!rule) {
        return { error: `bluetooth_config.${key} contains an invalid rule: ${String(entry).replace(ADDRESS_RE, '<address>').slice(0, 60)} (use address=AA:BB:CC:DD:EE:FF, a bt-… device key or vendor:sig|usb:vvvv[:pppp])` };
      }
      if (!out.includes(rule)) out.push(rule);
    }
    if (out.length > 0) value[key] = out;
  }
  const bothDevices = (value.allowed_devices || []).find((r) => (value.blocked_devices || []).includes(r));
  if (bothDevices) return { error: `bluetooth_config: ${bothDevices} is in both allowed_devices and blocked_devices` };

  for (const key of ['allowed_categories', 'blocked_categories']) {
    const list = rawConfig[key];
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) return { error: `bluetooth_config.${key} must be an array` };
    const out = [];
    for (const c of list) {
      if (!BT_CATEGORIES.includes(c)) return { error: `bluetooth_config.${key} contains an invalid category: ${String(c).slice(0, 40)}` };
      if (key === 'blocked_categories' && BT_PROTECTED_CATEGORIES.includes(c)) {
        return { error: `bluetooth_config.blocked_categories: ${c} cannot be blocked -- keyboards, mice and other input devices are protected so a policy can never lock users out` };
      }
      if (!out.includes(c)) out.push(c);
    }
    if (out.length > 0) value[key] = out;
  }
  const bothCats = (value.allowed_categories || []).find((c) => (value.blocked_categories || []).includes(c));
  if (bothCats) return { error: `bluetooth_config: ${bothCats} is in both allowed_categories and blocked_categories` };

  const unknown = rawConfig.unknown_device_action;
  if (unknown !== undefined && unknown !== null) {
    if (!BT_ACTIONS.includes(unknown)) return { error: `bluetooth_config.unknown_device_action must be one of: ${BT_ACTIONS.join(', ')}` };
    if (unknown !== 'alert') value.unknown_device_action = unknown;
  }
  const unapproved = rawConfig.unapproved_device_action;
  if (unapproved !== undefined && unapproved !== null) {
    if (!['alert', 'block'].includes(unapproved)) return { error: 'bluetooth_config.unapproved_device_action must be one of: alert, block' };
    if (unapproved !== 'alert') value.unapproved_device_action = unapproved;
  }
  // A spoofed input device (declared class vs services, migration 0072): block by default.
  const spoofed = rawConfig.spoofed_device_action;
  if (spoofed !== undefined && spoofed !== null) {
    if (!['alert', 'block'].includes(spoofed)) return { error: 'bluetooth_config.spoofed_device_action must be one of: alert, block' };
    if (spoofed !== 'block') value.spoofed_device_action = spoofed;
  }
  for (const key of ['require_approval', 'apply_to_paired_devices']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'boolean') return { error: `bluetooth_config.${key} must be a boolean` };
    if (key === 'require_approval' && v) value.require_approval = true;
    if (key === 'apply_to_paired_devices' && !v) value.apply_to_paired_devices = false;
  }
  const remediation = rawConfig.remediation;
  if (remediation !== undefined && remediation !== null) {
    if (!BT_REMEDIATIONS.includes(remediation)) {
      return { error: `bluetooth_config.remediation must be one of: ${BT_REMEDIATIONS.join(', ')} (there is no pre-pairing block: Windows does not allow it)` };
    }
    if (type !== undefined && type !== 'block_bluetooth_devices') return { error: 'bluetooth_config.remediation only applies to a block_bluetooth_devices policy' };
    if (remediation !== 'disable_device') value.remediation = remediation;
  }
  const risk = rawConfig.alert_min_risk;
  if (risk !== undefined && risk !== null) {
    if (!Number.isInteger(risk) || risk < 0 || risk > 100) return { error: 'bluetooth_config.alert_min_risk must be an integer between 0 and 100' };
    if (risk !== 50) value.alert_min_risk = risk;
  }
  return { value: Object.keys(value).length === 0 ? null : value };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const EVENT_KEYS = [
  'event_id', 'event_type', 'device_key', 'occurred_at', 'reconciled', 'seen_before', 'device', 'previous_state', 'decision',
  'decision_reason', 'matched_rule', 'would_block', 'policy_source', 'policy_hash', 'policy_id', 'enforcement_stage',
  'remediation_action', 'enforcement_status', 'enforcement_detail', 'risk_score', 'risk_band', 'risk_factors', 'alert',
];
const DEVICE_KEYS = [
  'identity_status', 'address_suffix', 'transport', 'name', 'vendor_id', 'vendor_id_source', 'product_id', 'manufacturer',
  'class_of_device', 'categories', 'capabilities', 'service_uuids', 'paired', 'connected', 'protected', 'first_seen_at',
  'last_seen_at', 'last_changed_at', 'metadata_sources', 'metadata_status', 'metadata_errors',
];

const isNull = (v) => v === undefined || v === null;
const text = (v, max) => isNull(v) || (typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v) && !ADDRESS_RE.test(v) && !INSTANCE_PATH_RE.test(v));
const ts = (v) => typeof v === 'string' && !Number.isNaN(Date.parse(v));
const bandOf = (s) => (s >= 75 ? 'critical' : s >= 50 ? 'high' : s >= 25 ? 'medium' : 'low');

function validateDevice(d, at) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return `${at}.device must be an object`;
  for (const k of Object.keys(d)) if (!DEVICE_KEYS.includes(k)) return `${at}.device.${k} is not an accepted field`;
  if (!['address', 'instance_only'].includes(d.identity_status)) return `${at}.device.identity_status must be address or instance_only`;
  if (!isNull(d.address_suffix) && !(typeof d.address_suffix === 'string' && /^…:[0-9A-F]{2}:[0-9A-F]{2}$/.test(d.address_suffix))) {
    return `${at}.device.address_suffix must be the last two bytes only (…:EE:FF), never the address`;
  }
  if (!['classic', 'le', 'unknown'].includes(d.transport)) return `${at}.device.transport must be classic, le or unknown`;
  for (const [k, max] of [['name', 128], ['manufacturer', 64]]) {
    if (!text(d[k], max)) return `${at}.device.${k} must be printable text of at most ${max} characters with no Bluetooth address or device path`;
  }
  if (typeof d.manufacturer !== 'string') return `${at}.device.manufacturer is required ("unknown" when not available)`;
  for (const k of ['vendor_id', 'product_id']) {
    if (!isNull(d[k]) && !(typeof d[k] === 'string' && /^[0-9a-f]{4}$/.test(d[k]))) return `${at}.device.${k} must be 4 hex digits or null`;
  }
  if (!isNull(d.vendor_id_source) && !['bluetooth_sig', 'usb_if'].includes(d.vendor_id_source)) return `${at}.device.vendor_id_source is not known`;
  if (!isNull(d.class_of_device) && !(typeof d.class_of_device === 'string' && /^[0-9a-f]{6}$/.test(d.class_of_device))) {
    return `${at}.device.class_of_device must be 6 hex digits or null`;
  }
  if (!Array.isArray(d.categories) || d.categories.length === 0 || !d.categories.every((c) => BT_CATEGORIES.includes(c))) {
    return `${at}.device.categories must be a non-empty array of known categories`;
  }
  if (!Array.isArray(d.capabilities) || d.capabilities.length > 64 || !d.capabilities.every((c) => c && BT_CATEGORIES.includes(c.category)
    && typeof c.evidence === 'string' && /^(class_of_device(:[a-z_]+)?|service:[0-9a-f]{4}|gatt:[0-9a-f]{4})$/.test(c.evidence) && Object.keys(c).length === 2)) {
    return `${at}.device.capabilities must be {category, evidence} items`;
  }
  if (!Array.isArray(d.service_uuids) || d.service_uuids.length > 64 || !d.service_uuids.every((u) => typeof u === 'string' && UUID_RE.test(u))) {
    return `${at}.device.service_uuids must be UUIDs`;
  }
  for (const k of ['paired', 'connected']) if (!TRI.includes(d[k])) return `${at}.device.${k} must be yes, no or unknown`;
  if (typeof d.protected !== 'boolean') return `${at}.device.protected must be a boolean`;
  // An input device is protected unless it also offers a data channel: then it is a spoofed input device (0072).
  const declaresInput = d.categories.some((c) => BT_PROTECTED_CATEGORIES.includes(c));
  const offersDataChannel = d.categories.some((c) => BT_DATA_CHANNEL_CATEGORIES.includes(c));
  if (d.protected !== (declaresInput && !offersDataChannel)) return `${at}.device.protected must match its categories`;
  for (const k of ['first_seen_at', 'last_seen_at', 'last_changed_at']) if (!ts(d[k])) return `${at}.device.${k} must be a valid timestamp`;
  if (!Array.isArray(d.metadata_sources) || !d.metadata_sources.every((s) => ['device_tree', 'bluetooth_api', 'bluez_dbus'].includes(s))) {
    return `${at}.device.metadata_sources contains an unknown source`;
  }
  if (!['complete', 'partial', 'unavailable'].includes(d.metadata_status)) return `${at}.device.metadata_status is not known`;
  if (!Array.isArray(d.metadata_errors) || d.metadata_errors.length > 8 || !d.metadata_errors.every((e) => typeof e === 'string' && text(e, 160))) {
    return `${at}.device.metadata_errors must be up to 8 short strings`;
  }
  return null;
}

function validateRisk(e, at) {
  if (!Number.isInteger(e.risk_score) || e.risk_score < 0 || e.risk_score > 100) return `${at}.risk_score must be an integer 0-100`;
  if (e.risk_band !== bandOf(e.risk_score)) return `${at}.risk_band must be ${bandOf(e.risk_score)} for risk ${e.risk_score}`;
  if (!Array.isArray(e.risk_factors) || e.risk_factors.length > 16) return `${at}.risk_factors must be an array (at most 16)`;
  for (const f of e.risk_factors) {
    if (!f || typeof f !== 'object' || Object.keys(f).length !== 3 || !/^[a-z_]{1,24}:[a-z0-9_]{1,40}$/.test(f.code)
      || !Number.isInteger(f.points) || f.points < -100 || f.points > 100 || typeof f.description !== 'string'
      || !f.description || !text(f.description, 160)) {
      return `${at}.risk_factors must be {code, points, description} items`;
    }
  }
  const sum = e.risk_factors.reduce((s, f) => s + f.points, 0);
  if (sum !== e.risk_score) return `${at}: risk factors add up to ${sum}, not the risk score ${e.risk_score}`;
  return null;
}

// Mirrors bluetooth_events_enforcement_shape / _would_block_shape / _alert_shape.
function enforcementClaimError(e, at) {
  const s = e.enforcement_status;
  const p = e.device.protected;
  const stageNone = ['not_requested', 'protected_input'].includes(s);
  if ((e.enforcement_stage === 'none') !== stageNone) {
    return `${at}: enforcement_stage must be post_pairing_remediation exactly when remediation was attempted or undone (there is no pre-pairing stage)`;
  }
  let ok;
  if (['remediated_confirmed', 'already_remediated', 'remediation_unverified', 'remediation_failed', 'backoff'].includes(s)) {
    ok = e.decision === 'block' && !e.would_block && e.policy_source === 'block_bluetooth_devices' && !p && BT_REMEDIATIONS.includes(e.remediation_action);
  } else if (s === 'remediation_unsupported') {
    ok = e.decision === 'block' && e.policy_source === 'block_bluetooth_devices' && !p;
  } else if (s === 'protected_input') {
    ok = e.decision === 'block' && p && e.remediation_action === 'none';
  } else if (['restored', 'restore_failed'].includes(s)) {
    ok = e.remediation_action === 'disable_device' && (e.decision !== 'block' || e.would_block);
  } else {
    ok = e.remediation_action === 'none';
  }
  if (!ok) return `${at}: enforcement_status ${s} is inconsistent with the decision, policy or device`;
  if (e.would_block && !(e.decision === 'block' && e.policy_source !== 'block_bluetooth_devices' && e.event_type !== 'removed')) {
    return `${at}: would_block means "decided block while blocking is off"`;
  }
  if (!e.alert && e.event_type !== 'removed'
    && (e.decision !== 'allow' || ['remediation_failed', 'remediation_unverified', 'remediation_unsupported', 'restore_failed'].includes(s))) {
    return `${at}: a block or alert decision, or a remediation problem, must raise an alert`;
  }
  return null;
}

function validateBluetoothEventItem(e, index) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.includes(k)) return `${at}.${k} is not an accepted field`;
  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  if (!BT_EVENT_TYPES.includes(e.event_type)) return `${at}.event_type must be one of: ${BT_EVENT_TYPES.join(', ')}`;
  if (typeof e.device_key !== 'string' || !DEVICE_KEY_RE.test(e.device_key)) return `${at}.device_key must be a device key (bt-<24 hex>)`;
  if (!ts(e.occurred_at)) return `${at}.occurred_at must be a valid timestamp`;
  for (const k of ['reconciled', 'seen_before', 'would_block', 'alert']) if (typeof e[k] !== 'boolean') return `${at}.${k} must be a boolean`;
  const deviceError = validateDevice(e.device, at);
  if (deviceError) return deviceError;
  if ((e.device.identity_status === 'address') !== !isNull(e.device.address_suffix) && e.event_type !== 'removed') {
    return `${at}.device: address_suffix goes with identity_status address`;
  }
  if (!isNull(e.previous_state)) {
    const ps = e.previous_state;
    if (typeof ps !== 'object' || Array.isArray(ps) || Object.keys(ps).some((k) => !['paired', 'connected', 'categories'].includes(k))
      || !TRI.includes(ps.paired) || !TRI.includes(ps.connected) || !Array.isArray(ps.categories) || !ps.categories.every((c) => BT_CATEGORIES.includes(c))) {
      return `${at}.previous_state must be {paired, connected, categories}`;
    }
  }
  if (!BT_ACTIONS.includes(e.decision)) return `${at}.decision must be one of: ${BT_ACTIONS.join(', ')}`;
  if (!BT_DECISION_REASONS.includes(e.decision_reason)) return `${at}.decision_reason is not known`;
  if (!isNull(e.matched_rule) && !(typeof e.matched_rule === 'string' && (RULE_RE.test(e.matched_rule) || /^category:[a-z_]+$/.test(e.matched_rule)))) {
    return `${at}.matched_rule must be a device rule or category:<category>`;
  }
  if (!BT_POLICY_SOURCES.includes(e.policy_source)) return `${at}.policy_source is not known`;
  if (!text(e.policy_hash, 128)) return `${at}.policy_hash is invalid`;
  if (!isNull(e.policy_id) && !(typeof e.policy_id === 'string' && UUID_RE.test(e.policy_id))) return `${at}.policy_id must be a UUID or null`;
  if (!['none', 'post_pairing_remediation'].includes(e.enforcement_stage)) return `${at}.enforcement_stage must be none or post_pairing_remediation`;
  if (!['none', ...BT_REMEDIATIONS].includes(e.remediation_action)) return `${at}.remediation_action is not known`;
  if (!BT_ENFORCEMENT_STATUSES.includes(e.enforcement_status)) return `${at}.enforcement_status is not known`;
  if (!text(e.enforcement_detail, 300)) return `${at}.enforcement_detail must be printable text of at most 300 characters with no address or device path`;
  return validateRisk(e, at) || enforcementClaimError(e, at);
}

function toBluetoothRow(endpointId, e) {
  const d = e.device;
  return {
    endpoint_id: endpointId,
    event_id: e.event_id,
    event_type: e.event_type,
    device_key: e.device_key,
    occurred_at: e.occurred_at,
    reconciled: e.reconciled,
    seen_before: e.seen_before,
    identity_status: d.identity_status,
    address_suffix: d.address_suffix ?? null,
    transport: d.transport,
    name: d.name ?? null,
    vendor_id: d.vendor_id ?? null,
    vendor_id_source: d.vendor_id_source ?? null,
    product_id: d.product_id ?? null,
    manufacturer: d.manufacturer,
    class_of_device: d.class_of_device ?? null,
    categories: d.categories,
    capabilities: d.capabilities,
    service_uuids: d.service_uuids,
    paired: d.paired,
    connected: d.connected,
    protected: d.protected,
    first_seen_at: d.first_seen_at,
    last_seen_at: d.last_seen_at,
    last_changed_at: d.last_changed_at,
    metadata_sources: d.metadata_sources,
    metadata_status: d.metadata_status,
    metadata_errors: d.metadata_errors,
    previous_state: e.previous_state ?? null,
    decision: e.decision,
    decision_reason: e.decision_reason,
    matched_rule: e.matched_rule ?? null,
    would_block: e.would_block,
    policy_source: e.policy_source,
    policy_hash: e.policy_hash ?? null,
    policy_id: e.policy_id ?? null,
    enforcement_stage: e.enforcement_stage,
    remediation_action: e.remediation_action,
    enforcement_status: e.enforcement_status,
    enforcement_detail: e.enforcement_detail ?? null,
    risk_score: e.risk_score,
    risk_band: e.risk_band,
    risk_factors: e.risk_factors,
    alert: e.alert,
  };
}

module.exports = {
  BT_POLICY_TYPES,
  BT_CATEGORIES,
  BT_PROTECTED_CATEGORIES,
  BT_BLOCKABLE_CATEGORIES,
  BT_ACTIONS,
  BT_EVENT_TYPES,
  BT_DECISION_REASONS,
  BT_ENFORCEMENT_STATUSES,
  deviceKeyForAddress,
  normalizeBluetoothRule,
  validateBluetoothConfig,
  validateBluetoothEventItem,
  toBluetoothRow,
};
