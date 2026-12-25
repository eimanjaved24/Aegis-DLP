// Bluetooth device security settings (policies.bluetooth_config, migration
// 0040): form state <-> stored config, conflict / impact summary, and the
// confirmation check for policies that remediate devices. Lists must match
// the manager's lib/bluetoothSecurity.js (server/test/bluetoothConfigForm.test.js).

export const BT_CATEGORY_OPTIONS = [
  { value: 'audio', label: 'Audio', hint: 'headphones, speakers, headsets' },
  { value: 'phone', label: 'Phones', hint: 'telephony / phone profiles' },
  { value: 'file_transfer', label: 'File transfer', hint: 'OBEX object push / file transfer' },
  { value: 'network', label: 'Network', hint: 'Bluetooth PAN / dial-up networking' },
  { value: 'serial', label: 'Serial port', hint: 'Serial Port Profile adapters' },
  { value: 'computer', label: 'Computers' },
  { value: 'imaging', label: 'Imaging', hint: 'printers, scanners, cameras' },
  { value: 'wearable', label: 'Wearables' },
  { value: 'health', label: 'Health devices', hint: 'heart rate, glucose, blood pressure' },
  { value: 'peripheral', label: 'Other peripherals' },
  { value: 'unknown', label: 'Unclassified', hint: 'no class of device or known service' },
  { value: 'keyboard', label: 'Keyboards', protected: true },
  { value: 'mouse', label: 'Mice / pointing devices', protected: true },
  { value: 'input', label: 'Other input (HID, gamepads, pens)', protected: true },
];

export const BT_CATEGORIES = BT_CATEGORY_OPTIONS.map((c) => c.value);
export const BT_PROTECTED_CATEGORIES = BT_CATEGORY_OPTIONS.filter((c) => c.protected).map((c) => c.value);
export const BT_BLOCKABLE_CATEGORIES = BT_CATEGORIES.filter((c) => !BT_PROTECTED_CATEGORIES.includes(c));

export const BT_DEFAULTS = { unknownDeviceAction: 'alert', unapprovedDeviceAction: 'alert', spoofedDeviceAction: 'block', remediation: 'disable_device', alertMinRisk: 50 };

const RULE_RE = /^(?:bt-[0-9a-f]{24}|vendor:(?:sig|usb):[0-9a-f]{4}(?::[0-9a-f]{4})?)$/;
const ADDRESS_RE = /^address=([0-9a-f]{2}([:-]?)(?:[0-9a-f]{2}\2){4}[0-9a-f]{2})$/i;

// What an admin can type: "address=AA:BB:CC:DD:EE:FF" (the manager stores
// only the device key), a "bt-…" device key from Bluetooth Devices, or
// "vendor:sig:004c" / "vendor:usb:045e[:0b13]" (only matches devices that
// report a Device ID). No wildcards. Returns null if invalid.
export function normalizeBluetoothRule(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim();
  const a = ADDRESS_RE.exec(v);
  if (a) {
    const hex = a[1].replace(/[:-]/g, '').toUpperCase();
    return /^0{12}$/.test(hex) ? null : `address=${hex.match(/../g).join(':')}`;
  }
  const lower = v.toLowerCase();
  return RULE_RE.test(lower) ? lower : null;
}

export function describeBluetoothRule(rule) {
  if (rule.startsWith('address=')) return 'one device by address (stored as its device key when saved)';
  if (rule.startsWith('bt-')) return 'one device by its device key (stable while its address stays the same)';
  const [, src, vid, pid] = rule.split(':');
  return `${src === 'sig' ? 'Bluetooth SIG' : 'USB-IF'} vendor ${vid}${pid ? `, product ${pid}` : ''} (only devices that report a Device ID)`;
}

export function bluetoothFormState(config) {
  const c = config || {};
  return {
    allowedDevices: c.allowed_devices || [],
    blockedDevices: c.blocked_devices || [],
    allowedCategories: c.allowed_categories || [],
    blockedCategories: c.blocked_categories || [],
    unknownDeviceAction: c.unknown_device_action || BT_DEFAULTS.unknownDeviceAction,
    requireApproval: c.require_approval ?? false,
    unapprovedDeviceAction: c.unapproved_device_action || BT_DEFAULTS.unapprovedDeviceAction,
    spoofedDeviceAction: c.spoofed_device_action || BT_DEFAULTS.spoofedDeviceAction,
    remediation: c.remediation || BT_DEFAULTS.remediation,
    alertMinRisk: String(c.alert_min_risk ?? BT_DEFAULTS.alertMinRisk),
    applyToPaired: c.apply_to_paired_devices ?? true,
  };
}

// Form state -> { config } (null when everything is at its default) or { error }.
export function buildBluetoothConfig(state, type) {
  for (const [key, label] of [['allowedDevices', 'allowed devices'], ['blockedDevices', 'blocked devices']]) {
    if (state[key].length > 500) return { error: `At most 500 ${label}.` };
    const bad = state[key].find((r) => normalizeBluetoothRule(r) !== r);
    if (bad) return { error: `"${bad}" is not a valid device rule.` };
  }
  const conflicts = bluetoothConflicts(state);
  if (conflicts.length > 0) return { error: conflicts[0] };
  const risk = String(state.alertMinRisk).trim() === '' ? BT_DEFAULTS.alertMinRisk : Number(state.alertMinRisk);
  if (!Number.isInteger(risk) || risk < 0 || risk > 100) return { error: 'The alert risk threshold must be a whole number between 0 and 100.' };
  const config = {};
  if (state.allowedDevices.length > 0) config.allowed_devices = [...state.allowedDevices];
  if (state.blockedDevices.length > 0) config.blocked_devices = [...state.blockedDevices];
  if (state.allowedCategories.length > 0) config.allowed_categories = BT_CATEGORIES.filter((c) => state.allowedCategories.includes(c));
  if (state.blockedCategories.length > 0) config.blocked_categories = BT_BLOCKABLE_CATEGORIES.filter((c) => state.blockedCategories.includes(c));
  if (state.unknownDeviceAction !== BT_DEFAULTS.unknownDeviceAction) config.unknown_device_action = state.unknownDeviceAction;
  if (state.requireApproval) config.require_approval = true;
  if (state.unapprovedDeviceAction !== BT_DEFAULTS.unapprovedDeviceAction) config.unapproved_device_action = state.unapprovedDeviceAction;
  if ((state.spoofedDeviceAction || BT_DEFAULTS.spoofedDeviceAction) !== BT_DEFAULTS.spoofedDeviceAction) config.spoofed_device_action = state.spoofedDeviceAction;
  if (type === 'block_bluetooth_devices' && state.remediation !== BT_DEFAULTS.remediation) config.remediation = state.remediation;
  if (risk !== BT_DEFAULTS.alertMinRisk) config.alert_min_risk = risk;
  if (!state.applyToPaired) config.apply_to_paired_devices = false;
  return { config: Object.keys(config).length === 0 ? null : config };
}

// Settings that can't be saved together.
export function bluetoothConflicts(state) {
  const out = [];
  const both = state.allowedDevices.find((r) => state.blockedDevices.includes(r));
  if (both) out.push(`${both} is in both the allowed and the blocked devices.`);
  const cat = state.allowedCategories.find((c) => state.blockedCategories.includes(c));
  if (cat) out.push(`The ${cat.replace('_', ' ')} category is both allowed and blocked.`);
  const prot = state.blockedCategories.find((c) => BT_PROTECTED_CATEGORIES.includes(c));
  if (prot) out.push(`${prot} cannot be blocked (input devices are protected).`);
  return out;
}

// What a blocking policy will act on -- shown live and confirmed on save.
export function bluetoothImpactWarnings(state, type) {
  if (type !== 'block_bluetooth_devices') return [];
  const w = [];
  const how = state.remediation === 'remove_pairing'
    ? 'their pairing is removed after it is made (users must pair again once allowed)'
    : 'their device is disabled after it pairs (re-enabled automatically if the policy later allows it)';
  if (state.blockedCategories.length > 0) w.push(`every paired ${state.blockedCategories.map((c) => c.replace('_', ' ')).join(', ')} device is remediated: ${how}`);
  if (state.requireApproval && state.unapprovedDeviceAction === 'block') {
    w.push(`every device not on the approved list is remediated${state.allowedDevices.length + state.allowedCategories.length === 0 ? ' -- and nothing is approved yet' : ''}`);
  }
  if (state.unknownDeviceAction === 'block') w.push('devices that cannot be classified are blocked (they are only remediated if their address is known)');
  if ((state.spoofedDeviceAction || BT_DEFAULTS.spoofedDeviceAction) === 'block') {
    w.push('a device that claims to be a keyboard, mouse or other input device but also offers file transfer, serial or networking is treated as spoofed and remediated');
  }
  const vendors = state.blockedDevices.filter((r) => r.startsWith('vendor:'));
  if (vendors.length > 0) w.push(`every product of ${vendors.join(', ')} is remediated`);
  if (w.length > 0 || state.blockedDevices.length > 0) {
    w.push('this happens after pairing (Windows does not let the agent stop a pairing before it completes); genuine keyboards, mice and other input devices are never remediated');
  }
  return w;
}
