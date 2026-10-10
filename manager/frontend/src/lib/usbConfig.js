// USB device security settings (policies.usb_config, migration 0039): form
// state <-> stored config and the confirmation check for policies that can
// disable devices. Lists must match the manager's lib/usbSecurity.js
// (checked by server/test/usbConfigForm.test.js).

export const USB_CLASS_OPTIONS = [
  { value: 'mass_storage', label: 'Mass storage', hint: 'flash drives, external disks, card readers (USBSTOR and UASP)' },
  { value: 'communication', label: 'Communication (CDC)', hint: 'modems, some phones in tethering mode, serial adapters' },
  { value: 'image', label: 'Image (PTP)', hint: 'cameras; many phones expose photos/MTP this way' },
  { value: 'audio', label: 'Audio', hint: 'headsets, microphones' },
  { value: 'video', label: 'Video', hint: 'webcams' },
  { value: 'printer', label: 'Printer' },
  { value: 'smart_card', label: 'Smart card readers' },
  { value: 'vendor_specific', label: 'Vendor-specific', hint: 'devices with their own driver (some phones, dongles)' },
  { value: 'other', label: 'Other classes' },
  { value: 'unknown', label: 'No class recorded' },
  { value: 'hid', label: 'HID (keyboards, mice)', protected: true },
  { value: 'hub', label: 'Hubs', protected: true },
  { value: 'wireless_controller', label: 'Bluetooth radios', protected: true },
];

export const USB_CLASSES = USB_CLASS_OPTIONS.map((c) => c.value);
export const USB_PROTECTED_CLASSES = USB_CLASS_OPTIONS.filter((c) => c.protected).map((c) => c.value);
export const USB_BLOCKABLE_CLASSES = USB_CLASSES.filter((c) => !USB_PROTECTED_CLASSES.includes(c));

export const UNKNOWN_DEVICE_ACTIONS = [
  { value: 'alert', label: 'Allow and raise an alert (default)' },
  { value: 'allow', label: 'Allow (log only)' },
  { value: 'block', label: 'Block' },
];

const RULE_RE = /^(?:[0-9a-f]{4}(?::[0-9a-f]{4}(?::sn-[0-9a-f]{32})?)?|dev-[0-9a-f]{24})$/;
const SERIAL_INPUT_RE = /^([0-9a-f]{4}):([0-9a-f]{4}):serial=(.+)$/i;

// What an admin can type: "0781" (vendor), "0781:5581" (vendor:product),
// "0781:5581:serial=<serial>" (the manager stores only a hash of the
// serial), or a device key "dev-…" copied from USB Devices. Wildcards are
// not supported: a vendor rule is the widest rule. Returns null if invalid.
export function normalizeUsbRule(raw) {
  if (typeof raw !== 'string') return null;
  const v = raw.trim();
  const serial = SERIAL_INPUT_RE.exec(v);
  if (serial) {
    const value = serial[3].trim();
    // eslint-disable-next-line no-control-regex
    if (!value || value.length > 126 || /[\u0000-\u001f\u007f]/.test(value)) return null;
    return `${serial[1].toLowerCase()}:${serial[2].toLowerCase()}:serial=${value}`;
  }
  const lower = v.toLowerCase();
  return RULE_RE.test(lower) ? lower : null;
}

// A rule as the console shows it.
export function describeUsbRule(rule) {
  if (rule.startsWith('dev-')) return `device ${rule}`;
  const [vid, pid, third] = rule.split(':');
  if (!pid) return `vendor ${vid} (every product)`;
  if (!third) return `${vid}:${pid} (every unit)`;
  return third.startsWith('serial=') ? `${vid}:${pid}, serial (hashed when saved)` : `${vid}:${pid}, one serial`;
}

export function usbFormState(config) {
  const c = config || {};
  return {
    allowedDevices: c.allowed_devices || [],
    blockedDevices: c.blocked_devices || [],
    allowedClasses: c.allowed_classes || [],
    blockedClasses: c.blocked_classes || [],
    unknownDeviceAction: c.unknown_device_action || 'alert',
    applyToConnected: c.apply_to_connected_devices ?? true,
  };
}

// Form state -> { config } (null when everything is at its default) or { error }.
export function buildUsbConfig(state) {
  for (const [key, label] of [['allowedDevices', 'allowed devices'], ['blockedDevices', 'blocked devices']]) {
    if (state[key].length > 500) return { error: `At most 500 ${label}.` };
    const bad = state[key].find((r) => normalizeUsbRule(r) !== r);
    if (bad) return { error: `"${bad}" is not a valid device rule.` };
  }
  const both = state.allowedDevices.find((r) => state.blockedDevices.includes(r));
  if (both) return { error: `${both} is in both the allowed and the blocked devices.` };
  const protectedBlocked = state.blockedClasses.find((c) => USB_PROTECTED_CLASSES.includes(c));
  if (protectedBlocked) return { error: `${protectedBlocked} cannot be blocked (protected).` };
  const config = {};
  if (state.allowedDevices.length > 0) config.allowed_devices = [...state.allowedDevices];
  if (state.blockedDevices.length > 0) config.blocked_devices = [...state.blockedDevices];
  if (state.allowedClasses.length > 0) config.allowed_classes = USB_CLASSES.filter((c) => state.allowedClasses.includes(c));
  if (state.blockedClasses.length > 0) config.blocked_classes = USB_BLOCKABLE_CLASSES.filter((c) => state.blockedClasses.includes(c));
  if (state.unknownDeviceAction !== 'alert') config.unknown_device_action = state.unknownDeviceAction;
  if (!state.applyToConnected) config.apply_to_connected_devices = false;
  return { config: Object.keys(config).length === 0 ? null : config };
}

// What a blocking policy will disable -- confirmed before saving.
export function usbBlockingWarnings(state) {
  const w = [];
  if (state.blockedClasses.includes('mass_storage')) w.push('every USB storage device except the allowed devices is disabled (USBSTOR and UASP)');
  for (const c of ['communication', 'image', 'vendor_specific', 'other', 'unknown']) {
    if (state.blockedClasses.includes(c)) w.push(`every ${c.replace('_', ' ')} interface is disabled -- this can include phones (tethering, file transfer)`);
  }
  if (state.unknownDeviceAction === 'block') w.push('devices without a vendor/product id or class are disabled');
  const vendors = state.blockedDevices.filter((r) => /^[0-9a-f]{4}$/.test(r));
  if (vendors.length > 0) w.push(`every product of vendor(s) ${vendors.join(', ')} is disabled`);
  if (state.blockedDevices.length > 0 || w.length > 0) {
    w.push('a matching device that is already connected is disabled immediately; open files and running copies on it are interrupted');
  }
  return w;
}
