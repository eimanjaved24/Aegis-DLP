// How the console describes an endpoint's platform and what its agent can do
// there. Pure functions (tested in server/test/linuxEndpoints.test.js).

// `platform` is null for agents older than the platform report and for a
// database without migration 0091; those are told apart by the OS text.
export function platformOf(endpoint) {
  if (endpoint?.platform === 'linux' || endpoint?.platform === 'windows') return endpoint.platform;
  const os = (endpoint?.os_version || '').toLowerCase();
  if (os.includes('windows')) return 'windows';
  if (os.includes('linux') || os.includes('ubuntu') || os.includes('debian')) return 'linux';
  return 'unknown';
}

export const PLATFORM_LABELS = { windows: 'Windows', linux: 'Linux', unknown: 'Unknown' };

export const CAPABILITY_LABELS = {
  supported: 'Supported',
  partial: 'Partially supported',
  unsupported: 'Unsupported',
  not_configured: 'Not configured',
  error: 'Error',
};

// Green is for "supported" only.
export const CAPABILITY_CLASSES = {
  supported: 'text-green-700',
  partial: 'text-amber-700',
  unsupported: 'text-slate-500',
  not_configured: 'text-slate-500',
  error: 'text-red-700',
};

const MODULE_LABELS = {
  file_activity: 'File activity', pii_discovery: 'PII discovery', process_monitoring: 'Processes', usb: 'USB devices', bluetooth: 'Bluetooth',
  network: 'Network', user_activity: 'User activity', phishing: 'Phishing', browser_upload: 'Browser uploads', clipboard: 'Clipboard',
  print: 'Printing', screenshot: 'Screenshots', webcam: 'Webcam',
};

export function capabilityRows(endpoint) {
  const caps = endpoint?.capabilities;
  if (!caps || typeof caps !== 'object') return [];
  const known = Object.keys(MODULE_LABELS);
  const rank = (m) => (known.includes(m) ? known.indexOf(m) : known.length);
  return Object.entries(caps)
    .sort(([a], [b]) => rank(a) - rank(b) || a.localeCompare(b))
    .map(([module, c]) => ({
      module,
      label: MODULE_LABELS[module] || module.replace(/_/g, ' '),
      monitoring: CAPABILITY_LABELS[c?.monitoring] ? c.monitoring : 'error',
      enforcement: CAPABILITY_LABELS[c?.enforcement] ? c.enforcement : 'error',
      detail: c?.detail || null,
    }));
}

// Commands the Linux agent carries out; it answers any other with "failed".
const LINUX_COMMANDS = new Set(['refresh_policy', 'force_scan']);
export const commandSupported = (endpoint, type) => platformOf(endpoint) !== 'linux' || LINUX_COMMANDS.has(type);
