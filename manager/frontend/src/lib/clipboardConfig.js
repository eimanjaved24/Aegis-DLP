// Clipboard security settings (policies.clipboard_config, migration 0037):
// form state <-> stored config. Clipboard security is configured only here,
// on the monitor_clipboard / block_sensitive_clipboard policies; it does not
// depend on the PII discovery policy. Lists must match the manager's
// lib/clipboardSecurity.js (checked by server/test/clipboardSecurity.test.js).

export const CLIPBOARD_DETECTOR_GROUPS = [
  {
    category: 'credentials',
    label: 'Credentials',
    detectors: [
      { value: 'password', label: 'Password assignments', hint: 'password: / pwd= with a literal value, not code' },
      { value: 'connection_string', label: 'Connection strings with passwords' },
    ],
  },
  {
    category: 'secrets',
    label: 'Secrets and tokens',
    detectors: [
      { value: 'api_key', label: 'API keys', hint: 'AWS, GitHub, GitLab, Slack, Stripe, Google, ...' },
      { value: 'secret', label: 'Secret / token assignments', hint: 'high-entropy values only' },
      { value: 'jwt', label: 'JSON web tokens' },
      { value: 'bearer_token', label: 'Bearer tokens' },
      { value: 'private_key', label: 'Private keys', hint: 'PEM / OpenSSH key blocks' },
    ],
  },
  {
    category: 'financial',
    label: 'Financial',
    detectors: [
      { value: 'card_number', label: 'Card numbers', hint: 'Luhn-verified; published test numbers ignored' },
      { value: 'iban', label: 'IBAN', hint: 'mod-97 verified' },
      { value: 'bank_account', label: 'Bank account numbers', hint: 'only after an account label' },
    ],
  },
  {
    category: 'identity',
    label: 'Identity',
    detectors: [
      { value: 'national_id', label: 'CNIC (national ID)' },
      { value: 'phone', label: 'Phone numbers' },
      { value: 'email', label: 'Email addresses' },
    ],
  },
  {
    category: 'authentication',
    label: 'Authentication codes',
    detectors: [
      { value: 'otp', label: 'One-time / verification codes', hint: 'only after an OTP label' },
      { value: 'recovery_codes', label: 'Recovery / backup code lists' },
    ],
  },
  {
    category: 'urls',
    label: 'Suspicious URLs',
    detectors: [{ value: 'suspicious_url', label: 'Phishing / malicious links', hint: 'blocklists, look-alike domains, URL classifier' }],
  },
  {
    category: 'files',
    label: 'Copied files',
    detectors: [{ value: 'sensitive_file', label: 'Key, credential and database files', hint: 'by file name only; never opened' }],
  },
  {
    category: 'images',
    label: 'Images',
    detectors: [{ value: 'image', label: 'Copied images', hint: 'size and format only; never read (no OCR)' }],
  },
];

export const ALL_CLIPBOARD_DETECTORS = CLIPBOARD_DETECTOR_GROUPS.flatMap((g) => g.detectors.map((d) => d.value));

export const DEFAULT_HANDLING = {
  credentials: 'block',
  secrets: 'block',
  financial: 'block',
  authentication: 'block',
  identity: 'log',
  urls: 'log',
  files: 'log',
  images: 'ignore',
};

export const DEFAULT_MIN_CONFIDENCE = 0.5;

// "C:\Program Files\Slack\slack.exe", "Slack" -> "slack.exe"; null if it
// can't be an executable name (window titles, paths with odd characters).
export function normalizeAppName(raw) {
  if (typeof raw !== 'string') return null;
  let name = raw.trim().replace(/\//g, '\\');
  name = name.slice(name.lastIndexOf('\\') + 1).toLowerCase();
  if (!name || name === 'unknown') return null;
  if (!name.endsWith('.exe')) name += '.exe';
  return /^[a-z0-9._+ -]{1,60}\.exe$/.test(name) ? name : null;
}

// Stored config (or null) -> form state.
export function clipboardFormState(config) {
  const c = config || {};
  return {
    detectors: Array.isArray(c.detectors) && c.detectors.length > 0 ? c.detectors : [...ALL_CLIPBOARD_DETECTORS],
    minConfidence: String(c.min_confidence ?? DEFAULT_MIN_CONFIDENCE),
    minRisk: String(c.min_risk ?? 0),
    handling: { ...DEFAULT_HANDLING, ...(c.handling || {}) },
    pasteBlockMode: c.paste_block_mode || 'everywhere',
    allowedApps: c.allowed_apps || [],
    blockedApps: c.blocked_apps || [],
    includeFileNames: c.include_file_names ?? false,
    pasteEnforcement: c.paste_enforcement || 'keyboard_and_clipboard',
  };
}

// Form state -> { config } (null when everything is at its default) or { error }.
export function buildClipboardConfig(state) {
  const enabledDetectors = ALL_CLIPBOARD_DETECTORS.filter((d) => state.detectors.includes(d));
  const activeCategories = CLIPBOARD_DETECTOR_GROUPS.filter((g) => state.handling[g.category] !== 'ignore');
  const activeDetectors = activeCategories.flatMap((g) => g.detectors.map((d) => d.value)).filter((d) => enabledDetectors.includes(d));
  if (activeDetectors.length === 0) {
    return { error: 'Enable at least one clipboard detector in a category that is not set to Ignore.' };
  }

  const minConfidence = state.minConfidence.trim() === '' ? DEFAULT_MIN_CONFIDENCE : Number(state.minConfidence);
  if (!Number.isFinite(minConfidence) || minConfidence < 0 || minConfidence > 1) {
    return { error: 'Clipboard minimum confidence must be a number between 0 and 1.' };
  }
  const minRisk = state.minRisk.trim() === '' ? 0 : Number(state.minRisk);
  if (!Number.isInteger(minRisk) || minRisk < 0 || minRisk > 100) {
    return { error: 'Clipboard minimum risk must be a whole number between 0 and 100.' };
  }
  for (const [key, list] of [['allowed', state.allowedApps], ['blocked', state.blockedApps]]) {
    if (list.length > 200) return { error: `At most 200 ${key} applications.` };
    const bad = list.find((a) => normalizeAppName(a) !== a);
    if (bad) return { error: `"${bad}" is not an executable name (e.g. chrome.exe).` };
  }

  const config = {};
  if (enabledDetectors.length !== ALL_CLIPBOARD_DETECTORS.length) config.detectors = enabledDetectors;
  if (minConfidence !== DEFAULT_MIN_CONFIDENCE) config.min_confidence = minConfidence;
  if (minRisk !== 0) config.min_risk = minRisk;
  const handling = {};
  for (const [category, action] of Object.entries(state.handling)) {
    if (DEFAULT_HANDLING[category] !== action) handling[category] = action;
  }
  if (Object.keys(handling).length > 0) config.handling = handling;
  if (state.pasteBlockMode !== 'everywhere') config.paste_block_mode = state.pasteBlockMode;
  if (state.allowedApps.length > 0) config.allowed_apps = [...state.allowedApps].sort();
  if (state.blockedApps.length > 0) config.blocked_apps = [...state.blockedApps].sort();
  if (state.includeFileNames) config.include_file_names = true;
  if (state.pasteEnforcement !== 'keyboard_and_clipboard') config.paste_enforcement = state.pasteEnforcement;
  return { config: Object.keys(config).length === 0 ? null : config };
}
