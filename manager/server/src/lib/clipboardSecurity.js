// Clipboard security vocabulary and clipboard_config validation (migration
// 0037). Clipboard security is configured only by the monitor_clipboard /
// block_sensitive_clipboard policies -- it does not depend on pii_discovery.
// Every list mirrors the agent (agent/Services/ClipboardSensitiveDetector.cs,
// ClipboardSecurity.cs) and the CHECKs / functions in 0037.

const CLIPBOARD_DETECTORS = [
  'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password', 'connection_string', 'api_key',
  'secret', 'jwt', 'bearer_token', 'private_key', 'otp', 'recovery_codes', 'suspicious_url', 'sensitive_file', 'image',
];

const CLIPBOARD_CATEGORIES = ['credentials', 'secrets', 'financial', 'identity', 'authentication', 'urls', 'files', 'images'];

const CLIPBOARD_HANDLING = ['ignore', 'log', 'block'];
const PASTE_BLOCK_MODES = ['everywhere', 'listed_apps_only'];
const PASTE_ENFORCEMENT = ['keyboard', 'keyboard_and_clipboard'];
const MAX_APPS = 200;
// Executable names only (never window titles or paths): lowercase, ".exe".
const APP_NAME_RE = /^[a-z0-9._+ -]{1,60}\.exe$/;

// "C:\Program Files\Slack\Slack.EXE", "slack" -> "slack.exe"; null when it
// can't be an executable name. Mirrors ClipboardApplications.Normalize.
function normalizeAppName(raw) {
  if (typeof raw !== 'string') return null;
  let name = raw.trim().replace(/\//g, '\\');
  name = name.slice(name.lastIndexOf('\\') + 1).toLowerCase();
  if (!name || name === 'unknown') return null;
  if (!name.endsWith('.exe')) name += '.exe';
  return APP_NAME_RE.test(name) ? name : null;
}

function validateAppList(key, raw) {
  if (raw === undefined || raw === null) return { value: undefined };
  if (!Array.isArray(raw)) return { error: `clipboard_config.${key} must be an array of executable names` };
  if (raw.length > MAX_APPS) return { error: `clipboard_config.${key} must have at most ${MAX_APPS} entries` };
  const seen = new Set();
  for (const entry of raw) {
    const name = normalizeAppName(entry);
    if (!name) {
      return { error: `clipboard_config.${key} contains an invalid executable name: ${String(entry).slice(0, 80)}` };
    }
    seen.add(name);
  }
  return { value: [...seen].sort() };
}

// Validates a clipboard_config payload. Every key optional; absent means
// the default (see migration 0037). Returns { error } or { value } (null /
// {} -> null: nothing to store).
function validateClipboardConfig(rawConfig) {
  if (rawConfig === undefined || rawConfig === null) return { value: null };
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) {
    return { error: 'clipboard_config must be an object' };
  }
  const allowed = new Set([
    'detectors', 'min_confidence', 'min_risk', 'handling', 'paste_block_mode', 'allowed_apps', 'blocked_apps',
    'include_file_names', 'paste_enforcement',
  ]);
  for (const key of Object.keys(rawConfig)) {
    if (!allowed.has(key)) return { error: `clipboard_config.${key} is not a recognized setting` };
  }

  const value = {};
  const { detectors } = rawConfig;
  if (detectors !== undefined && detectors !== null) {
    if (!Array.isArray(detectors)) return { error: 'clipboard_config.detectors must be an array' };
    for (const d of detectors) {
      if (!CLIPBOARD_DETECTORS.includes(d)) return { error: `clipboard_config.detectors contains an invalid value: ${String(d).slice(0, 80)}` };
    }
    value.detectors = [...new Set(detectors)];
  }

  const minConfidence = rawConfig.min_confidence;
  if (minConfidence !== undefined && minConfidence !== null) {
    if (typeof minConfidence !== 'number' || !Number.isFinite(minConfidence) || minConfidence < 0 || minConfidence > 1) {
      return { error: 'clipboard_config.min_confidence must be a number between 0 and 1' };
    }
    value.min_confidence = Math.round(minConfidence * 100) / 100;
  }

  const minRisk = rawConfig.min_risk;
  if (minRisk !== undefined && minRisk !== null) {
    if (!Number.isInteger(minRisk) || minRisk < 0 || minRisk > 100) {
      return { error: 'clipboard_config.min_risk must be an integer between 0 and 100' };
    }
    value.min_risk = minRisk;
  }

  const { handling } = rawConfig;
  if (handling !== undefined && handling !== null) {
    if (typeof handling !== 'object' || Array.isArray(handling)) return { error: 'clipboard_config.handling must be an object' };
    const out = {};
    for (const [category, action] of Object.entries(handling)) {
      if (!CLIPBOARD_CATEGORIES.includes(category)) {
        return { error: `clipboard_config.handling has an unknown category: ${category.slice(0, 80)}` };
      }
      if (!CLIPBOARD_HANDLING.includes(action)) {
        return { error: `clipboard_config.handling.${category} must be one of: ${CLIPBOARD_HANDLING.join(', ')}` };
      }
      out[category] = action;
    }
    if (Object.keys(out).length > 0) value.handling = out;
  }

  for (const [key, list] of [['paste_block_mode', PASTE_BLOCK_MODES], ['paste_enforcement', PASTE_ENFORCEMENT]]) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (!list.includes(v)) return { error: `clipboard_config.${key} must be one of: ${list.join(', ')}` };
    value[key] = v;
  }

  for (const key of ['allowed_apps', 'blocked_apps']) {
    const result = validateAppList(key, rawConfig[key]);
    if (result.error) return result;
    if (result.value !== undefined) value[key] = result.value;
  }

  const includeNames = rawConfig.include_file_names;
  if (includeNames !== undefined && includeNames !== null) {
    if (typeof includeNames !== 'boolean') return { error: 'clipboard_config.include_file_names must be a boolean' };
    value.include_file_names = includeNames;
  }

  if (value.detectors && value.detectors.length === 0) {
    return { error: 'clipboard_config.detectors must enable at least one detector (or be omitted for all)' };
  }

  return { value: Object.keys(value).length === 0 ? null : value };
}

module.exports = {
  CLIPBOARD_DETECTORS,
  CLIPBOARD_CATEGORIES,
  CLIPBOARD_HANDLING,
  PASTE_BLOCK_MODES,
  PASTE_ENFORCEMENT,
  normalizeAppName,
  validateClipboardConfig,
};
