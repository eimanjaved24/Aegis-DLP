// Print security settings (policies.print_config, migration 0038): form
// state <-> stored config, and the "broad blocking" check the form confirms
// before saving. Lists must match the manager's lib/printSecurity.js
// (checked by server/test/printConfigForm.test.js).

export const PRINT_DETECTOR_GROUPS = [
  {
    category: 'financial',
    label: 'Financial',
    detectors: [
      { value: 'card_number', label: 'Payment card numbers', hint: 'Luhn-verified; published test numbers ignored' },
      { value: 'iban', label: 'IBAN', hint: 'mod-97 verified' },
      { value: 'bank_account', label: 'Bank account numbers', hint: 'only after an account label' },
    ],
  },
  {
    category: 'identity',
    label: 'Identity',
    detectors: [{ value: 'national_id', label: 'National identity numbers (CNIC)' }],
  },
  {
    category: 'contact',
    label: 'Contact details',
    detectors: [
      { value: 'email', label: 'Email addresses', hint: 'low risk on their own' },
      { value: 'phone', label: 'Phone numbers', hint: 'low risk on their own' },
    ],
  },
  {
    category: 'credentials',
    label: 'Credentials',
    detectors: [
      { value: 'password', label: 'Passwords', hint: 'password: / pwd= with a literal value' },
      { value: 'connection_string', label: 'Connection strings with passwords' },
    ],
  },
  {
    category: 'secrets',
    label: 'Secrets and keys',
    detectors: [
      { value: 'api_key', label: 'API keys' },
      { value: 'secret', label: 'Secret / token assignments' },
      { value: 'jwt', label: 'JSON web tokens' },
      { value: 'bearer_token', label: 'Bearer tokens' },
      { value: 'private_key', label: 'Private keys' },
    ],
  },
];

export const ALL_PRINT_DETECTORS = PRINT_DETECTOR_GROUPS.flatMap((g) => g.detectors.map((d) => d.value));

export const PRINT_DESTINATIONS = [
  { value: 'local_physical', label: 'Local printer (USB / parallel)' },
  { value: 'network', label: 'Network or shared printer' },
  { value: 'file', label: 'Print to file' },
  { value: 'pdf_virtual', label: 'PDF printer' },
  { value: 'xps_virtual', label: 'XPS writer' },
  { value: 'other_virtual', label: 'Other virtual (OneNote, fax, ...)' },
  { value: 'unknown', label: 'Unknown destination' },
];

export const PRINT_DEFAULTS = {
  minConfidence: 0.6,
  blockMinRisk: 50,
  alertMinRisk: 25,
  sensitiveAction: 'block',
  suspiciousAction: 'allow',
  unclassifiedAction: 'allow',
  defaultAction: 'allow',
  maxInspectMb: 50,
  inspectTimeoutSeconds: 30,
};

const LIST_KEYS = [
  ['allowedPrinters', 'allowed_printers'],
  ['blockedPrinters', 'blocked_printers'],
  ['allowedUsers', 'allowed_users'],
  ['blockedUsers', 'blocked_users'],
  ['allowedApps', 'allowed_apps'],
  ['blockedApps', 'blocked_apps'],
];

// Printer names / patterns: any printable text up to 260 characters.
export function normalizePrinterPattern(raw) {
  const v = typeof raw === 'string' ? raw.trim() : '';
  // eslint-disable-next-line no-control-regex
  return v && v.length <= 260 && !/[\u0000-\u001f\u007f]/.test(v) ? v : null;
}

// "CORP\alice", "alice", "temp_*".
export function normalizeUserPattern(raw) {
  const v = typeof raw === 'string' ? raw.trim() : '';
  return v && v.length <= 104 && /^[A-Za-z0-9._$@*\\ -]+$/.test(v) ? v : null;
}

// "C:\...\WINWORD.EXE", "winword", "chrome*" -> "winword.exe", "chrome*.exe".
export function normalizeAppPattern(raw) {
  if (typeof raw !== 'string') return null;
  let name = raw.trim().replace(/\//g, '\\');
  name = name.slice(name.lastIndexOf('\\') + 1).toLowerCase();
  if (!name || name === 'unknown') return null;
  if (!name.endsWith('.exe')) name += '.exe';
  return /^[a-z0-9._+ *-]{1,60}\.exe$/.test(name) ? name : null;
}

export const NORMALIZERS = {
  allowedPrinters: normalizePrinterPattern,
  blockedPrinters: normalizePrinterPattern,
  allowedUsers: normalizeUserPattern,
  blockedUsers: normalizeUserPattern,
  allowedApps: normalizeAppPattern,
  blockedApps: normalizeAppPattern,
};

// Stored config (or null) -> form state. inspectContent null = "the
// default for the policy type" (the agent inspects by default only for
// block_sensitive_printing); see effectiveInspect.
export function printFormState(config) {
  const c = config || {};
  const state = {
    inspectContent: typeof c.inspect_content === 'boolean' ? c.inspect_content : null,
    detectors: Array.isArray(c.detectors) && c.detectors.length > 0 ? c.detectors : [...ALL_PRINT_DETECTORS],
    minConfidence: String(c.min_confidence ?? PRINT_DEFAULTS.minConfidence),
    blockMinRisk: String(c.block_min_risk ?? PRINT_DEFAULTS.blockMinRisk),
    alertMinRisk: String(c.alert_min_risk ?? PRINT_DEFAULTS.alertMinRisk),
    sensitiveAction: c.sensitive_action || PRINT_DEFAULTS.sensitiveAction,
    suspiciousAction: c.suspicious_action || PRINT_DEFAULTS.suspiciousAction,
    unclassifiedAction: c.unclassified_action || PRINT_DEFAULTS.unclassifiedAction,
    defaultAction: c.default_action || PRINT_DEFAULTS.defaultAction,
    allowRulesOverrideSensitive: c.allow_rules_override_sensitive ?? false,
    allowedDestinations: c.allowed_destinations || [],
    blockedDestinations: c.blocked_destinations || [],
    holdJobs: c.hold_jobs_for_inspection ?? true,
    maxInspectMb: String(c.max_inspect_mb ?? PRINT_DEFAULTS.maxInspectMb),
    inspectTimeoutSeconds: String(c.inspect_timeout_seconds ?? PRINT_DEFAULTS.inspectTimeoutSeconds),
  };
  for (const [key, stored] of LIST_KEYS) state[key] = c[stored] || [];
  return state;
}

function intIn(raw, fallback, min, max) {
  const v = String(raw).trim() === '' ? fallback : Number(raw);
  return Number.isInteger(v) && v >= min && v <= max ? v : null;
}

export function effectiveInspect(state, inspectDefault) {
  return state.inspectContent ?? inspectDefault;
}

// Form state -> { config } (null when everything is at its default) or { error }.
// inspectDefault: true for block_sensitive_printing.
export function buildPrintConfig(state, inspectDefault = false) {
  const detectors = ALL_PRINT_DETECTORS.filter((d) => state.detectors.includes(d));
  if (effectiveInspect(state, inspectDefault) && detectors.length === 0) return { error: 'Enable at least one print detector, or turn content inspection off.' };
  const minConfidence = String(state.minConfidence).trim() === '' ? PRINT_DEFAULTS.minConfidence : Number(state.minConfidence);
  if (!Number.isFinite(minConfidence) || minConfidence < 0 || minConfidence > 1) return { error: 'Print minimum confidence must be between 0 and 1.' };
  const blockMinRisk = intIn(state.blockMinRisk, PRINT_DEFAULTS.blockMinRisk, 0, 100);
  const alertMinRisk = intIn(state.alertMinRisk, PRINT_DEFAULTS.alertMinRisk, 0, 100);
  if (blockMinRisk === null || alertMinRisk === null) return { error: 'Print risk thresholds must be whole numbers between 0 and 100.' };
  if (alertMinRisk > blockMinRisk) return { error: 'The "suspicious" risk threshold must not be above the "sensitive" threshold.' };
  const maxInspectMb = intIn(state.maxInspectMb, PRINT_DEFAULTS.maxInspectMb, 1, 200);
  if (maxInspectMb === null) return { error: 'Maximum inspected spool size must be 1-200 MB.' };
  const timeout = intIn(state.inspectTimeoutSeconds, PRINT_DEFAULTS.inspectTimeoutSeconds, 5, 120);
  if (timeout === null) return { error: 'Inspection timeout must be 5-120 seconds.' };
  for (const [key] of LIST_KEYS) {
    const list = state[key];
    if (list.length > 200) return { error: 'Each print rule list holds at most 200 entries.' };
    const bad = list.find((v) => NORMALIZERS[key](v) !== v);
    if (bad) return { error: `"${bad}" is not a valid entry for that list.` };
  }

  const config = {};
  if (state.inspectContent !== null && state.inspectContent !== inspectDefault) config.inspect_content = state.inspectContent;
  if (detectors.length !== ALL_PRINT_DETECTORS.length) config.detectors = detectors;
  if (minConfidence !== PRINT_DEFAULTS.minConfidence) config.min_confidence = minConfidence;
  if (blockMinRisk !== PRINT_DEFAULTS.blockMinRisk) config.block_min_risk = blockMinRisk;
  if (alertMinRisk !== PRINT_DEFAULTS.alertMinRisk) config.alert_min_risk = alertMinRisk;
  for (const [key, stored] of [['sensitiveAction', 'sensitive_action'], ['suspiciousAction', 'suspicious_action'],
    ['unclassifiedAction', 'unclassified_action'], ['defaultAction', 'default_action']]) {
    if (state[key] !== PRINT_DEFAULTS[key]) config[stored] = state[key];
  }
  if (state.allowRulesOverrideSensitive) config.allow_rules_override_sensitive = true;
  for (const [key, stored] of LIST_KEYS) if (state[key].length > 0) config[stored] = [...state[key]];
  if (state.allowedDestinations.length > 0) config.allowed_destinations = [...state.allowedDestinations];
  if (state.blockedDestinations.length > 0) config.blocked_destinations = [...state.blockedDestinations];
  if (!state.holdJobs) config.hold_jobs_for_inspection = false;
  if (maxInspectMb !== PRINT_DEFAULTS.maxInspectMb) config.max_inspect_mb = maxInspectMb;
  if (timeout !== PRINT_DEFAULTS.inspectTimeoutSeconds) config.inspect_timeout_seconds = timeout;
  return { config: Object.keys(config).length === 0 ? null : config };
}

// Settings that block far more than sensitive content -- the form asks for
// confirmation before saving a blocking policy with any of them.
export function broadBlockingWarnings(state) {
  const warnings = [];
  if (state.defaultAction === 'block') warnings.push('every job without an allow rule is blocked (default action: block)');
  if (state.unclassifiedAction === 'block') warnings.push('every job whose content cannot be inspected is blocked (common: PCL/PostScript drivers, image-only pages)');
  if (state.suspiciousAction === 'block') warnings.push('jobs with low-to-medium risk findings are blocked');
  if (state.blockedPrinters.some((p) => p.trim() === '*')) warnings.push('"*" in blocked printers blocks every printer');
  if (state.blockedUsers.some((u) => u.trim() === '*')) warnings.push('"*" in blocked users blocks every user');
  const physical = ['local_physical', 'network'].filter((d) => state.blockedDestinations.includes(d));
  if (physical.length > 0) warnings.push(`all ${physical.map((d) => d.replace('_', ' ')).join(' and ')} printers are blocked`);
  return warnings;
}
