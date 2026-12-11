// Screenshot security settings (policies.screenshot_config, migration 0056):
// form state <-> stored config, impact notices, and the activity page's
// labels and query. Defaults and limits must match the manager's
// lib/screenshotSecurity.js and the agent's ScreenshotSettings
// (server/test/screenshotConfigForm.test.js).
//
// Detection is the default. Enforcement exists only on block_screenshots and
// only where configured: suppressing listed shortcuts (best effort, never
// "confirmed") and clearing a screenshot from the clipboard (confirmed only
// when the agent saw it go). Applications are never terminated.

export const SS_SHORTCUT_OPTIONS = [
  { value: 'print_screen', label: 'PrtScn' },
  { value: 'alt_print_screen', label: 'Alt+PrtScn (active window)' },
  { value: 'win_print_screen', label: 'Win+PrtScn (saves a file)' },
  { value: 'win_shift_s', label: 'Win+Shift+S (Snipping Tool overlay)' },
  { value: 'game_bar_print_screen', label: 'Win+Alt+PrtScn (Game Bar)' },
];
export const SS_SHORTCUTS = SS_SHORTCUT_OPTIONS.map((o) => o.value);

export const SS_APP_OPTIONS = [
  { value: 'snipping_tool', label: 'Snipping Tool' },
  { value: 'screen_clipping_host', label: 'Screen Clipping host' },
  { value: 'sharex', label: 'ShareX' },
  { value: 'greenshot', label: 'Greenshot' },
  { value: 'lightshot', label: 'Lightshot' },
  { value: 'snagit', label: 'Snagit' },
  { value: 'picpick', label: 'PicPick' },
  { value: 'flameshot', label: 'Flameshot' },
];
export const SS_APP_KEYS = SS_APP_OPTIONS.map((o) => o.value);

export const SS_DEFAULT_KEYWORDS = ['confidential', 'strictly confidential', 'internal use only', 'restricted', 'do not distribute'];

export const SS_DEFAULTS = {
  correlationWindowSeconds: 5,
  alertMinConfidence: 'medium',
};

const MAX_RULES = 200;

// Same normalization as the manager / agent. Returns the rule or null.
export function normalizeScreenshotRule(raw) {
  if (typeof raw !== 'string') return null;
  const i = raw.indexOf(':');
  if (i <= 0) return null;
  const kind = raw.slice(0, i).trim().toLowerCase();
  const value = raw.slice(i + 1).trim();
  // eslint-disable-next-line no-control-regex
  if (value.length === 0 || value.length > 128 || /[\u0000-\u001f\u007f]/.test(value)) return null;
  switch (kind) {
    case 'app': return SS_APP_KEYS.includes(value.toLowerCase()) ? `app:${value.toLowerCase()}` : null;
    case 'sha256': return /^[0-9a-f]{64}$/.test(value.toLowerCase()) ? `sha256:${value.toLowerCase()}` : null;
    case 'signer': return `signer:${value}`;
    case 'file': return /[\\/:*?"<>|]/.test(value) ? null : `file:${value.toLowerCase()}`;
    default: return null;
  }
}

export const RULE_HINT = 'Use app:<snipping_tool|sharex|...>, sha256:<64 hex>, signer:<certificate subject> or file:<original file name>.';

export function screenshotFormState(config) {
  const c = config || {};
  return {
    detectShortcuts: Array.isArray(c.detect_shortcuts) ? [...c.detect_shortcuts] : [...SS_SHORTCUTS],
    blockShortcuts: Array.isArray(c.block_shortcuts) ? [...c.block_shortcuts] : [],
    monitorApplications: c.monitor_applications ?? true,
    allowedApplications: Array.isArray(c.allowed_applications) ? [...c.allowed_applications] : [],
    blockedApplications: Array.isArray(c.blocked_applications) ? [...c.blocked_applications] : [],
    clipboardImageDetection: c.clipboard_image_detection ?? true,
    clipboardImageAction: c.clipboard_image_action === 'clear' ? 'clear' : 'log',
    correlationWindowSeconds: String(c.correlation_window_seconds ?? SS_DEFAULTS.correlationWindowSeconds),
    sensitiveScreenDetection: c.sensitive_screen_detection ?? false,
    confidentialKeywords: Array.isArray(c.confidential_keywords) ? [...c.confidential_keywords] : [...SS_DEFAULT_KEYWORDS],
    alertsEnabled: c.alerts_enabled ?? true,
    alertMinConfidence: c.alert_min_confidence ?? SS_DEFAULTS.alertMinConfidence,
    alertOnApplicationLaunch: c.alert_on_application_launch ?? false,
    alertOnShortcut: c.alert_on_shortcut ?? false,
    excludedUsers: Array.isArray(c.excluded_users) ? [...c.excluded_users] : [],
  };
}

const sameSet = (a, b) => a.length === b.length && a.every((x) => b.includes(x));

// Returns { config } (null when everything is at its default) or { error }.
// On monitor_screenshots the enforcement settings are not saved at all.
export function buildScreenshotConfig(state, type) {
  const isBlock = type === 'block_screenshots';
  const config = {};

  const detect = SS_SHORTCUTS.filter((s) => state.detectShortcuts.includes(s));
  if (!sameSet(detect, SS_SHORTCUTS)) config.detect_shortcuts = detect;
  if (isBlock) {
    const block = SS_SHORTCUTS.filter((s) => state.blockShortcuts.includes(s));
    const undetected = block.find((s) => !detect.includes(s));
    if (undetected) return { error: `A shortcut can only be suppressed if it is detected: turn on detection for ${undetected.replaceAll('_', ' ')}.` };
    if (block.length > 0) config.block_shortcuts = block;
    if (state.clipboardImageAction === 'clear') config.clipboard_image_action = 'clear';
  }

  for (const [key, list] of [['allowed_applications', state.allowedApplications], ['blocked_applications', state.blockedApplications]]) {
    if (list.length > MAX_RULES) return { error: `At most ${MAX_RULES} application rules per list.` };
    const out = [];
    for (const raw of list) {
      const rule = normalizeScreenshotRule(raw);
      if (!rule) return { error: `"${raw}" is not a valid application rule. ${RULE_HINT}` };
      if (!out.some((r) => r.toLowerCase() === rule.toLowerCase())) out.push(rule);
    }
    if (out.length > 0) config[key] = out;
  }
  const both = (config.allowed_applications || []).find((r) => (config.blocked_applications || []).some((b) => b.toLowerCase() === r.toLowerCase()));
  if (both) return { error: `${both} is both allowed and blocked.` };

  for (const [key, value, dflt] of [
    ['monitor_applications', state.monitorApplications, true],
    ['clipboard_image_detection', state.clipboardImageDetection, true],
    ['sensitive_screen_detection', state.sensitiveScreenDetection, false],
    ['alerts_enabled', state.alertsEnabled, true],
    ['alert_on_application_launch', state.alertOnApplicationLaunch, false],
    ['alert_on_shortcut', state.alertOnShortcut, false],
  ]) {
    if (value !== dflt) config[key] = value;
  }

  const windowSeconds = Number(state.correlationWindowSeconds);
  if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 30) {
    return { error: 'The correlation window must be a whole number of seconds between 1 and 30.' };
  }
  if (windowSeconds !== SS_DEFAULTS.correlationWindowSeconds) config.correlation_window_seconds = windowSeconds;

  const keywords = [];
  for (const k of state.confidentialKeywords) {
    const v = String(k).trim();
    if (!v || v.length > 64) return { error: 'Confidential keywords must be 1-64 characters.' };
    if (!keywords.some((x) => x.toLowerCase() === v.toLowerCase())) keywords.push(v);
  }
  if (keywords.length > 50) return { error: 'At most 50 confidential keywords.' };
  if (!sameSet(keywords, SS_DEFAULT_KEYWORDS)) config.confidential_keywords = keywords;

  if (!['low', 'medium', 'high'].includes(state.alertMinConfidence)) return { error: 'Choose an alert confidence level.' };
  if (state.alertMinConfidence !== SS_DEFAULTS.alertMinConfidence) config.alert_min_confidence = state.alertMinConfidence;

  const users = [];
  for (const u of state.excludedUsers) {
    const v = String(u).trim();
    if (!v || v.length > 256) return { error: 'Excluded user names must be 1-256 characters.' };
    if (!users.some((x) => x.toLowerCase() === v.toLowerCase())) users.push(v);
  }
  if (users.length > 200) return { error: 'At most 200 excluded users.' };
  if (users.length > 0) config.excluded_users = users;

  return { config: Object.keys(config).length === 0 ? null : config };
}

// What a block_screenshots policy will actually do, spelled out before save.
export function screenshotImpactWarnings(state, type) {
  if (type !== 'block_screenshots') return [];
  const out = [];
  const block = SS_SHORTCUTS.filter((s) => state.blockShortcuts.includes(s));
  if (block.length > 0) {
    out.push(`The shortcuts ${block.map((s) => SS_SHORTCUT_OPTIONS.find((o) => o.value === s).label).join(', ')} will be suppressed in users' sessions. `
      + 'This is best effort and never reported as confirmed: elevated windows, the secure desktop and some shells still capture.');
  }
  if (state.clipboardImageAction === 'clear') {
    out.push('A screenshot image detected on the clipboard will be removed from it. Only images correlated with a capture are cleared; '
      + 'a cleared image is reported as confirmed only when the agent saw it go.');
  }
  if ((state.blockedApplications || []).length > 0) {
    out.push('Blocked screenshot applications are reported, not terminated: termination is not supported in this version.');
  }
  return out;
}

// ---------------------------------------------------------------------------
// Activity page
// ---------------------------------------------------------------------------

export const SS_EVENT_LABELS = {
  shortcut_detected: 'Shortcut used',
  shortcut_blocked: 'Shortcut suppressed',
  application_detected: 'Application detected',
  clipboard_image_detected: 'Clipboard image',
  screenshot_suspected: 'Possible screenshot',
  screenshot_detected: 'Screenshot',
  clipboard_image_cleared: 'Removed from clipboard',
  enforcement_failed: 'Enforcement failed',
};
export const SS_SOURCE_LABELS = {
  keyboard: 'Keyboard', process: 'Process', clipboard: 'Clipboard', correlation: 'Correlation', enforcement: 'Enforcement',
};
export const SS_DECISION_LABELS = { allow: 'Allow', alert: 'Alert', block: 'Block', would_block: 'Would block' };
export const SS_ENFORCEMENT_LABELS = {
  not_requested: 'No action',
  confirmed: 'Confirmed',
  unverified: 'Attempted (not verifiable)',
  failed: 'Failed',
  unsupported: 'Not supported',
};
export const SS_FAILURE_LABELS = {
  helper_unavailable: 'Session helper not running',
  hook_not_installed: 'Keyboard hook not installed',
  capture_after_block: 'Capture happened despite suppression',
  clipboard_busy: 'Clipboard in use by another app',
  clipboard_changed: 'Clipboard changed before clearing',
  clear_not_confirmed: 'Clearing not confirmed',
  termination_not_supported: 'Termination not supported',
  key_up_only: 'Key seen too late to suppress',
};
export const SS_SHORTCUT_LABELS = Object.fromEntries(SS_SHORTCUT_OPTIONS.map((o) => [o.value, o.label]));
export const SS_APP_LABELS = Object.fromEntries(SS_APP_OPTIONS.map((o) => [o.value, o.label]));

export const SS_EMPTY_FILTERS = {
  endpoint_id: '', user_name: '', event_type: '', detection_source: '', decision: '', enforcement_status: '', app_key: '', from: '', to: '',
};

// Filters -> query params for GET /api/screenshot-events. Dates are whole
// days in the viewer's time zone: "to" includes the whole day.
export function screenshotQuery(filters, page, pageSize) {
  const q = { page, pageSize };
  for (const [k, v] of Object.entries(filters)) {
    if (v === undefined || v === null || String(v).trim() === '') continue;
    if (k === 'from') q.from = new Date(`${v}T00:00:00`).toISOString();
    else if (k === 'to') q.to = new Date(`${v}T23:59:59.999`).toISOString();
    else q[k] = String(v).trim();
  }
  return q;
}
