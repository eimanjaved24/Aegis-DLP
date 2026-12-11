// Screenshot security (migration 0056): policy config validation, agent event
// validation and row mapping, and the dashboard's query parsing.
//
// The event contract is METADATA ONLY. Screenshots, frames, clipboard image
// bytes, clipboard text, OCR text, window titles and executable paths are
// never accepted: unknown fields are refused, and text fields that look like
// a path are refused. Enforcement claims are checked for honesty: only a
// clipboard clear the agent saw happen is "confirmed"; applications are never
// terminated in v1; a failure always carries its reason.

const SS_POLICY_TYPES = ['monitor_screenshots', 'block_screenshots'];
const SS_SHORTCUTS = ['print_screen', 'alt_print_screen', 'win_print_screen', 'win_shift_s', 'game_bar_print_screen'];
const SS_APP_KEYS = ['snipping_tool', 'screen_clipping_host', 'sharex', 'greenshot', 'lightshot', 'snagit', 'picpick', 'flameshot'];
const SS_EVENT_TYPES = [
  'shortcut_detected', 'shortcut_blocked', 'application_detected', 'clipboard_image_detected',
  'screenshot_suspected', 'screenshot_detected', 'clipboard_image_cleared', 'enforcement_failed',
];
const SS_DETECTION_SOURCES = ['keyboard', 'process', 'clipboard', 'correlation', 'enforcement'];
const SS_DETECTION_STATUSES = ['observed', 'suspected', 'confirmed'];
const SS_CONFIDENCES = ['low', 'medium', 'high'];
const SS_DECISIONS = ['allow', 'alert', 'block', 'would_block'];
const SS_ENFORCEMENT_MODES = ['detect_only', 'alert', 'enforce'];
const SS_ENFORCEMENT_ACTIONS = ['none', 'suppress_shortcut', 'clear_clipboard_image', 'terminate_application'];
const SS_ENFORCEMENT_STATUSES = ['not_requested', 'confirmed', 'unverified', 'failed', 'unsupported'];
const SS_FAILURE_REASONS = [
  'helper_unavailable', 'hook_not_installed', 'capture_after_block', 'clipboard_busy',
  'clipboard_changed', 'clear_not_confirmed', 'termination_not_supported', 'key_up_only',
];
const SS_IMAGE_FORMATS = ['dib', 'dibv5', 'bitmap', 'png'];
const SS_SIGNATURE_STATUSES = ['valid', 'unsigned', 'invalid', 'unavailable'];
const SS_SENSITIVE_STATUSES = ['not_requested', 'unavailable', 'classified', 'none_found', 'failed'];
const SS_SENSITIVE_CATEGORIES = ['personal', 'financial', 'credentials', 'confidential'];
const SS_CLIPBOARD_ACTIONS = ['log', 'clear'];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SHA256_RE = /^[0-9a-f]{64}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
// A drive path, a UNC path or any backslash: executable paths stay on the endpoint.
const PATH_RE = /\\|^[a-z]:|\//i;
const FILE_NAME_BAD_RE = /[\\/:*?"<>|]/;
const MAX_RULES = 200;
const MAX_KEYWORDS = 50;
const MAX_EXCLUDED_USERS = 200;

// ---------------------------------------------------------------------------
// Policy config
// ---------------------------------------------------------------------------

// "app:<key>" | "sha256:<64 hex>" | "signer:<subject CN>" | "file:<original filename>".
// Returns the normalized rule (same normalization as the agent's
// ScreenshotAppRule.TryParse) or null.
function normalizeScreenshotRule(raw) {
  if (typeof raw !== 'string') return null;
  const i = raw.indexOf(':');
  if (i <= 0) return null;
  const kind = raw.slice(0, i).trim().toLowerCase();
  const value = raw.slice(i + 1).trim();
  if (value.length === 0 || value.length > 128 || CONTROL_RE.test(value)) return null;
  switch (kind) {
    case 'app': return SS_APP_KEYS.includes(value.toLowerCase()) ? `app:${value.toLowerCase()}` : null;
    case 'sha256': return SHA256_RE.test(value.toLowerCase()) ? `sha256:${value.toLowerCase()}` : null;
    case 'signer': return `signer:${value}`;
    case 'file': return FILE_NAME_BAD_RE.test(value) ? null : `file:${value.toLowerCase()}`;
    default: return null;
  }
}

const CONFIG_KEYS = new Set([
  'detect_shortcuts', 'block_shortcuts', 'monitor_applications', 'allowed_applications', 'blocked_applications',
  'clipboard_image_detection', 'clipboard_image_action', 'correlation_window_seconds', 'sensitive_screen_detection',
  'confidential_keywords', 'alerts_enabled', 'alert_min_confidence', 'alert_on_application_launch', 'alert_on_shortcut',
  'excluded_users',
]);
const BOOLEAN_KEYS = [
  'monitor_applications', 'clipboard_image_detection', 'sensitive_screen_detection',
  'alerts_enabled', 'alert_on_application_launch', 'alert_on_shortcut',
];

// Returns { error } or { value } (null / {} -> null: every setting at its
// default, i.e. detection only). type: the policy type -- enforcement keys
// (block_shortcuts, clipboard_image_action "clear") only mean something on
// block_screenshots and are refused elsewhere, so a monitor policy can never
// appear to enforce.
function validateScreenshotConfig(rawConfig, type) {
  if (rawConfig === undefined || rawConfig === null) return { value: null };
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) return { error: 'screenshot_config must be an object' };
  for (const key of Object.keys(rawConfig)) {
    if (!CONFIG_KEYS.has(key)) return { error: `screenshot_config.${key} is not a recognized setting` };
  }
  const isBlock = type === undefined || type === 'block_screenshots';
  const value = {};

  for (const key of ['detect_shortcuts', 'block_shortcuts']) {
    const list = rawConfig[key];
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) return { error: `screenshot_config.${key} must be an array` };
    if (key === 'block_shortcuts' && !isBlock) {
      return { error: 'screenshot_config.block_shortcuts only applies to a block_screenshots policy' };
    }
    const out = [];
    for (const s of list) {
      if (!SS_SHORTCUTS.includes(s)) return { error: `screenshot_config.${key} contains an unknown shortcut: ${String(s).slice(0, 40)} (one of: ${SS_SHORTCUTS.join(', ')})` };
      if (!out.includes(s)) out.push(s);
    }
    value[key] = out;
  }
  if (value.block_shortcuts) {
    const detected = value.detect_shortcuts || SS_SHORTCUTS;
    const missing = value.block_shortcuts.find((s) => !detected.includes(s));
    if (missing) return { error: `screenshot_config.block_shortcuts: ${missing} must also be in detect_shortcuts` };
    if (value.block_shortcuts.length === 0) delete value.block_shortcuts;
  }

  for (const key of ['allowed_applications', 'blocked_applications']) {
    const list = rawConfig[key];
    if (list === undefined || list === null) continue;
    if (!Array.isArray(list)) return { error: `screenshot_config.${key} must be an array` };
    if (list.length > MAX_RULES) return { error: `screenshot_config.${key} must have at most ${MAX_RULES} entries` };
    const out = [];
    for (const entry of list) {
      const rule = normalizeScreenshotRule(entry);
      if (!rule) {
        return { error: `screenshot_config.${key} contains an invalid rule: ${String(entry).slice(0, 60)} (use app:<${SS_APP_KEYS.join('|')}>, sha256:<64 hex>, signer:<certificate subject> or file:<original filename>)` };
      }
      if (!out.some((r) => r.toLowerCase() === rule.toLowerCase())) out.push(rule);
    }
    if (out.length > 0) value[key] = out;
  }
  const both = (value.allowed_applications || []).find((r) => (value.blocked_applications || []).some((b) => b.toLowerCase() === r.toLowerCase()));
  if (both) return { error: `screenshot_config: ${both} is in both allowed_applications and blocked_applications` };

  for (const key of BOOLEAN_KEYS) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'boolean') return { error: `screenshot_config.${key} must be a boolean` };
    value[key] = v;
  }

  const action = rawConfig.clipboard_image_action;
  if (action !== undefined && action !== null) {
    if (!SS_CLIPBOARD_ACTIONS.includes(action)) return { error: 'screenshot_config.clipboard_image_action must be log or clear' };
    if (action === 'clear' && !isBlock) {
      return { error: 'screenshot_config.clipboard_image_action "clear" only applies to a block_screenshots policy' };
    }
    if (action === 'clear') value.clipboard_image_action = 'clear';
  }

  const windowSeconds = rawConfig.correlation_window_seconds;
  if (windowSeconds !== undefined && windowSeconds !== null) {
    if (!Number.isInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > 30) {
      return { error: 'screenshot_config.correlation_window_seconds must be an integer between 1 and 30' };
    }
    if (windowSeconds !== 5) value.correlation_window_seconds = windowSeconds;
  }

  const keywords = rawConfig.confidential_keywords;
  if (keywords !== undefined && keywords !== null) {
    if (!Array.isArray(keywords)) return { error: 'screenshot_config.confidential_keywords must be an array' };
    if (keywords.length > MAX_KEYWORDS) return { error: `screenshot_config.confidential_keywords must have at most ${MAX_KEYWORDS} entries` };
    const out = [];
    for (const k of keywords) {
      if (typeof k !== 'string' || !k.trim() || k.trim().length > 64 || CONTROL_RE.test(k)) {
        return { error: 'screenshot_config.confidential_keywords entries must be 1-64 printable characters' };
      }
      if (!out.some((x) => x.toLowerCase() === k.trim().toLowerCase())) out.push(k.trim());
    }
    value.confidential_keywords = out;
  }

  const minConfidence = rawConfig.alert_min_confidence;
  if (minConfidence !== undefined && minConfidence !== null) {
    if (!SS_CONFIDENCES.includes(minConfidence)) return { error: `screenshot_config.alert_min_confidence must be one of: ${SS_CONFIDENCES.join(', ')}` };
    if (minConfidence !== 'medium') value.alert_min_confidence = minConfidence;
  }

  const excluded = rawConfig.excluded_users;
  if (excluded !== undefined && excluded !== null) {
    if (!Array.isArray(excluded)) return { error: 'screenshot_config.excluded_users must be an array' };
    if (excluded.length > MAX_EXCLUDED_USERS) return { error: `screenshot_config.excluded_users must have at most ${MAX_EXCLUDED_USERS} entries` };
    const out = [];
    for (const u of excluded) {
      if (typeof u !== 'string' || !u.trim() || u.trim().length > 256 || CONTROL_RE.test(u)) {
        return { error: 'screenshot_config.excluded_users entries must be 1-256 printable characters' };
      }
      if (!out.some((x) => x.toLowerCase() === u.trim().toLowerCase())) out.push(u.trim());
    }
    if (out.length > 0) value.excluded_users = out;
  }

  return { value: Object.keys(value).length === 0 ? null : value };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const EVENT_KEYS = [
  'event_id', 'event_type', 'occurred_at', 'session_id', 'user_name', 'detection_source', 'detection_status', 'confidence',
  'correlation_id', 'signals', 'correlation_window_seconds', 'shortcut', 'input_injected', 'foreground_process', 'app_key',
  'app_name', 'app_match_basis', 'process_name', 'original_filename', 'product_name', 'company_name', 'file_version', 'sha256',
  'signature_status', 'signer', 'already_running', 'image_format', 'image_width', 'image_height', 'image_bits_per_pixel',
  'clipboard_owner_process', 'sensitive_status', 'sensitive_categories', 'sensitive_confidence', 'sensitive_source',
  'policy_id', 'policy_type', 'policy_hash', 'decision', 'decision_reason', 'enforcement_mode', 'enforcement_action',
  'enforcement_status', 'failure_reason', 'alert',
];

const isNull = (v) => v === undefined || v === null;
const text = (v, max) => isNull(v) || (typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v));
// Process / file names: a bare name, never a path.
const fileName = (v, max) => text(v, max) && (isNull(v) || !PATH_RE.test(v));
const ts = (v) => typeof v === 'string' && !Number.isNaN(Date.parse(v));
const oneOf = (list, v) => isNull(v) || list.includes(v);
const intIn = (v, lo, hi) => isNull(v) || (Number.isInteger(v) && v >= lo && v <= hi);
const bool = (v) => isNull(v) || typeof v === 'boolean';

function validateScreenshotEventItem(e, index) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.includes(k)) return `${at}.${k} is not an accepted field`;
  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  if (!SS_EVENT_TYPES.includes(e.event_type)) return `${at}.event_type must be one of: ${SS_EVENT_TYPES.join(', ')}`;
  if (!ts(e.occurred_at)) return `${at}.occurred_at must be a valid timestamp`;
  if (!intIn(e.session_id, 0, 65535)) return `${at}.session_id must be an integer between 0 and 65535`;
  if (!text(e.user_name, 256)) return `${at}.user_name must be printable text of at most 256 characters`;
  if (!SS_DETECTION_SOURCES.includes(e.detection_source)) return `${at}.detection_source must be one of: ${SS_DETECTION_SOURCES.join(', ')}`;
  if (!SS_DETECTION_STATUSES.includes(e.detection_status)) return `${at}.detection_status must be one of: ${SS_DETECTION_STATUSES.join(', ')}`;
  if (!SS_CONFIDENCES.includes(e.confidence)) return `${at}.confidence must be one of: ${SS_CONFIDENCES.join(', ')}`;
  if (typeof e.correlation_id !== 'string' || !UUID_RE.test(e.correlation_id)) return `${at}.correlation_id must be a UUID`;
  if (!isNull(e.signals) && !(Array.isArray(e.signals) && e.signals.length <= 16 && e.signals.every((s) => typeof s === 'string' && s.length > 0 && text(s, 80)))) {
    return `${at}.signals must be at most 16 printable strings of at most 80 characters`;
  }
  if (!intIn(e.correlation_window_seconds, 1, 30)) return `${at}.correlation_window_seconds must be between 1 and 30`;

  if (!oneOf(SS_SHORTCUTS, e.shortcut)) return `${at}.shortcut must be one of: ${SS_SHORTCUTS.join(', ')}`;
  if (!bool(e.input_injected) || !bool(e.already_running)) return `${at}: input_injected and already_running must be booleans`;
  for (const k of ['foreground_process', 'process_name', 'clipboard_owner_process']) {
    if (!fileName(e[k], 260)) return `${at}.${k} must be a process name (not a path) of at most 260 characters`;
  }
  if (!isNull(e.app_key) && ![...SS_APP_KEYS, 'custom'].includes(e.app_key)) return `${at}.app_key is not a known screenshot application`;
  if (!text(e.app_name, 128)) return `${at}.app_name is invalid`;
  if (!isNull(e.app_match_basis) && !(typeof e.app_match_basis === 'string' && /^[a-z_+]{1,64}$/.test(e.app_match_basis))) {
    return `${at}.app_match_basis is invalid`;
  }
  if (!fileName(e.original_filename, 128)) return `${at}.original_filename must be a file name (not a path)`;
  for (const k of ['product_name', 'company_name', 'signer']) if (!text(e[k], 128)) return `${at}.${k} is invalid`;
  if (!text(e.file_version, 64)) return `${at}.file_version is invalid`;
  if (!isNull(e.sha256) && !(typeof e.sha256 === 'string' && SHA256_RE.test(e.sha256))) return `${at}.sha256 must be 64 lowercase hex characters`;
  if (!oneOf(SS_SIGNATURE_STATUSES, e.signature_status)) return `${at}.signature_status is not known`;

  if (!oneOf(SS_IMAGE_FORMATS, e.image_format)) return `${at}.image_format must be one of: ${SS_IMAGE_FORMATS.join(', ')}`;
  if (!intIn(e.image_width, 0, 100000) || !intIn(e.image_height, 0, 100000)) return `${at}: image dimensions must be integers between 0 and 100000`;
  if (!intIn(e.image_bits_per_pixel, 0, 64)) return `${at}.image_bits_per_pixel must be between 0 and 64`;

  if (!oneOf(SS_SENSITIVE_STATUSES, e.sensitive_status)) return `${at}.sensitive_status is not known`;
  if (!isNull(e.sensitive_categories) && !(Array.isArray(e.sensitive_categories) && e.sensitive_categories.every((c) => SS_SENSITIVE_CATEGORIES.includes(c)))) {
    return `${at}.sensitive_categories must contain only: ${SS_SENSITIVE_CATEGORIES.join(', ')}`;
  }
  if (!isNull(e.sensitive_confidence) && !(typeof e.sensitive_confidence === 'number' && e.sensitive_confidence >= 0 && e.sensitive_confidence <= 1)) {
    return `${at}.sensitive_confidence must be a number between 0 and 1`;
  }
  if (!oneOf(['ocr'], e.sensitive_source)) return `${at}.sensitive_source must be ocr`;
  if (Array.isArray(e.sensitive_categories) && e.sensitive_categories.length > 0 && e.sensitive_status !== 'classified') {
    return `${at}: sensitive_categories go with sensitive_status classified`;
  }

  if (!isNull(e.policy_id) && !(typeof e.policy_id === 'string' && UUID_RE.test(e.policy_id))) return `${at}.policy_id must be a UUID or null`;
  if (!oneOf(SS_POLICY_TYPES, e.policy_type)) return `${at}.policy_type must be monitor_screenshots or block_screenshots`;
  if (!text(e.policy_hash, 128)) return `${at}.policy_hash is invalid`;
  if (!SS_DECISIONS.includes(e.decision)) return `${at}.decision must be one of: ${SS_DECISIONS.join(', ')}`;
  if (!isNull(e.decision_reason) && !(typeof e.decision_reason === 'string' && /^[a-z_]{1,64}$/.test(e.decision_reason))) {
    return `${at}.decision_reason is invalid`;
  }
  if (!SS_ENFORCEMENT_MODES.includes(e.enforcement_mode)) return `${at}.enforcement_mode must be one of: ${SS_ENFORCEMENT_MODES.join(', ')}`;
  if (!SS_ENFORCEMENT_ACTIONS.includes(e.enforcement_action)) return `${at}.enforcement_action is not known`;
  if (!SS_ENFORCEMENT_STATUSES.includes(e.enforcement_status)) return `${at}.enforcement_status is not known`;
  if (!oneOf(SS_FAILURE_REASONS, e.failure_reason)) return `${at}.failure_reason is not known`;
  if (typeof e.alert !== 'boolean') return `${at}.alert must be a boolean`;
  return enforcementClaimError(e, at);
}

// The same honesty rules as the screenshot_events constraints.
function enforcementClaimError(e, at) {
  const failing = ['failed', 'unsupported'].includes(e.enforcement_status);
  if (failing !== !isNull(e.failure_reason)) return `${at}: failure_reason goes with (and only with) enforcement_status failed or unsupported`;
  if (e.enforcement_status !== 'not_requested' && e.enforcement_action === 'none') return `${at}: an enforcement status needs an enforcement action`;
  if (e.enforcement_status === 'confirmed' && !(e.event_type === 'clipboard_image_cleared' && e.enforcement_action === 'clear_clipboard_image')) {
    return `${at}: only a clipboard clear the agent saw happen can be confirmed`;
  }
  if (e.enforcement_action === 'terminate_application' && e.enforcement_status !== 'unsupported') {
    return `${at}: applications are not terminated -- terminate_application can only be reported as unsupported`;
  }
  if (e.event_type === 'enforcement_failed' && e.enforcement_status !== 'failed') return `${at}: enforcement_failed events must have enforcement_status failed`;
  if (e.event_type === 'enforcement_failed' && !e.alert) return `${at}: an enforcement failure must raise an alert`;
  return null;
}

function toScreenshotRow(endpointId, e) {
  const n = (v) => (v === undefined ? null : v);
  return {
    endpoint_id: endpointId,
    event_id: e.event_id,
    event_type: e.event_type,
    occurred_at: e.occurred_at,
    session_id: n(e.session_id),
    user_name: n(e.user_name),
    detection_source: e.detection_source,
    detection_status: e.detection_status,
    confidence: e.confidence,
    correlation_id: e.correlation_id,
    signals: e.signals ?? [],
    correlation_window_seconds: n(e.correlation_window_seconds),
    shortcut: n(e.shortcut),
    input_injected: n(e.input_injected),
    foreground_process: n(e.foreground_process),
    app_key: n(e.app_key),
    app_name: n(e.app_name),
    app_match_basis: n(e.app_match_basis),
    process_name: n(e.process_name),
    original_filename: n(e.original_filename),
    product_name: n(e.product_name),
    company_name: n(e.company_name),
    file_version: n(e.file_version),
    sha256: n(e.sha256),
    signature_status: n(e.signature_status),
    signer: n(e.signer),
    already_running: n(e.already_running),
    image_format: n(e.image_format),
    image_width: n(e.image_width),
    image_height: n(e.image_height),
    image_bits_per_pixel: n(e.image_bits_per_pixel),
    clipboard_owner_process: n(e.clipboard_owner_process),
    sensitive_status: n(e.sensitive_status),
    sensitive_categories: n(e.sensitive_categories),
    sensitive_confidence: n(e.sensitive_confidence),
    sensitive_source: n(e.sensitive_source),
    policy_id: n(e.policy_id),
    policy_type: n(e.policy_type),
    policy_hash: n(e.policy_hash),
    decision: e.decision,
    decision_reason: n(e.decision_reason),
    enforcement_mode: e.enforcement_mode,
    enforcement_action: e.enforcement_action,
    enforcement_status: e.enforcement_status,
    failure_reason: n(e.failure_reason),
    alert: e.alert,
  };
}

// ---------------------------------------------------------------------------
// Dashboard query: GET /api/screenshot-events
// ---------------------------------------------------------------------------

function parseScreenshotQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const v = {
    page, pageSize,
    endpointId: pick('endpoint_id'), userName: pick('user_name'), from: pick('from'), to: pick('to'),
    eventType: pick('event_type'), detectionSource: pick('detection_source'), decision: pick('decision'),
    enforcementStatus: pick('enforcement_status'), appKey: pick('app_key'), correlationId: pick('correlation_id'),
  };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  // No PostgREST filter syntax characters: the value goes into an or() filter.
  if (v.userName && (v.userName.length > 256 || CONTROL_RE.test(v.userName) || /[,()"*]/.test(v.userName))) return { error: 'user_name is invalid' };
  if (v.from && Number.isNaN(Date.parse(v.from))) return { error: 'from must be a valid date' };
  if (v.to && Number.isNaN(Date.parse(v.to))) return { error: 'to must be a valid date' };
  if (v.from && v.to && Date.parse(v.from) > Date.parse(v.to)) return { error: 'from must not be after to' };
  if (v.eventType && !SS_EVENT_TYPES.includes(v.eventType)) return { error: `event_type must be one of: ${SS_EVENT_TYPES.join(', ')}` };
  if (v.detectionSource && !SS_DETECTION_SOURCES.includes(v.detectionSource)) return { error: `detection_source must be one of: ${SS_DETECTION_SOURCES.join(', ')}` };
  if (v.decision && !SS_DECISIONS.includes(v.decision)) return { error: `decision must be one of: ${SS_DECISIONS.join(', ')}` };
  if (v.enforcementStatus && !SS_ENFORCEMENT_STATUSES.includes(v.enforcementStatus)) return { error: `enforcement_status must be one of: ${SS_ENFORCEMENT_STATUSES.join(', ')}` };
  if (v.appKey && ![...SS_APP_KEYS, 'custom'].includes(v.appKey)) return { error: 'app_key is not a known screenshot application' };
  if (v.correlationId && !UUID_RE.test(v.correlationId)) return { error: 'correlation_id must be a valid id' };
  return { value: v };
}

module.exports = {
  SS_POLICY_TYPES,
  SS_SHORTCUTS,
  SS_APP_KEYS,
  SS_EVENT_TYPES,
  SS_DETECTION_SOURCES,
  SS_DETECTION_STATUSES,
  SS_CONFIDENCES,
  SS_DECISIONS,
  SS_ENFORCEMENT_MODES,
  SS_ENFORCEMENT_ACTIONS,
  SS_ENFORCEMENT_STATUSES,
  SS_FAILURE_REASONS,
  SS_SENSITIVE_CATEGORIES,
  normalizeScreenshotRule,
  validateScreenshotConfig,
  validateScreenshotEventItem,
  toScreenshotRow,
  parseScreenshotQuery,
};
