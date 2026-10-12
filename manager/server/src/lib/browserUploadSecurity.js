// Browser upload security, Phase 1 (migration 0041): browser_upload_config
// validation for monitor_browser_uploads, and validation / row mapping /
// redaction for the agent's browser upload events.
//
// A browser upload event is an observed file SELECTION in a browser's
// file-picker dialog, never a confirmed upload, and Phase 1 blocks nothing.
// Every check here mirrors a table constraint, so an agent (or anything
// holding an agent token) cannot store a fabricated enforcement result
// ("blocked"), an upload confirmation, raw PII values or a full URL.
//
// Two event shapes are accepted on the same route:
//   * legacy (no event_id / schema_version): agents from before Phase 1.
//     Validated exactly as before and stored with the Phase 1 columns null.
//   * Phase 1 (schema_version 2, event_id): every field below, consistent.

const { BUILT_IN_DETECTORS } = require('./piiDetectionTypes');

const BU_POLICY_TYPE = 'monitor_browser_uploads';
const BU_ACTIONS = ['monitor', 'warn', 'block'];
const BU_RULE_ACTIONS = ['allow', 'warn', 'block'];
const BU_SCOPES = ['monitored_extensions', 'all_files'];
const BU_MIN_CLASSIFICATIONS = ['confidential', 'restricted'];
const BU_FILE_CATEGORIES = [
  'document', 'spreadsheet', 'presentation', 'pdf', 'text', 'archive', 'executable', 'image', 'legacy_office', 'empty', 'unknown',
];
const BU_DEFAULTS = Object.freeze({
  action: 'warn', scope: 'monitored_extensions', min_classification: 'confidential', pii_min_confidence: 0, pii_min_findings: 1,
  unknown_destination_action: 'allow', incomplete_scan_action: 'warn', alert_min_risk: 50,
  // Phase 2 (migration 0042)
  enforcement: 'off', fallback_mode: 'fail_open', decision_timeout_ms: 15000, warn_mode: 'confirm',
});
const BU_ENFORCEMENT_MODES = ['off', 'extension'];
const BU_FALLBACK_MODES = ['fail_open', 'fail_closed'];
const BU_WARN_MODES = ['confirm', 'notify'];
const BU_EVIDENCE = ['observed_file_selection', 'browser_page_observed', 'destination_inferred'];
const BU_BROWSER_FAMILIES = ['chrome', 'edge', 'firefox', 'other'];
const BU_FILE_LOCATIONS = ['user_profile', 'local', 'network', 'removable', 'unknown'];
const BU_DETECTED_FORMATS = [
  'empty', 'text', 'csv', 'json', 'pdf', 'png', 'jpeg', 'gif', 'zip', 'docx', 'xlsx', 'pptx', 'ole2', 'exe', 'dll', 'unknown',
];
const BU_HASH_STATUSES = ['completed', 'failed', 'skipped', 'not_attempted'];
const BU_HASH_SKIP_REASONS = [
  'gone', 'too_large', 'locked', 'access_denied', 'changed_while_hashing', 'disabled', 'error', 'path_unavailable', 'not_regular_file',
  'not_analyzed',
];
const BU_SCAN_STATUSES = [
  'completed', 'partial', 'not_enabled', 'unsupported_format', 'encrypted', 'corrupt', 'too_large', 'unreadable', 'timeout', 'stale', 'failed',
];
const BU_CLASSIFICATIONS = ['restricted', 'confidential', 'internal', 'unknown'];
const BU_PII_SCAN_STATUSES = ['completed', 'partial', 'not_performed', 'not_enabled'];
const BU_DECISIONS = ['allow', 'warn', 'block'];
const BU_DECISION_REASONS = [
  'no_policy', 'blocked_destination', 'blocked_file_category', 'file_too_large', 'allowed_destination', 'sensitive_content',
  'allowed_file_category', 'incomplete_scan', 'unknown_destination', 'default_allow',
];
// Phase 2 (schema_version 3, migration 0042)
const BU_P2_REASONS = [...BU_DECISION_REASONS, 'decision_unavailable'];
const BU_MECHANISMS = ['file_input', 'drag_drop', 'paste'];
const BU_OUTCOMES = ['withheld', 'released', 'user_proceeded', 'user_cancelled', 'superseded', 'release_failed', 'withhold_failed'];
const BU_FILE_IDENTITIES = ['verified_hash', 'metadata_match', 'unverified', 'mismatch'];
const BU_P2_EVIDENCE = ['observed_file_selection', 'upload_attempt_observed', 'destination_from_extension', 'file_dialog_path'];
const BU_UPLOAD_STATES = [
  'file_selected', 'upload_attempt_observed', 'decision_requested', 'decision_returned', 'upload_allowed_to_proceed', 'upload_blocked',
  'upload_outcome_unknown', 'decision_timeout', 'enforcement_unavailable', 'enforcement_failed',
];
const BU_TERMINAL_STATES = ['upload_blocked', 'upload_outcome_unknown', 'enforcement_failed'];
// Same table as the agent's BrowserUploadStates.Transitions and the
// migration's browser_upload_history_is_valid. upload_completed is not a
// state anything can reach: no mechanism confirms an upload.
const BU_TRANSITIONS = {
  file_selected: ['upload_attempt_observed'],
  upload_attempt_observed: ['decision_requested', 'decision_timeout', 'enforcement_unavailable'],
  decision_requested: ['decision_returned', 'decision_timeout', 'upload_outcome_unknown'],
  decision_returned: ['upload_allowed_to_proceed', 'upload_blocked', 'enforcement_failed', 'decision_timeout', 'upload_outcome_unknown'],
  decision_timeout: ['upload_allowed_to_proceed', 'upload_blocked'],
  enforcement_unavailable: ['upload_allowed_to_proceed', 'upload_blocked'],
  upload_allowed_to_proceed: ['upload_outcome_unknown'],
};
const BU_P2_ENFORCEMENT = [
  'blocked', 'allowed', 'monitor_only', 'not_enforced', 'warned_notified', 'warned_proceeded', 'warned_cancelled', 'fallback_blocked',
  'fallback_allowed', 'enforcement_failed', 'outcome_not_reported', 'outcome_unverified', 'superseded',
];
const VERSION_RE = /^[0-9][0-9.]{0,31}$/;
const BU_EFFECTIVE_ACTIONS = ['monitor', 'warn'];
const BU_ENFORCEMENT_STATUSES = ['not_requested', 'block_not_supported'];
const BU_RISK_BANDS = ['low', 'medium', 'high', 'critical'];

const MAX_DESTINATIONS = 500;
const MAX_EXTENSIONS = 200;
const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
// Raw PII that must never appear in a free-text field (values belong
// nowhere in this table -- only categories and counts).
const RAW_PII_RES = [
  /\b\d{5}-\d{7}-\d\b/,                                   // CNIC
  /[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+/i,          // email
  /\b(?:\d[ -]?){13,19}\b/,                               // card-like digit runs
  /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/,                     // IBAN-like
];
// A URL with a path/query in a field that should hold only a host.
const URL_RE = /[a-z][a-z0-9+.-]*:\/\/|[?&][a-z0-9_]+=/i;

// "drive.google.com", "*.Example.com", ".example.com" -> "example.com"; null if not a host name.
function normalizeDestinationRule(raw) {
  if (typeof raw !== 'string') return null;
  let r = raw.trim().toLowerCase();
  if (r.startsWith('*.')) r = r.slice(2);
  r = r.replace(/^\.+/, '').replace(/\.+$/, '');
  return HOST_RE.test(r) ? r : null;
}

const hostMatches = (host, rule) => host === rule || host.endsWith(`.${rule}`);

function normalizeExtension(raw) {
  if (typeof raw !== 'string') return null;
  const e = raw.trim().toLowerCase().replace(/^\*?\.*/, '');
  return /^[a-z0-9]{1,16}$/.test(e) ? e : null;
}

// Returns { error } or { value } (null when every setting is at its default).
function validateBrowserUploadConfig(rawConfig) {
  if (rawConfig === undefined || rawConfig === null) return { value: null };
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) return { error: 'browser_upload_config must be an object' };
  const allowed = new Set(['action', 'scope', 'monitored_extensions', 'min_classification', 'pii_detectors', 'pii_min_confidence',
    'pii_min_findings', 'blocked_file_categories', 'allowed_file_categories', 'blocked_destinations', 'allowed_destinations',
    'unknown_destination_action', 'incomplete_scan_action', 'alert_min_risk',
    'enforcement', 'fallback_mode', 'decision_timeout_ms', 'warn_mode', 'max_file_size_mb']);
  for (const key of Object.keys(rawConfig)) {
    if (!allowed.has(key)) return { error: `browser_upload_config.${key} is not a recognized setting` };
  }
  const c = rawConfig;
  const value = {};
  const isSet = (k) => c[k] !== undefined && c[k] !== null;

  for (const [key, options] of [['action', BU_ACTIONS], ['scope', BU_SCOPES], ['min_classification', BU_MIN_CLASSIFICATIONS],
    ['unknown_destination_action', BU_RULE_ACTIONS], ['incomplete_scan_action', BU_RULE_ACTIONS],
    ['enforcement', BU_ENFORCEMENT_MODES], ['fallback_mode', BU_FALLBACK_MODES], ['warn_mode', BU_WARN_MODES]]) {
    if (!isSet(key)) continue;
    if (!options.includes(c[key])) return { error: `browser_upload_config.${key} must be one of: ${options.join(', ')}` };
    if (c[key] !== BU_DEFAULTS[key]) value[key] = c[key];
  }

  if (isSet('monitored_extensions')) {
    if (!Array.isArray(c.monitored_extensions)) return { error: 'browser_upload_config.monitored_extensions must be an array' };
    if (c.scope === 'all_files') {
      return { error: 'browser_upload_config: monitored_extensions conflicts with scope all_files (every file is analyzed) -- remove one' };
    }
    if (c.monitored_extensions.length > MAX_EXTENSIONS) return { error: `browser_upload_config.monitored_extensions must have at most ${MAX_EXTENSIONS} entries` };
    const out = [];
    for (const raw of c.monitored_extensions) {
      const e = normalizeExtension(raw);
      if (!e) return { error: `browser_upload_config.monitored_extensions contains an invalid extension: ${String(raw).slice(0, 40)}` };
      if (!out.includes(e)) out.push(e);
    }
    if (out.length > 0) value.monitored_extensions = out;
  }

  if (isSet('pii_detectors')) {
    if (!Array.isArray(c.pii_detectors)) return { error: 'browser_upload_config.pii_detectors must be an array' };
    if (c.pii_detectors.length === 0) {
      return { error: 'browser_upload_config.pii_detectors must name at least one detector (omit it to run all of them)' };
    }
    const out = [];
    for (const d of c.pii_detectors) {
      if (!BUILT_IN_DETECTORS.includes(d)) return { error: `browser_upload_config.pii_detectors contains an invalid detector: ${String(d).slice(0, 40)}` };
      if (!out.includes(d)) out.push(d);
    }
    if (out.length < BUILT_IN_DETECTORS.length) value.pii_detectors = BUILT_IN_DETECTORS.filter((d) => out.includes(d));
  }

  if (isSet('pii_min_confidence')) {
    const v = c.pii_min_confidence;
    if (typeof v !== 'number' || !Number.isFinite(v) || v < 0 || v > 1) return { error: 'browser_upload_config.pii_min_confidence must be a number between 0 and 1' };
    if (v !== 0) value.pii_min_confidence = v;
  }
  if (isSet('pii_min_findings')) {
    const v = c.pii_min_findings;
    if (!Number.isInteger(v) || v < 1 || v > 100000) return { error: 'browser_upload_config.pii_min_findings must be an integer between 1 and 100000' };
    if (v !== 1) value.pii_min_findings = v;
  }
  if (isSet('decision_timeout_ms')) {
    const v = c.decision_timeout_ms;
    if (!Number.isInteger(v) || v < 1000 || v > 60000) return { error: 'browser_upload_config.decision_timeout_ms must be an integer between 1000 and 60000' };
    if (v !== BU_DEFAULTS.decision_timeout_ms) value.decision_timeout_ms = v;
  }
  if (isSet('max_file_size_mb')) {
    const v = c.max_file_size_mb;
    if (!Number.isInteger(v) || v < 1 || v > 1000000) return { error: 'browser_upload_config.max_file_size_mb must be an integer between 1 and 1000000' };
    value.max_file_size_mb = v;
  }
  if (isSet('alert_min_risk')) {
    const v = c.alert_min_risk;
    if (!Number.isInteger(v) || v < 0 || v > 100) return { error: 'browser_upload_config.alert_min_risk must be an integer between 0 and 100' };
    if (v !== 50) value.alert_min_risk = v;
  }

  for (const key of ['blocked_file_categories', 'allowed_file_categories']) {
    if (!isSet(key)) continue;
    if (!Array.isArray(c[key])) return { error: `browser_upload_config.${key} must be an array` };
    const out = [];
    for (const v of c[key]) {
      if (!BU_FILE_CATEGORIES.includes(v)) return { error: `browser_upload_config.${key} contains an invalid category: ${String(v).slice(0, 40)}` };
      if (!out.includes(v)) out.push(v);
    }
    if (out.length > 0) value[key] = out;
  }
  const bothCat = (value.blocked_file_categories || []).find((x) => (value.allowed_file_categories || []).includes(x));
  if (bothCat) return { error: `browser_upload_config: ${bothCat} is in both blocked_file_categories and allowed_file_categories` };

  for (const key of ['blocked_destinations', 'allowed_destinations']) {
    if (!isSet(key)) continue;
    if (!Array.isArray(c[key])) return { error: `browser_upload_config.${key} must be an array` };
    if (c[key].length > MAX_DESTINATIONS) return { error: `browser_upload_config.${key} must have at most ${MAX_DESTINATIONS} entries` };
    const out = [];
    for (const raw of c[key]) {
      const r = normalizeDestinationRule(raw);
      if (!r) {
        return { error: `browser_upload_config.${key} contains an invalid host name: ${String(raw).slice(0, 60)} (use a host such as files.example.com -- no scheme, path or port; subdomains are included)` };
      }
      if (!out.includes(r)) out.push(r);
    }
    if (out.length > 0) value[key] = out;
  }
  for (const a of value.allowed_destinations || []) {
    const b = (value.blocked_destinations || []).find((rule) => hostMatches(a, rule));
    if (b) {
      return { error: a === b
        ? `browser_upload_config: ${a} is in both blocked_destinations and allowed_destinations`
        : `browser_upload_config: allowed destination ${a} is inside blocked destination ${b}; blocked destinations win, so the allow rule would never apply` };
    }
  }

  return { value: Object.keys(value).length === 0 ? null : value };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const LEGACY_KEYS = [
  'browser_process_name', 'browser_process_id', 'selected_file_path', 'selected_file_name', 'selected_file_extension', 'confidence',
  'notes', 'occurred_at', 'corroborating_domain',
];
const PHASE1_KEYS = [
  'event_id', 'schema_version', 'browser_family', 'evidence', 'upload_status', 'destination_host', 'destination_source',
  'destination_confidence', 'destination_category', 'path_hash', 'file_location', 'file_size', 'file_modified_at', 'detected_format',
  'file_category', 'file_category_source', 'extension_mismatch', 'monitored_extension', 'is_link', 'metadata_status', 'hash_algorithm',
  'sha256', 'hash_status', 'hash_skip_reason', 'content_scan_status', 'content_scan_detail', 'content_source', 'scan_attempts',
  'scanned_at', 'classification', 'classification_basis', 'classification_evidence', 'pii_scan_status', 'pii_findings', 'pii_total',
  'policy_source', 'policy_id', 'policy_version', 'policy_hash', 'configured_action', 'policy_decision', 'decision_reason',
  'matched_rule', 'effective_action', 'enforcement_status', 'evaluated_at', 'risk_score', 'risk_band', 'risk_factors', 'alert',
];
const PHASE2_KEYS = [
  'source', 'attempt_id', 'attempt_file_index', 'attempt_file_count', 'mechanism', 'frame_type', 'top_destination_host', 'browser_version',
  'extension_version', 'host_version', 'protocol_version', 'enforcement_mode', 'fallback_mode', 'decision_source', 'attempt_decision',
  'file_identity', 'upload_state', 'state_history', 'outcome', 'outcome_verified', 'decided_at', 'decision_expires_at', 'enforced_at',
  'enforcement_detail',
];

const isNull = (v) => v === undefined || v === null;
const ts = (v) => typeof v === 'string' && !Number.isNaN(Date.parse(v));
const bandOf = (s) => (s >= 75 ? 'critical' : s >= 50 ? 'high' : s >= 25 ? 'medium' : 'low');
const hasRawPii = (s) => RAW_PII_RES.some((re) => re.test(s));
const safeText = (v, max) => isNull(v) || (typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v) && !hasRawPii(v));

function isPhase1Event(item) {
  return !!item && typeof item === 'object' && (item.schema_version !== undefined || item.event_id !== undefined);
}

// Phase 1 checks. Returns an error string or null.
function validateBrowserUploadEventItem(e, index) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) {
    // Phase 2 fields belong to schema 3; on a schema 2 event only an explicit
    // null is tolerated (the table requires them to be null there).
    if (!LEGACY_KEYS.includes(k) && !PHASE1_KEYS.includes(k)
      && !(PHASE2_KEYS.includes(k) && (e.schema_version === 3 || e[k] === null))) {
      return `${at}.${k} is not an accepted field`;
    }
  }

  // Legacy fields, as before.
  if (typeof e.browser_process_name !== 'string' || !e.browser_process_name || e.browser_process_name.length > 64) {
    return `${at}.browser_process_name is required`;
  }
  if (!Number.isInteger(e.browser_process_id) || e.browser_process_id < 0) return `${at}.browser_process_id must be a non-negative integer`;
  if (!['low', 'medium', 'high'].includes(e.confidence)) return `${at}.confidence must be one of: low, medium, high`;
  if (!safeText(e.notes, 2000) || typeof e.notes !== 'string' || !e.notes) {
    return `${at}.notes is required (printable text, at most 2000 characters, no personal data values)`;
  }
  if (!ts(e.occurred_at)) return `${at}.occurred_at must be a valid timestamp`;
  for (const [k, max] of [['selected_file_path', 4096], ['selected_file_name', 1024], ['selected_file_extension', 1024]]) {
    if (!isNull(e[k]) && (typeof e[k] !== 'string' || e[k].length > max || CONTROL_RE.test(e[k]))) return `${at}.${k} must be a string of at most ${max} characters or null`;
  }

  if (e.schema_version !== 2 && e.schema_version !== 3) return `${at}.schema_version must be 2 or 3`;
  const v3 = e.schema_version === 3;
  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  if (!BU_BROWSER_FAMILIES.includes(e.browser_family)) return `${at}.browser_family must be one of: ${BU_BROWSER_FAMILIES.join(', ')}`;

  const destError = v3 ? validateP2Destination(e, at) : validateP1Destination(e, at);
  if (destError) return destError;

  // File metadata.
  if (!isNull(e.path_hash) && !(typeof e.path_hash === 'string' && /^p-[0-9a-f]{32}$/.test(e.path_hash))) return `${at}.path_hash must be p-<32 hex> or null`;
  if (!BU_FILE_LOCATIONS.includes(e.file_location)) return `${at}.file_location must be one of: ${BU_FILE_LOCATIONS.join(', ')}`;
  if (!isNull(e.file_size) && !(Number.isInteger(e.file_size) && e.file_size >= 0)) return `${at}.file_size must be a non-negative integer or null`;
  if (!isNull(e.file_modified_at) && !ts(e.file_modified_at)) return `${at}.file_modified_at must be a timestamp or null`;
  if (!isNull(e.detected_format) && !BU_DETECTED_FORMATS.includes(e.detected_format)) return `${at}.detected_format is not a known format`;
  if (!BU_FILE_CATEGORIES.includes(e.file_category)) return `${at}.file_category must be one of: ${BU_FILE_CATEGORIES.join(', ')}`;
  if (!['content', 'extension', 'none'].includes(e.file_category_source)) return `${at}.file_category_source must be content, extension or none`;
  for (const k of ['extension_mismatch', 'monitored_extension', 'is_link']) if (typeof e[k] !== 'boolean') return `${at}.${k} must be a boolean`;
  if (!['complete', 'partial', 'unavailable'].includes(e.metadata_status)) return `${at}.metadata_status must be complete, partial or unavailable`;

  // Hash.
  if (e.hash_algorithm !== 'sha256') return `${at}.hash_algorithm must be sha256`;
  if (!BU_HASH_STATUSES.includes(e.hash_status)) return `${at}.hash_status must be one of: ${BU_HASH_STATUSES.join(', ')}`;
  if (e.hash_status === 'completed') {
    if (typeof e.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(e.sha256)) return `${at}.sha256 must be 64 lowercase hex characters when hash_status is completed`;
    if (!isNull(e.hash_skip_reason)) return `${at}.hash_skip_reason must be null when hash_status is completed`;
  } else {
    if (!isNull(e.sha256)) return `${at}.sha256 must be null unless hash_status is completed (no partial or guessed hashes)`;
    if (!BU_HASH_SKIP_REASONS.includes(e.hash_skip_reason)) return `${at}.hash_skip_reason must explain why there is no hash`;
  }

  // Content scan, classification, PII.
  if (!BU_SCAN_STATUSES.includes(e.content_scan_status)) return `${at}.content_scan_status must be one of: ${BU_SCAN_STATUSES.join(', ')}`;
  if (!safeText(e.content_scan_detail, 200)) return `${at}.content_scan_detail must be printable text of at most 200 characters with no personal data values`;
  if (!isNull(e.content_source) && !['text', 'docx', 'xlsx', 'pdf'].includes(e.content_source)) return `${at}.content_source is not known`;
  if (!Number.isInteger(e.scan_attempts) || e.scan_attempts < 0 || e.scan_attempts > 10) return `${at}.scan_attempts must be an integer 0-10`;
  if (!ts(e.scanned_at)) return `${at}.scanned_at must be a valid timestamp`;
  if (!BU_CLASSIFICATIONS.includes(e.classification)) return `${at}.classification must be one of: ${BU_CLASSIFICATIONS.join(', ')}`;
  if (!['content', 'extension_only', 'none'].includes(e.classification_basis)) return `${at}.classification_basis must be content, extension_only or none`;
  if (!Array.isArray(e.classification_evidence) || e.classification_evidence.length > 16
    || !e.classification_evidence.every((x) => typeof x === 'string' && /^[a-z_]+:?[a-z0-9_.:>-]*$/.test(x) && x.length <= 80)) {
    return `${at}.classification_evidence must be at most 16 short evidence codes (no values)`;
  }
  if (!BU_PII_SCAN_STATUSES.includes(e.pii_scan_status)) return `${at}.pii_scan_status must be one of: ${BU_PII_SCAN_STATUSES.join(', ')}`;
  if (!Number.isInteger(e.pii_total) || e.pii_total < 0) return `${at}.pii_total must be a non-negative integer`;
  if (!Array.isArray(e.pii_findings) || e.pii_findings.length > 16) return `${at}.pii_findings must be an array of at most 16 items`;
  let sum = 0;
  const seen = new Set();
  for (const f of e.pii_findings) {
    if (!f || typeof f !== 'object' || Array.isArray(f)) return `${at}.pii_findings items must be objects`;
    const keys = Object.keys(f).sort().join(',');
    if (keys !== 'count,max_confidence,type') {
      return `${at}.pii_findings items must be {type, count, max_confidence} only -- personal data values (masked or not) are never accepted`;
    }
    if (!BUILT_IN_DETECTORS.includes(f.type) || seen.has(f.type)) return `${at}.pii_findings type must be a known detector, listed once`;
    if (!Number.isInteger(f.count) || f.count < 1 || f.count > 10000000) return `${at}.pii_findings count must be a positive integer`;
    if (typeof f.max_confidence !== 'number' || f.max_confidence < 0 || f.max_confidence > 1) return `${at}.pii_findings max_confidence must be 0-1`;
    seen.add(f.type);
    sum += f.count;
  }
  if (sum !== e.pii_total) return `${at}.pii_total must equal the sum of pii_findings counts (${sum})`;
  if (['not_performed', 'not_enabled'].includes(e.pii_scan_status) && e.pii_total !== 0) return `${at}.pii_total must be 0 when no PII scan ran`;
  if (e.classification === 'internal' && (e.content_scan_status !== 'completed' || e.pii_total !== 0)) {
    return `${at}.classification internal means a completed scan found nothing; an incomplete scan is unknown, never clean`;
  }
  if (['restricted', 'confidential'].includes(e.classification) !== e.pii_total > 0) return `${at}.classification must be confidential or restricted exactly when PII was found`;
  if ((e.classification_basis === 'content') !== (e.classification !== 'unknown')) return `${at}.classification_basis must be content exactly when the classification is known`;

  // Policy decision versus what Phase 1 did.
  if (!['monitor_browser_uploads', 'none'].includes(e.policy_source)) return `${at}.policy_source must be monitor_browser_uploads or none`;
  const noPolicy = e.policy_source === 'none';
  if ((e.content_scan_status === 'not_enabled') !== noPolicy || (e.pii_scan_status === 'not_enabled') !== noPolicy) {
    return `${at}: file content is scanned exactly when a browser upload policy applies`;
  }
  if (!isNull(e.policy_id) && !(typeof e.policy_id === 'string' && UUID_RE.test(e.policy_id))) return `${at}.policy_id must be a UUID or null`;
  if (!safeText(e.policy_version, 64) || !safeText(e.policy_hash, 128)) return `${at}.policy_version / policy_hash are too long`;
  if (!BU_DECISIONS.includes(e.policy_decision)) return `${at}.policy_decision must be one of: ${BU_DECISIONS.join(', ')}`;
  if (!isNull(e.configured_action) && !BU_ACTIONS.includes(e.configured_action)) return `${at}.configured_action must be one of: ${BU_ACTIONS.join(', ')}`;
  if (noPolicy !== isNull(e.configured_action)) return `${at}: an empty configured_action goes together with policy_source none`;
  if (!safeText(e.matched_rule, 100)) return `${at}.matched_rule must be at most 100 characters`;
  if (!ts(e.evaluated_at)) return `${at}.evaluated_at must be a valid timestamp`;
  const decisionError = v3 ? validateP2Decision(e, at, noPolicy) : validateP1Decision(e, at, noPolicy);
  if (decisionError) return decisionError;

  // Risk.
  if (!Number.isInteger(e.risk_score) || e.risk_score < 0 || e.risk_score > 100) return `${at}.risk_score must be an integer 0-100`;
  if (e.risk_band !== bandOf(e.risk_score)) return `${at}.risk_band must be ${bandOf(e.risk_score)} for risk ${e.risk_score}`;
  if (!Array.isArray(e.risk_factors) || e.risk_factors.length > 16) return `${at}.risk_factors must be an array of at most 16 items`;
  let points = 0;
  for (const f of e.risk_factors) {
    if (!f || typeof f !== 'object' || Object.keys(f).sort().join(',') !== 'code,description,points'
      || typeof f.code !== 'string' || !/^[a-z_]{1,24}:[a-z0-9_]{1,40}$/.test(f.code)
      || !Number.isInteger(f.points) || f.points < -100 || f.points > 100 || !safeText(f.description, 160) || !f.description) {
      return `${at}.risk_factors items must be {code, points, description}`;
    }
    points += f.points;
  }
  if (points !== e.risk_score) return `${at}.risk_factors must add up to ${e.risk_score} (they add up to ${points})`;
  if (typeof e.alert !== 'boolean') return `${at}.alert must be a boolean`;
  if (!v3 && e.effective_action === 'warn' && !e.alert) return `${at}.alert must be true when the effective action is warn`;
  if (v3 && !e.alert && !['allowed', 'monitor_only', 'not_enforced', 'superseded'].includes(e.enforcement_status)) {
    return `${at}.alert must be true for ${e.enforcement_status}`;
  }
  return null;
}

// Phase 1: a file-picker observation and the page host from the address bar.
function validateP1Destination(e, at) {
  if (e.upload_status !== 'unknown') {
    return `${at}.upload_status must be "unknown": a file-picker observation is not an upload, and Phase 1 has no signal that confirms one`;
  }
  if (!Array.isArray(e.evidence) || !e.evidence.includes('observed_file_selection')
    || e.evidence.some((x) => !BU_EVIDENCE.includes(x)) || new Set(e.evidence).size !== e.evidence.length) {
    return `${at}.evidence must list what was observed (${BU_EVIDENCE.join(', ')}) and include observed_file_selection; an upload confirmation is not accepted`;
  }
  const host = e.destination_host;
  if (!isNull(host) && (typeof host !== 'string' || !HOST_RE.test(host))) {
    return `${at}.destination_host must be a lowercase host name only (no scheme, path, query or port)`;
  }
  if (!isNull(e.corroborating_domain) && (typeof e.corroborating_domain !== 'string' || !HOST_RE.test(e.corroborating_domain))) {
    return `${at}.corroborating_domain must be a host name only`;
  }
  const hasHost = !isNull(host);
  if (!['address_bar', 'none'].includes(e.destination_source) || (e.destination_source === 'none') === hasHost) {
    return `${at}.destination_source must be address_bar when a host was observed, none otherwise`;
  }
  if (!['none', 'low', 'medium'].includes(e.destination_confidence) || (e.destination_confidence === 'none') === hasHost) {
    return `${at}.destination_confidence must be none without a host, low or medium with one (never high: no Phase 1 signal confirms a destination)`;
  }
  const known = e.destination_category === 'known_upload_service';
  if (hasHost ? !['known_upload_service', 'other'].includes(e.destination_category) : !isNull(e.destination_category)) {
    return `${at}.destination_category must be known_upload_service or other with a host, null without one`;
  }
  if ((e.destination_confidence === 'medium') !== known) return `${at}.destination_confidence must be medium exactly for a known upload service`;
  if (e.evidence.includes('browser_page_observed') !== hasHost) return `${at}.evidence browser_page_observed must match destination_host`;
  if (e.evidence.includes('destination_inferred') !== known) return `${at}.evidence destination_inferred must match a known upload service destination`;
  return null;
}

function validateP1Decision(e, at, noPolicy) {
  if (!BU_DECISION_REASONS.includes(e.decision_reason)) return `${at}.decision_reason is not known`;
  if (noPolicy !== (e.decision_reason === 'no_policy')) return `${at}: no_policy goes together with policy_source none`;
  if (['no_policy', 'default_allow', 'allowed_destination', 'allowed_file_category'].includes(e.decision_reason) && e.policy_decision !== 'allow') {
    return `${at}.policy_decision must be allow for ${e.decision_reason}`;
  }
  if (!BU_EFFECTIVE_ACTIONS.includes(e.effective_action)) {
    return `${at}.effective_action must be monitor or warn -- a file-dialog observation is never enforced, so nothing can have been blocked`;
  }
  const expectedEffective = e.policy_decision === 'allow' || !['warn', 'block'].includes(e.configured_action) ? 'monitor' : 'warn';
  if (e.effective_action !== expectedEffective) return `${at}.effective_action must be ${expectedEffective} for this decision and configured action`;
  const expectedEnforcement = e.policy_decision === 'block' ? 'block_not_supported' : 'not_requested';
  if (e.enforcement_status !== expectedEnforcement) {
    return `${at}.enforcement_status must be ${expectedEnforcement}${expectedEnforcement === 'block_not_supported' ? ' -- a file-dialog observation is recorded, never enforced' : ''}`;
  }
  return null;
}

// Phase 2: an upload attempt the extension intercepted.
function validateP2Destination(e, at) {
  if (e.source !== 'extension') return `${at}.source must be extension`;
  if (!isNull(e.corroborating_domain)) return `${at}.corroborating_domain is not used for extension events`;
  if (!Array.isArray(e.evidence) || e.evidence.some((x) => !BU_P2_EVIDENCE.includes(x)) || new Set(e.evidence).size !== e.evidence.length
    || !e.evidence.includes('upload_attempt_observed') || !e.evidence.includes('destination_from_extension')) {
    return `${at}.evidence must list what was observed (${BU_P2_EVIDENCE.join(', ')}); an upload confirmation is not accepted`;
  }
  if (!BU_MECHANISMS.includes(e.mechanism)) return `${at}.mechanism must be one of: ${BU_MECHANISMS.join(', ')}`;
  if (e.evidence.includes('observed_file_selection') !== (e.mechanism === 'file_input')) return `${at}.evidence observed_file_selection must match a file_input mechanism`;
  const host = e.destination_host;
  const hasHost = !isNull(host);
  if (hasHost && (typeof host !== 'string' || !HOST_RE.test(host))) return `${at}.destination_host must be a lowercase host name only`;
  if (!isNull(e.top_destination_host) && (typeof e.top_destination_host !== 'string' || !HOST_RE.test(e.top_destination_host))) {
    return `${at}.top_destination_host must be a host name only`;
  }
  if (e.destination_source !== (hasHost ? 'extension' : 'none')) return `${at}.destination_source must be extension with a host, none without one`;
  if (e.destination_confidence !== (hasHost ? 'high' : 'none')) return `${at}.destination_confidence must be high with a host (the frame the file was given to), none without one`;
  if (hasHost ? !['known_upload_service', 'other'].includes(e.destination_category) : !isNull(e.destination_category)) {
    return `${at}.destination_category must be known_upload_service or other with a host, null without one`;
  }
  return null;
}

function validStateHistory(h, final) {
  if (!Array.isArray(h) || h.length < 2 || h.length > 12) return false;
  for (const step of h) {
    if (!step || typeof step !== 'object' || Object.keys(step).sort().join(',') !== 'at,state' || !BU_UPLOAD_STATES.includes(step.state) || !ts(step.at)) return false;
  }
  if (!['file_selected', 'upload_attempt_observed'].includes(h[0].state) || h[h.length - 1].state !== final || !BU_TERMINAL_STATES.includes(final)) return false;
  for (let i = 1; i < h.length; i++) {
    if (!(BU_TRANSITIONS[h[i - 1].state] || []).includes(h[i].state)) return false;
  }
  return true;
}

const SEVERITY = { allow: 0, warn: 1, block: 2 };

function validateP2Decision(e, at, noPolicy) {
  if (!UUID_RE.test(e.attempt_id || '')) return `${at}.attempt_id must be a UUID`;
  if (!Number.isInteger(e.attempt_file_count) || e.attempt_file_count < 1 || e.attempt_file_count > 32
    || !Number.isInteger(e.attempt_file_index) || e.attempt_file_index < 0 || e.attempt_file_index >= e.attempt_file_count) {
    return `${at}.attempt_file_index / attempt_file_count are out of range`;
  }
  if (!['top', 'subframe'].includes(e.frame_type)) return `${at}.frame_type must be top or subframe`;
  for (const k of ['browser_version', 'extension_version', 'host_version']) if (!VERSION_RE.test(e[k] || '')) return `${at}.${k} must be a version number`;
  if (e.protocol_version !== 1) return `${at}.protocol_version is not supported (expected 1)`;
  if (!BU_ENFORCEMENT_MODES.includes(e.enforcement_mode)) return `${at}.enforcement_mode must be off or extension`;
  if (!BU_FALLBACK_MODES.includes(e.fallback_mode)) return `${at}.fallback_mode must be fail_open or fail_closed`;
  if (!['agent', 'fallback'].includes(e.decision_source)) return `${at}.decision_source must be agent or fallback`;
  const fallback = e.decision_source === 'fallback';
  if (!BU_FILE_IDENTITIES.includes(e.file_identity) || (fallback && e.file_identity !== 'unverified')) return `${at}.file_identity is not valid`;
  if (e.evidence.includes('file_dialog_path') !== (e.file_identity !== 'unverified')) return `${at}.evidence file_dialog_path must match file_identity`;
  if (!BU_DECISIONS.includes(e.attempt_decision)) return `${at}.attempt_decision must be one of: ${BU_DECISIONS.join(', ')}`;
  if (SEVERITY[e.attempt_decision] < SEVERITY[e.policy_decision]) return `${at}.attempt_decision must be at least as strict as policy_decision`;
  if (!BU_P2_REASONS.includes(e.decision_reason)) return `${at}.decision_reason is not known`;
  if ((e.decision_reason === 'decision_unavailable') !== fallback) return `${at}: decision_unavailable goes together with a fallback`;
  if (!fallback && noPolicy !== (e.decision_reason === 'no_policy')) return `${at}: no_policy goes together with policy_source none`;
  if (['no_policy', 'default_allow', 'allowed_destination', 'allowed_file_category'].includes(e.decision_reason) && e.policy_decision !== 'allow') {
    return `${at}.policy_decision must be allow for ${e.decision_reason}`;
  }
  for (const k of ['decided_at', 'decision_expires_at']) {
    if (fallback ? !isNull(e[k]) : !ts(e[k])) return `${at}.${k} must be a timestamp for an agent decision, null for a fallback`;
  }
  if (!isNull(e.outcome) && !BU_OUTCOMES.includes(e.outcome)) return `${at}.outcome is not known`;
  if (isNull(e.outcome) !== isNull(e.enforced_at) || (!isNull(e.enforced_at) && !ts(e.enforced_at))) return `${at}.enforced_at must be set exactly when an outcome was reported`;
  if (!safeText(e.enforcement_detail, 300)) return `${at}.enforcement_detail must be at most 300 characters with no personal data values`;
  if (typeof e.outcome_verified !== 'boolean') return `${at}.outcome_verified must be a boolean`;
  if (e.outcome_verified && (fallback || isNull(e.outcome))) return `${at}.outcome_verified can only be true for an agent decision with a reported outcome`;

  if (!['allow', 'warn', 'block', 'monitor'].includes(e.effective_action)) return `${at}.effective_action must be allow, warn, block or monitor`;
  const expected = fallback ? e.attempt_decision
    : (noPolicy || e.enforcement_mode === 'off' || e.configured_action === 'monitor') ? 'monitor' : e.attempt_decision;
  if (e.effective_action !== expected) return `${at}.effective_action must be ${expected}`;
  if (fallback) {
    const f = e.fallback_mode === 'fail_closed' ? 'block' : 'allow';
    if (e.attempt_decision !== f || e.policy_decision !== f) return `${at}: a ${e.fallback_mode} fallback decides ${f}`;
  }
  if (!validStateHistory(e.state_history, e.upload_state)) {
    return `${at}.state_history must be a valid sequence of upload states ending in upload_state (upload_completed is not accepted: no mechanism confirms an upload)`;
  }
  const expectedStatus = e.upload_state === 'upload_blocked' ? 'prevented' : 'unknown';
  if (e.upload_status !== expectedStatus) return `${at}.upload_status must be ${expectedStatus} for ${e.upload_state} -- an upload is never reported as confirmed`;
  if (!BU_P2_ENFORCEMENT.includes(e.enforcement_status)) return `${at}.enforcement_status is not known`;
  const st = e.upload_state;
  const o = e.outcome;
  const ok = {
    blocked: e.effective_action === 'block' && o === 'withheld' && e.outcome_verified && st === 'upload_blocked',
    allowed: e.effective_action === 'allow' && o === 'released' && st === 'upload_outcome_unknown',
    monitor_only: e.effective_action === 'monitor' && !noPolicy && e.enforcement_mode === 'extension' && o === 'released' && st === 'upload_outcome_unknown',
    not_enforced: e.effective_action === 'monitor' && (noPolicy || e.enforcement_mode === 'off') && o === 'released' && st === 'upload_outcome_unknown',
    warned_notified: e.effective_action === 'warn' && o === 'released' && st === 'upload_outcome_unknown',
    warned_proceeded: e.effective_action === 'warn' && o === 'user_proceeded' && st === 'upload_outcome_unknown',
    warned_cancelled: e.effective_action === 'warn' && o === 'user_cancelled' && st === 'upload_blocked',
    fallback_blocked: fallback && o === 'withheld' && st === 'upload_blocked',
    fallback_allowed: fallback && o === 'released' && st === 'upload_outcome_unknown',
    enforcement_failed: !fallback && !isNull(o) && st === 'enforcement_failed',
    outcome_not_reported: !fallback && isNull(o) && st === 'upload_outcome_unknown',
    outcome_unverified: e.effective_action === 'block' && o === 'withheld' && !e.outcome_verified && st === 'upload_outcome_unknown',
    superseded: o === 'superseded' && st === 'upload_outcome_unknown',
  }[e.enforcement_status];
  if (!ok) {
    return `${at}.enforcement_status ${e.enforcement_status} is inconsistent with the decision, outcome, token verification and state`
      + (e.enforcement_status === 'blocked' ? ' -- a block counts only with a verified "withheld" outcome' : '');
  }
  return null;
}

function toLegacyBrowserUploadRow(endpointId, item) {
  return {
    endpoint_id: endpointId,
    browser_process_name: item.browser_process_name,
    browser_process_id: item.browser_process_id,
    selected_file_path: item.selected_file_path || null,
    selected_file_name: item.selected_file_name || null,
    selected_file_extension: item.selected_file_extension || null,
    confidence: item.confidence,
    notes: item.notes,
    occurred_at: item.occurred_at,
    corroborating_domain: item.corroborating_domain || null,
  };
}

function toBrowserUploadRow(endpointId, e) {
  const row = toLegacyBrowserUploadRow(endpointId, e);
  // Arrays and objects go as-is: PostgREST stores them as jsonb / text[]
  // (a JSON.stringify'd value would become a jsonb string, which the
  // table's shape check refuses).
  for (const k of [...PHASE1_KEYS, ...PHASE2_KEYS]) {
    row[k] = e[k] === undefined ? null : e[k];
  }
  return row;
}

// The full SHA-256, path hash and file path are for the roles that
// investigate; others see a prefix and the file name.
const FULL_DETAIL_ROLES = new Set(['admin', 'super_admin']);
function redactBrowserUploadRows(rows, role) {
  if (FULL_DETAIL_ROLES.has(role)) return rows;
  return rows.map((r) => ({
    ...r,
    sha256: r.sha256 ? `${r.sha256.slice(0, 12)}…` : r.sha256,
    path_hash: r.path_hash ? `${r.path_hash.slice(0, 8)}…` : r.path_hash,
    selected_file_path: null,
  }));
}

// POST /api/agents/browser-extension-status body (migration 0042).
function validateExtensionStatus(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return 'body must be an object';
  if (Object.keys(body).some((k) => !['enforcement_configured', 'statuses', 'reported_at'].includes(k))) return 'unexpected field';
  if (typeof body.enforcement_configured !== 'boolean') return 'enforcement_configured must be a boolean';
  if (!ts(body.reported_at)) return 'reported_at must be a timestamp';
  if (!Array.isArray(body.statuses) || body.statuses.length > 4) return 'statuses must be an array of at most 4 items';
  const seen = new Set();
  for (const [i, s] of body.statuses.entries()) {
    const at = `statuses[${i}]`;
    if (!s || typeof s !== 'object' || Object.keys(s).sort().join(',') !== 'browser,connections,extension_version,host_version,last_seen_at,protocol_version,status') {
      return `${at} must have browser, extension_version, host_version, protocol_version, status, connections, last_seen_at`;
    }
    if (!['chrome', 'edge'].includes(s.browser) || seen.has(s.browser)) return `${at}.browser must be chrome or edge, once`;
    seen.add(s.browser);
    if (!VERSION_RE.test(s.extension_version) || !VERSION_RE.test(s.host_version)) return `${at}: versions must be version numbers`;
    if (!Number.isInteger(s.protocol_version) || s.protocol_version < 1 || s.protocol_version > 100) return `${at}.protocol_version is out of range`;
    if (!['connected', 'disconnected'].includes(s.status)) return `${at}.status must be connected or disconnected`;
    if (!Number.isInteger(s.connections) || s.connections < 0 || s.connections > 64 || (s.status === 'connected') !== (s.connections > 0)) {
      return `${at}.connections must match status`;
    }
    if (!ts(s.last_seen_at)) return `${at}.last_seen_at must be a timestamp`;
  }
  return null;
}

module.exports = {
  BU_ENFORCEMENT_MODES,
  BU_FALLBACK_MODES,
  BU_WARN_MODES,
  BU_P2_ENFORCEMENT,
  BU_UPLOAD_STATES,
  BU_MECHANISMS,
  BU_OUTCOMES,
  PHASE2_KEYS,
  validateExtensionStatus,
  BU_POLICY_TYPE,
  BU_ACTIONS,
  BU_RULE_ACTIONS,
  BU_SCOPES,
  BU_MIN_CLASSIFICATIONS,
  BU_FILE_CATEGORIES,
  BU_DEFAULTS,
  BU_EVIDENCE,
  BU_SCAN_STATUSES,
  BU_HASH_STATUSES,
  BU_CLASSIFICATIONS,
  BU_DECISIONS,
  BU_DECISION_REASONS,
  BU_EFFECTIVE_ACTIONS,
  BU_ENFORCEMENT_STATUSES,
  BU_RISK_BANDS,
  PHASE1_KEYS,
  normalizeDestinationRule,
  validateBrowserUploadConfig,
  validateBrowserUploadEventItem,
  isPhase1Event,
  toBrowserUploadRow,
  toLegacyBrowserUploadRow,
  redactBrowserUploadRows,
};
