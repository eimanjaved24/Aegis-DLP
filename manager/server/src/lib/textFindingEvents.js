// Validation and row mapping for the two text-finding event sources added in
// migration 0031: clipboard_events and screen_text_events. Both carry one
// finding per event -- either a PII match (PiiDiscoveryDetector output,
// already masked on the agent) or a flagged URL host -- plus provenance.
// Since migration 0037 clipboard_events also takes clipboard-security rows
// (finding_kind 'clipboard'): one row per clipboard operation with its own
// masked findings, risk breakdown and allow/block decision -- see
// validateClipboardSecurityItem.
//
// Stricter than the older ingest validators on purpose: an unknown property
// is rejected rather than silently dropped. These sources sit next to raw
// clipboard/screen content on the agent, so an agent bug that starts sending
// e.g. `text` or `url` should fail loudly, not be quietly stored or ignored.
// Every limit below mirrors a CHECK in 0031 so a bad batch gets a clear
// per-field message instead of a Postgres constraint error.

const { PII_DETECTION_TYPES } = require('./piiDetectionTypes');

// The shared list (lib/piiDetectionTypes.js); migration 0034 widened both
// tables' detection_type checks to it.
const VALID_PII_DETECTION_TYPES = new Set(PII_DETECTION_TYPES);
const VALID_FINDING_KINDS = new Set(['pii', 'phishing_url']);
const VALID_MATCH_TYPES = new Set(['blocklist', 'typosquat', 'ml']);
const VALID_CLIPBOARD_EVENT_TYPES = new Set(['copy', 'paste', 'paste_blocked']);
const VALID_CLIPBOARD_CONTENT_KINDS = new Set(['text', 'files']);

// Clipboard security events (migration 0037): finding_kind 'clipboard',
// one row per clipboard operation. Every list mirrors a CHECK in 0037 and
// the agent's ClipboardSecurity / ClipboardSensitiveDetector constants.
const {
  CLIPBOARD_DETECTORS,
  CLIPBOARD_CATEGORIES,
} = require('./clipboardSecurity');
const VALID_CLIPBOARD_DETECTORS = new Set(CLIPBOARD_DETECTORS);
const VALID_CLIPBOARD_CATEGORIES = new Set(CLIPBOARD_CATEGORIES);
const VALID_SECURITY_CONTENT_KINDS = new Set(['text', 'url', 'files', 'image', 'html', 'rtf', 'mixed', 'unknown', 'excluded']);
const VALID_TEXT_TYPES = new Set([
  'ordinary_text', 'email', 'phone', 'national_id', 'card', 'iban', 'bank_account', 'credential', 'secret', 'api_key',
  'token', 'private_key', 'otp', 'source_code', 'url', 'structured_data', 'none', 'unknown',
]);
const VALID_SENSITIVITIES = new Set(['restricted', 'confidential', 'internal']);
const VALID_RISK_BANDS = new Set(['low', 'medium', 'high', 'critical']);
const VALID_DESTINATION_CATEGORIES = new Set([
  'browser', 'terminal', 'remote_desktop', 'messaging', 'email', 'cloud_storage', 'office', 'ide', 'other', 'unknown',
]);
const VALID_PASTE_METHODS = new Set(['keyboard', 'clipboard_read']);
// decision + decision_reason allowed for each operation.
const DECISIONS = {
  copy: { decision: 'logged', reasons: new Set(['copy']) },
  paste: { decision: 'allowed', reasons: new Set(['blocking_off', 'handling_log', 'allowed_app', 'default_allow', 'not_intercepted']) },
  paste_blocked: { decision: 'blocked', reasons: new Set(['blocked_app', 'default_block', 'helper_policy']) },
};
const FINDING_ITEM_KEYS = ['category', 'confidence', 'detector', 'masked_value', 'reason'];
const CONTENT_META_KEYS = new Set([
  'size_chars', 'truncated', 'text_source', 'extraction_status', 'format_count', 'has_html', 'has_rtf', 'file_count',
  'file_extensions', 'file_names', 'image_format', 'image_width', 'image_height', 'image_bytes',
]);
const VALID_TEXT_SOURCES = new Set(['unicode', 'ansi', 'html', 'rtf']);
const VALID_EXTRACTION_STATUSES = new Set(['ok', 'truncated', 'excluded', 'empty', 'unsupported', 'failed']);
const VALID_IMAGE_FORMATS = new Set(['dib', 'dibv5', 'bitmap', 'png']);
const RISK_REASON_RE = /^[a-z_]{1,24}:[a-z0-9_]{1,40}$/;
// The legacy single-finding columns, all null on a clipboard row.
const LEGACY_FINDING_FIELDS = [
  'detection_type', 'rule_name', 'masked_value', 'host', 'match_type', 'blocklist_source', 'matched_brand', 'file_name',
];
const SECURITY_FIELDS = [
  'event_id', 'text_type', 'sensitivity', 'primary_detector', 'findings', 'risk_band', 'risk_reasons', 'decision',
  'decision_reason', 'destination_category', 'paste_method', 'policy_hash', 'content_meta',
];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// A host, not a URL: no scheme, path, port, userinfo or whitespace, and at
// least one dot (the agent never reports single-label hosts).
const HOST_RE = /^[^\s/\\@:?#]+\.[^\s/\\@:?#]+$/u;

const MAX_EVENTS_PER_BATCH = 1000;

const FINDING_FIELDS = [
  'finding_kind', 'detection_type', 'rule_name', 'masked_value', 'confidence', 'risk_score',
  'has_checksum', 'checksum_valid', 'host', 'match_type', 'blocklist_source', 'matched_brand',
];
const PROVENANCE_FIELDS = ['windows_session_id', 'user_name', 'policy_id', 'occurred_at'];
const CLIPBOARD_FIELDS = new Set([
  ...FINDING_FIELDS, ...PROVENANCE_FIELDS,
  'event_type', 'content_kind', 'file_name', 'destination_process', 'destination_label',
  ...SECURITY_FIELDS,
]);
const SCREEN_TEXT_FIELDS = new Set([...FINDING_FIELDS, ...PROVENANCE_FIELDS, 'foreground_process']);

const isSet = (v) => v !== undefined && v !== null;

function optionalString(item, field, max, index) {
  const v = item[field];
  if (!isSet(v)) return null;
  if (typeof v !== 'string' || v.length === 0 || v.length > max) {
    return `events[${index}].${field} must be a non-empty string of at most ${max} characters, or null`;
  }
  return null;
}

function requiredString(item, field, max, index) {
  const v = item[field];
  if (typeof v !== 'string' || v.length === 0 || v.length > max) {
    return `events[${index}].${field} is required (a string of at most ${max} characters)`;
  }
  return null;
}

// The checksum flags are booleans with a false default, so false counts as unset.
function mustBeUnset(item, fields, index, why) {
  for (const f of fields) {
    const v = item[f];
    const isFlag = f === 'has_checksum' || f === 'checksum_valid';
    if (isSet(v) && !(isFlag && v === false)) {
      return `events[${index}].${f} must not be set ${why}`;
    }
  }
  return null;
}

function validateFinding(item, index) {
  const kind = item.finding_kind;
  if (!VALID_FINDING_KINDS.has(kind)) {
    return `events[${index}].finding_kind must be one of: ${[...VALID_FINDING_KINDS].join(', ')}`;
  }

  if (kind === 'pii') {
    const type = item.detection_type;
    if (!VALID_PII_DETECTION_TYPES.has(type)) {
      return `events[${index}].detection_type must be one of: ${[...VALID_PII_DETECTION_TYPES].join(', ')}`;
    }
    if (type === 'custom_regex' || type === 'custom_keyword') {
      const err = requiredString(item, 'rule_name', 200, index);
      if (err) return `${err} when detection_type is "${type}"`;
    } else {
      const err = optionalString(item, 'rule_name', 200, index);
      if (err) return err;
    }
    const maskedErr = requiredString(item, 'masked_value', 512, index);
    if (maskedErr) return maskedErr;
    if (typeof item.confidence !== 'number' || !(item.confidence >= 0 && item.confidence <= 1)) {
      return `events[${index}].confidence must be a number between 0 and 1`;
    }
    if (!Number.isInteger(item.risk_score) || item.risk_score < 0 || item.risk_score > 100) {
      return `events[${index}].risk_score must be an integer between 0 and 100`;
    }
    for (const f of ['has_checksum', 'checksum_valid']) {
      if (isSet(item[f]) && typeof item[f] !== 'boolean') {
        return `events[${index}].${f} must be a boolean`;
      }
    }
    return mustBeUnset(item, ['host', 'match_type', 'blocklist_source', 'matched_brand'], index,
      'for a pii finding');
  }

  // phishing_url
  const hostErr = requiredString(item, 'host', 253, index);
  if (hostErr) return hostErr;
  if (!HOST_RE.test(item.host)) {
    return `events[${index}].host must be a bare host name (no scheme, path, port or credentials)`;
  }
  if (!VALID_MATCH_TYPES.has(item.match_type)) {
    return `events[${index}].match_type must be one of: ${[...VALID_MATCH_TYPES].join(', ')}`;
  }
  if (item.match_type === 'blocklist') {
    const err = requiredString(item, 'blocklist_source', 64, index);
    if (err) return `${err} when match_type is "blocklist"`;
    if (isSet(item.matched_brand)) return `events[${index}].matched_brand must not be set when match_type is "blocklist"`;
  } else if (item.match_type === 'ml') {
    if (isSet(item.blocklist_source)) return `events[${index}].blocklist_source must not be set when match_type is "ml"`;
    const err = optionalString(item, 'matched_brand', 253, index);
    if (err) return err;
    if (!isSet(item.confidence)) return `events[${index}].confidence is required when match_type is "ml"`;
  } else {
    const err = requiredString(item, 'matched_brand', 253, index);
    if (err) return `${err} when match_type is "typosquat"`;
    if (isSet(item.blocklist_source)) return `events[${index}].blocklist_source must not be set when match_type is "typosquat"`;
  }
  // Phishing-analyzer scores (migration 0035): optional, but together.
  if (isSet(item.confidence) !== isSet(item.risk_score)) {
    return `events[${index}].confidence and risk_score must be sent together`;
  }
  if (isSet(item.confidence) && (typeof item.confidence !== 'number' || !(item.confidence >= 0 && item.confidence <= 1))) {
    return `events[${index}].confidence must be a number between 0 and 1`;
  }
  if (isSet(item.risk_score) && (!Number.isInteger(item.risk_score) || item.risk_score < 0 || item.risk_score > 100)) {
    return `events[${index}].risk_score must be an integer between 0 and 100`;
  }
  return mustBeUnset(item,
    ['detection_type', 'rule_name', 'masked_value', 'has_checksum', 'checksum_valid'],
    index, 'for a phishing_url finding');
}

function validateProvenance(item, index) {
  if (isSet(item.windows_session_id)
      && (!Number.isInteger(item.windows_session_id) || item.windows_session_id < 0 || item.windows_session_id > 0x7fffffff)) {
    return `events[${index}].windows_session_id must be a non-negative integer or null`;
  }
  const userErr = optionalString(item, 'user_name', 256, index);
  if (userErr) return userErr;
  if (isSet(item.policy_id) && (typeof item.policy_id !== 'string' || !UUID_RE.test(item.policy_id))) {
    return `events[${index}].policy_id must be a valid id or null`;
  }
  if (typeof item.occurred_at !== 'string' || Number.isNaN(Date.parse(item.occurred_at))) {
    return `events[${index}].occurred_at must be a valid timestamp`;
  }
  return null;
}

function rejectUnknown(item, allowed, index) {
  for (const key of Object.keys(item)) {
    if (!allowed.has(key)) return `events[${index}].${key} is not an accepted field`;
  }
  return null;
}

function isPlainObject(item) {
  return item !== null && typeof item === 'object' && !Array.isArray(item);
}

// A finding's masked value must show it is masked -- a cheap last line of
// defence against an agent bug sending a raw value.
function looksMasked(v) {
  return v.includes('*') || /masked/i.test(v);
}

function validateClipboardFindings(findings, index) {
  if (!Array.isArray(findings) || findings.length === 0 || findings.length > 50) {
    return `events[${index}].findings must be an array of 1 to 50 findings`;
  }
  for (let j = 0; j < findings.length; j++) {
    const f = findings[j];
    const at = `events[${index}].findings[${j}]`;
    if (!isPlainObject(f)) return `${at} must be an object`;
    const keys = Object.keys(f).sort();
    if (keys.length !== FINDING_ITEM_KEYS.length || keys.some((k, i) => k !== FINDING_ITEM_KEYS[i])) {
      return `${at} must have exactly: ${FINDING_ITEM_KEYS.join(', ')}`;
    }
    if (!VALID_CLIPBOARD_DETECTORS.has(f.detector)) return `${at}.detector is not a clipboard detector`;
    if (!VALID_CLIPBOARD_CATEGORIES.has(f.category)) return `${at}.category is not a clipboard category`;
    if (typeof f.confidence !== 'number' || !(f.confidence >= 0 && f.confidence <= 1)) {
      return `${at}.confidence must be a number between 0 and 1`;
    }
    if (typeof f.masked_value !== 'string' || f.masked_value.length === 0 || f.masked_value.length > 128 || !looksMasked(f.masked_value)) {
      return `${at}.masked_value must be a masked string of at most 128 characters`;
    }
    if (typeof f.reason !== 'string' || f.reason.length === 0 || f.reason.length > 160) {
      return `${at}.reason must be a string of at most 160 characters`;
    }
  }
  return null;
}

function validateRiskReasons(reasons, index) {
  if (!Array.isArray(reasons) || reasons.length > 20) {
    return `events[${index}].risk_reasons must be an array of at most 20 reasons`;
  }
  for (let j = 0; j < reasons.length; j++) {
    const r = reasons[j];
    if (!isPlainObject(r) || Object.keys(r).length !== 2 || typeof r.code !== 'string' || !RISK_REASON_RE.test(r.code)
        || !Number.isInteger(r.points) || r.points < -100 || r.points > 100) {
      return `events[${index}].risk_reasons[${j}] must be {code: "kind:detail", points: integer -100..100}`;
    }
  }
  return null;
}

function validateContentMeta(meta, index) {
  if (!isSet(meta)) return null;
  const at = `events[${index}].content_meta`;
  if (!isPlainObject(meta)) return `${at} must be an object`;
  for (const key of Object.keys(meta)) {
    if (!CONTENT_META_KEYS.has(key)) return `${at}.${key} is not an accepted field`;
  }
  const int = (k, max) => !isSet(meta[k]) || (Number.isInteger(meta[k]) && meta[k] >= 0 && meta[k] <= max);
  if (!int('size_chars', 1_000_000) || !int('format_count', 1024) || !int('file_count', 10_000)
      || !int('image_width', 1_000_000) || !int('image_height', 1_000_000) || !int('image_bytes', 2 ** 40)) {
    return `${at} has an out-of-range number`;
  }
  for (const k of ['truncated', 'has_html', 'has_rtf']) {
    if (isSet(meta[k]) && typeof meta[k] !== 'boolean') return `${at}.${k} must be a boolean`;
  }
  if (isSet(meta.text_source) && !VALID_TEXT_SOURCES.has(meta.text_source)) return `${at}.text_source is not recognized`;
  if (isSet(meta.extraction_status) && !VALID_EXTRACTION_STATUSES.has(meta.extraction_status)) return `${at}.extraction_status is not recognized`;
  if (isSet(meta.image_format) && !VALID_IMAGE_FORMATS.has(meta.image_format)) return `${at}.image_format is not recognized`;
  if (isSet(meta.file_extensions)) {
    if (!Array.isArray(meta.file_extensions) || meta.file_extensions.length > 32
        || meta.file_extensions.some((e) => typeof e !== 'string' || !/^(?:[a-z0-9]{1,16}|\(none\))$/.test(e))) {
      return `${at}.file_extensions must be up to 32 lowercase extensions`;
    }
  }
  if (isSet(meta.file_names)) {
    if (!Array.isArray(meta.file_names) || meta.file_names.length > 32
        || meta.file_names.some((n) => typeof n !== 'string' || n.length === 0 || n.length > 260 || /[\\/:\0]/.test(n))) {
      return `${at}.file_names must be up to 32 base names (no paths)`;
    }
  }
  if (JSON.stringify(meta).length > 8192) return `${at} is too large`;
  return null;
}

function validateClipboardSecurityItem(item, index) {
  if (typeof item.event_id !== 'string' || !UUID_RE.test(item.event_id)) {
    return `events[${index}].event_id must be a uuid`;
  }
  if (!VALID_SECURITY_CONTENT_KINDS.has(item.content_kind)) {
    return `events[${index}].content_kind must be one of: ${[...VALID_SECURITY_CONTENT_KINDS].join(', ')}`;
  }
  if (!VALID_TEXT_TYPES.has(item.text_type)) return `events[${index}].text_type is not recognized`;
  if (!VALID_SENSITIVITIES.has(item.sensitivity)) return `events[${index}].sensitivity must be one of: ${[...VALID_SENSITIVITIES].join(', ')}`;
  if (!VALID_CLIPBOARD_DETECTORS.has(item.primary_detector)) return `events[${index}].primary_detector is not a clipboard detector`;
  const findingsErr = validateClipboardFindings(item.findings, index);
  if (findingsErr) return findingsErr;
  if (!item.findings.some((f) => f.detector === item.primary_detector)) {
    return `events[${index}].primary_detector must be one of the findings' detectors`;
  }
  if (typeof item.confidence !== 'number' || !(item.confidence >= 0 && item.confidence <= 1)) {
    return `events[${index}].confidence must be a number between 0 and 1`;
  }
  if (!Number.isInteger(item.risk_score) || item.risk_score < 0 || item.risk_score > 100) {
    return `events[${index}].risk_score must be an integer between 0 and 100`;
  }
  if (!VALID_RISK_BANDS.has(item.risk_band)) return `events[${index}].risk_band must be one of: ${[...VALID_RISK_BANDS].join(', ')}`;
  const reasonsErr = validateRiskReasons(item.risk_reasons, index);
  if (reasonsErr) return reasonsErr;

  const rule = DECISIONS[item.event_type];
  if (item.decision !== rule.decision) {
    return `events[${index}].decision must be "${rule.decision}" for a ${item.event_type} event`;
  }
  if (!rule.reasons.has(item.decision_reason)) {
    return `events[${index}].decision_reason must be one of: ${[...rule.reasons].join(', ')} for a ${item.event_type} event`;
  }

  if (item.event_type === 'copy') {
    for (const f of ['destination_process', 'destination_label', 'destination_category', 'paste_method']) {
      if (isSet(item[f])) return `events[${index}].${f} must not be set for a copy event`;
    }
  } else {
    const err = requiredString(item, 'destination_process', 260, index);
    if (err) return `${err} for a ${item.event_type} event`;
    const labelErr = optionalString(item, 'destination_label', 100, index);
    if (labelErr) return labelErr;
    if (!VALID_DESTINATION_CATEGORIES.has(item.destination_category)) {
      return `events[${index}].destination_category must be one of: ${[...VALID_DESTINATION_CATEGORIES].join(', ')}`;
    }
    if (!VALID_PASTE_METHODS.has(item.paste_method)) {
      return `events[${index}].paste_method must be one of: ${[...VALID_PASTE_METHODS].join(', ')}`;
    }
  }

  const hashErr = optionalString(item, 'policy_hash', 128, index);
  if (hashErr) return hashErr;
  const metaErr = validateContentMeta(item.content_meta, index);
  if (metaErr) return metaErr;

  const legacyErr = mustBeUnset(item, [...LEGACY_FINDING_FIELDS, 'has_checksum', 'checksum_valid'], index,
    'for a clipboard finding (findings carries the detail)');
  if (legacyErr) return legacyErr;

  return validateProvenance(item, index);
}

function validateClipboardEventItem(item, index) {
  if (!isPlainObject(item)) return `events[${index}] must be an object`;
  const unknown = rejectUnknown(item, CLIPBOARD_FIELDS, index);
  if (unknown) return unknown;

  if (!VALID_CLIPBOARD_EVENT_TYPES.has(item.event_type)) {
    return `events[${index}].event_type must be one of: ${[...VALID_CLIPBOARD_EVENT_TYPES].join(', ')}`;
  }
  if (item.finding_kind === 'clipboard') {
    return validateClipboardSecurityItem(item, index);
  }
  // Older agents: one PII / URL finding per row; none of the 0037 fields.
  const securityErr = mustBeUnset(item, SECURITY_FIELDS, index, `for a ${item.finding_kind} finding`);
  if (securityErr) return securityErr;

  if (!VALID_CLIPBOARD_CONTENT_KINDS.has(item.content_kind)) {
    return `events[${index}].content_kind must be one of: ${[...VALID_CLIPBOARD_CONTENT_KINDS].join(', ')}`;
  }

  const findingErr = validateFinding(item, index);
  if (findingErr) return findingErr;

  if (item.event_type === 'copy') {
    if (isSet(item.destination_process) || isSet(item.destination_label)) {
      return `events[${index}].destination_process/destination_label must not be set for a copy event`;
    }
  } else {
    if (item.finding_kind !== 'pii') {
      return `events[${index}].finding_kind must be "pii" for a ${item.event_type} event`;
    }
    const err = requiredString(item, 'destination_process', 260, index);
    if (err) return `${err} for a ${item.event_type} event`;
    const labelErr = optionalString(item, 'destination_label', 100, index);
    if (labelErr) return labelErr;
  }

  if (item.content_kind === 'files') {
    if (item.finding_kind !== 'pii') {
      return `events[${index}].finding_kind must be "pii" when content_kind is "files"`;
    }
    const err = requiredString(item, 'file_name', 260, index);
    if (err) return `${err} when content_kind is "files"`;
    if (/[\\/]/.test(item.file_name)) {
      return `events[${index}].file_name must be a base name, not a path`;
    }
  } else if (isSet(item.file_name)) {
    return `events[${index}].file_name must not be set when content_kind is "text"`;
  }

  return validateProvenance(item, index);
}

function validateScreenTextEventItem(item, index) {
  if (!isPlainObject(item)) return `events[${index}] must be an object`;
  const unknown = rejectUnknown(item, SCREEN_TEXT_FIELDS, index);
  if (unknown) return unknown;

  const findingErr = validateFinding(item, index);
  if (findingErr) return findingErr;

  const fgErr = optionalString(item, 'foreground_process', 260, index);
  if (fgErr) return fgErr;

  return validateProvenance(item, index);
}

function findingColumns(item) {
  const pii = item.finding_kind === 'pii';
  return {
    finding_kind: item.finding_kind,
    detection_type: pii ? item.detection_type : null,
    rule_name: pii ? item.rule_name ?? null : null,
    masked_value: pii ? item.masked_value : null,
    confidence: item.confidence ?? null,
    risk_score: item.risk_score ?? null,
    has_checksum: pii ? item.has_checksum ?? false : false,
    checksum_valid: pii ? item.checksum_valid ?? false : false,
    host: pii ? null : item.host,
    match_type: pii ? null : item.match_type,
    blocklist_source: pii ? null : item.blocklist_source ?? null,
    matched_brand: pii ? null : item.matched_brand ?? null,
  };
}

function provenanceColumns(item) {
  return {
    windows_session_id: item.windows_session_id ?? null,
    user_name: item.user_name ?? null,
    policy_id: item.policy_id ?? null,
    occurred_at: item.occurred_at,
  };
}

// Every clipboard_events row carries the same column set, so a batch mixing
// clipboard-security rows and older agents' rows is one uniform insert.
const CLIPBOARD_SECURITY_NULLS = Object.fromEntries(SECURITY_FIELDS.map((f) => [f, null]));
const LEGACY_FINDING_NULLS = {
  detection_type: null, rule_name: null, masked_value: null, has_checksum: false, checksum_valid: false,
  host: null, match_type: null, blocklist_source: null, matched_brand: null, file_name: null,
};

// endpointId always comes from the authenticated bearer token, never the body.
function toClipboardRow(endpointId, item) {
  const paste = item.event_type !== 'copy';
  if (item.finding_kind === 'clipboard') {
    return {
      ...LEGACY_FINDING_NULLS,
      endpoint_id: endpointId,
      event_id: item.event_id,
      event_type: item.event_type,
      content_kind: item.content_kind,
      finding_kind: 'clipboard',
      text_type: item.text_type,
      sensitivity: item.sensitivity,
      primary_detector: item.primary_detector,
      // Rebuilt from the validated keys only.
      findings: item.findings.map((f) => ({
        detector: f.detector, category: f.category, confidence: f.confidence, masked_value: f.masked_value, reason: f.reason,
      })),
      confidence: item.confidence,
      risk_score: item.risk_score,
      risk_band: item.risk_band,
      risk_reasons: item.risk_reasons.map((r) => ({ code: r.code, points: r.points })),
      decision: item.decision,
      decision_reason: item.decision_reason,
      destination_process: paste ? item.destination_process : null,
      destination_label: paste ? item.destination_label ?? null : null,
      destination_category: paste ? item.destination_category : null,
      paste_method: paste ? item.paste_method : null,
      policy_hash: item.policy_hash ?? null,
      content_meta: item.content_meta ?? null,
      ...provenanceColumns(item),
    };
  }
  return {
    ...CLIPBOARD_SECURITY_NULLS,
    endpoint_id: endpointId,
    event_type: item.event_type,
    content_kind: item.content_kind,
    ...findingColumns(item),
    file_name: item.content_kind === 'files' ? item.file_name : null,
    destination_process: paste ? item.destination_process : null,
    destination_label: paste ? item.destination_label ?? null : null,
    ...provenanceColumns(item),
  };
}

function toScreenTextRow(endpointId, item) {
  return {
    endpoint_id: endpointId,
    ...findingColumns(item),
    foreground_process: item.foreground_process ?? null,
    ...provenanceColumns(item),
  };
}

module.exports = {
  MAX_EVENTS_PER_BATCH,
  validateClipboardEventItem,
  validateScreenTextEventItem,
  toClipboardRow,
  toScreenTextRow,
};
