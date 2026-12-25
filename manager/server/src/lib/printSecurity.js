// Print security (migration 0038): print_config validation and the
// agent's print event shape. Every list mirrors the agent
// (agent/Services/PrintSecurity.cs, PrintSensitiveDetector.cs,
// PrintContentInspector.cs) and the CHECKs / functions in 0038.
//
// Two event shapes are accepted on POST /api/agents/print-events:
//   * the 0012 shape from older agents (outcome blocked/attempted, document,
//     printer, user, pages, time) -- stored exactly as before;
//   * the print-security shape (event_id + everything below), ingested
//     idempotently by event_id.
// Findings are masked values only; document text, spool data, raw secrets
// and file paths are refused.

const { maskTitle } = require('./printTitle');

const PRINT_POLICY_TYPES = ['monitor_printing', 'block_sensitive_printing'];

const PRINT_DETECTORS = [
  'card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'password', 'connection_string', 'api_key',
  'secret', 'jwt', 'bearer_token', 'private_key',
];
const PRINT_CATEGORIES = ['financial', 'identity', 'contact', 'credentials', 'secrets'];
const PRINT_DESTINATIONS = ['local_physical', 'network', 'file', 'pdf_virtual', 'xps_virtual', 'other_virtual', 'unknown'];
const PRINT_ACTIONS = ['allow', 'block'];
const PRINT_OUTCOMES = ['allowed', 'blocked', 'attempted'];
const LEGACY_OUTCOMES = ['blocked', 'attempted'];
const PRINT_DECISION_REASONS = [
  'legacy_block_all', 'blocked_printer', 'blocked_user', 'blocked_app', 'blocked_destination', 'sensitive_content',
  'suspicious_content', 'unclassified_content', 'allowed_printer', 'allowed_user', 'allowed_app', 'allowed_destination',
  'default_allow', 'default_block',
];
const PRINT_ENFORCEMENT_RESULTS = ['not_requested', 'succeeded', 'failed', 'unconfirmed', 'too_late'];
const PRINT_HOLD_RESULTS = ['none', 'released', 'release_failed', 'hold_failed', 'deleted'];
const PRINT_INSPECTION_STATUSES = [
  'inspected', 'partially_inspected', 'unsupported_format', 'source_unavailable', 'inspection_failed', 'not_enabled',
];
const PRINT_VERDICTS = ['sensitive', 'suspicious', 'low_risk', 'clean', 'unclassified'];
const PRINT_LIFECYCLES = ['spooling', 'queued', 'paused', 'printing', 'printed', 'deleting', 'error', 'gone'];
const PRINT_POLICY_SOURCES = ['monitor_printing', 'block_sensitive_printing', 'block_printing'];
const SPOOL_FORMATS = ['xps', 'emf_spool', 'emf', 'pdf', 'postscript', 'pcl', 'pjl', 'text', 'unknown'];
const DESTINATION_CONFIDENCE = ['high', 'medium', 'low'];
const MAX_LIST = 200;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const USER_RE = /^[A-Za-z0-9._$@*\\ -]+$/;
// Shown by the API and the console wherever application rules come up.
const APP_RULES_UNSUPPORTED =
  'Windows does not report which application submitted a print job, so application rules cannot be enforced';

const REASON_CODE_RE = /^[a-z_]{1,24}:[a-z0-9_]{1,40}$/;

function bandOf(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

// ---------------------------------------------------------------------------
// print_config
// ---------------------------------------------------------------------------

function validateStringList(key, raw, { maxLen, re }) {
  if (raw === undefined || raw === null) return { value: undefined };
  if (!Array.isArray(raw)) return { error: `print_config.${key} must be an array` };
  if (raw.length > MAX_LIST) return { error: `print_config.${key} must have at most ${MAX_LIST} entries` };
  const out = [];
  for (const entry of raw) {
    const v = typeof entry === 'string' ? entry.trim() : null;
    if (!v || v.length > maxLen || CONTROL_RE.test(v) || (re && !re.test(v))) {
      return { error: `print_config.${key} contains an invalid entry: ${String(entry).slice(0, 80)}` };
    }
    if (!out.includes(v)) out.push(v);
  }
  return { value: out };
}

// Returns { error } or { value } (null / {} -> null: nothing stored).
function validatePrintConfig(rawConfig) {
  if (rawConfig === undefined || rawConfig === null) return { value: null };
  if (typeof rawConfig !== 'object' || Array.isArray(rawConfig)) return { error: 'print_config must be an object' };
  const allowed = new Set([
    'inspect_content', 'detectors', 'min_confidence', 'block_min_risk', 'alert_min_risk', 'sensitive_action',
    'suspicious_action', 'unclassified_action', 'default_action', 'allow_rules_override_sensitive', 'allowed_printers',
    'blocked_printers', 'allowed_users', 'blocked_users', 'allowed_apps', 'blocked_apps', 'allowed_destinations',
    'blocked_destinations', 'hold_jobs_for_inspection', 'max_inspect_mb', 'inspect_timeout_seconds',
  ]);
  for (const key of Object.keys(rawConfig)) {
    if (!allowed.has(key)) return { error: `print_config.${key} is not a recognized setting` };
  }

  const value = {};
  for (const key of ['inspect_content', 'allow_rules_override_sensitive', 'hold_jobs_for_inspection']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (typeof v !== 'boolean') return { error: `print_config.${key} must be a boolean` };
    value[key] = v;
  }

  const { detectors } = rawConfig;
  if (detectors !== undefined && detectors !== null) {
    if (!Array.isArray(detectors)) return { error: 'print_config.detectors must be an array' };
    for (const d of detectors) {
      if (!PRINT_DETECTORS.includes(d)) return { error: `print_config.detectors contains an invalid value: ${String(d).slice(0, 80)}` };
    }
    if (detectors.length === 0) return { error: 'print_config.detectors must enable at least one detector (or be omitted for all)' };
    value.detectors = [...new Set(detectors)];
  }

  const minConfidence = rawConfig.min_confidence;
  if (minConfidence !== undefined && minConfidence !== null) {
    if (typeof minConfidence !== 'number' || !Number.isFinite(minConfidence) || minConfidence < 0 || minConfidence > 1) {
      return { error: 'print_config.min_confidence must be a number between 0 and 1' };
    }
    value.min_confidence = Math.round(minConfidence * 100) / 100;
  }

  for (const [key, min, max] of [['block_min_risk', 0, 100], ['alert_min_risk', 0, 100], ['max_inspect_mb', 1, 200], ['inspect_timeout_seconds', 5, 120]]) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (!Number.isInteger(v) || v < min || v > max) return { error: `print_config.${key} must be an integer between ${min} and ${max}` };
    value[key] = v;
  }
  const blockRisk = value.block_min_risk ?? 50;
  const alertRisk = value.alert_min_risk ?? 25;
  if (alertRisk > blockRisk) {
    return { error: 'print_config.alert_min_risk must not be greater than block_min_risk' };
  }

  for (const key of ['sensitive_action', 'suspicious_action', 'unclassified_action', 'default_action']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (!PRINT_ACTIONS.includes(v)) return { error: `print_config.${key} must be one of: ${PRINT_ACTIONS.join(', ')}` };
    value[key] = v;
  }

  // Application rules are refused: Windows does not report which
  // application submitted a print job, so the agent could never enforce
  // them (an empty list is harmless and dropped).
  for (const key of ['allowed_apps', 'blocked_apps']) {
    const v = rawConfig[key];
    if (v === undefined || v === null || (Array.isArray(v) && v.length === 0)) continue;
    return { error: `print_config.${key} is not supported: ${APP_RULES_UNSUPPORTED}` };
  }

  const lists = [
    ['allowed_printers', { maxLen: 260 }],
    ['blocked_printers', { maxLen: 260 }],
    ['allowed_users', { maxLen: 104, re: USER_RE }],
    ['blocked_users', { maxLen: 104, re: USER_RE }],
  ];
  for (const [key, opts] of lists) {
    const result = validateStringList(key, rawConfig[key], opts);
    if (result.error) return result;
    if (result.value !== undefined && result.value.length > 0) value[key] = result.value;
  }

  for (const key of ['allowed_destinations', 'blocked_destinations']) {
    const v = rawConfig[key];
    if (v === undefined || v === null) continue;
    if (!Array.isArray(v)) return { error: `print_config.${key} must be an array` };
    for (const d of v) {
      if (!PRINT_DESTINATIONS.includes(d)) return { error: `print_config.${key} contains an invalid destination: ${String(d).slice(0, 80)}` };
    }
    if (v.length > 0) value[key] = [...new Set(v)];
  }

  return { value: Object.keys(value).length === 0 ? null : value };
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

const LEGACY_FIELDS = new Set(['outcome', 'document_name', 'printer_name', 'user_name', 'page_count', 'occurred_at']);
const SECURITY_FIELDS = new Set([
  ...LEGACY_FIELDS, 'event_id', 'job_key', 'job_id', 'lifecycle', 'decision', 'decision_reason', 'matched_rule',
  'would_block', 'policy_source', 'policy_hash', 'policy_id', 'enforcement_result', 'enforcement_detail',
  'possible_leakage', 'hold_result', 'destination_type', 'destination_confidence', 'destination_evidence',
  'printer_meta', 'document_meta', 'user_context', 'inspection_status', 'inspection_detail', 'findings', 'verdict',
  'confidence', 'risk_score', 'risk_band', 'risk_reasons', 'submitted_at', 'observed_at',
]);
const PRINTER_META_KEYS = {
  printer_id: 'string', server_name: 'string?', share_name: 'string?', port_name: 'string?', port_monitor: 'string?',
  driver_name: 'string?', datatype: 'string?', is_network: 'boolean', is_shared: 'boolean', is_local: 'boolean',
  starts_after_last_page: 'boolean', metadata_status: 'string', metadata_error: 'string?',
};
const DOCUMENT_META_KEYS = {
  size_bytes: 'int?', total_pages: 'int?', pages_printed: 'int?', copies: 'int?', datatype: 'string?',
  spool_format: 'string?', source_path_status: 'string', title_available: 'boolean',
};
const USER_CONTEXT_KEYS = {
  user_name: 'string?', submitting_machine: 'string?', session_id: 'int?', session_attribution: 'string',
  application: 'string?', application_attribution: 'string',
};

function isStr(v, max) {
  return typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v);
}

function optStr(item, key, max, index) {
  const v = item[key];
  if (v === undefined || v === null) return null;
  return isStr(v, max) ? null : `events[${index}].${key} must be a string of at most ${max} characters or null`;
}

function checkMeta(obj, spec, name, index) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return `events[${index}].${name} must be an object`;
  for (const key of Object.keys(obj)) {
    if (!(key in spec)) return `events[${index}].${name}.${key} is not an accepted field`;
  }
  for (const [key, type] of Object.entries(spec)) {
    const v = obj[key];
    const optional = type.endsWith('?');
    const base = type.replace('?', '');
    if (v === undefined || v === null) {
      if (!optional) return `events[${index}].${name}.${key} is required`;
      continue;
    }
    if (base === 'string' && !isStr(v, 300)) return `events[${index}].${name}.${key} must be a string`;
    if (base === 'boolean' && typeof v !== 'boolean') return `events[${index}].${name}.${key} must be a boolean`;
    if (base === 'int' && (!Number.isInteger(v) || v < 0)) return `events[${index}].${name}.${key} must be a non-negative integer`;
  }
  return null;
}

// Masked values only: they show they are masked and hold no long digit run.
function isMasked(v) {
  return typeof v === 'string' && v.length >= 1 && v.length <= 128 && !CONTROL_RE.test(v)
    && (v.includes('*') || /masked/i.test(v)) && !/\d{9,}/.test(v);
}

function validateFindings(findings, index) {
  if (!Array.isArray(findings) || findings.length > 50) return `events[${index}].findings must be an array of at most 50 findings`;
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const at = `events[${index}].findings[${i}]`;
    if (!f || typeof f !== 'object' || Array.isArray(f)) return `${at} must be an object`;
    const keys = Object.keys(f).sort().join(',');
    if (keys !== 'category,confidence,count,detector,masked_value,reason') {
      return `${at} must have exactly detector, category, confidence, masked_value, count, reason`;
    }
    if (!PRINT_DETECTORS.includes(f.detector)) return `${at}.detector is not a print detector`;
    if (!PRINT_CATEGORIES.includes(f.category)) return `${at}.category is not a print category`;
    if (typeof f.confidence !== 'number' || f.confidence < 0 || f.confidence > 1) return `${at}.confidence must be between 0 and 1`;
    if (!Number.isInteger(f.count) || f.count < 1 || f.count > 1000000) return `${at}.count must be a positive integer`;
    if (!isMasked(f.masked_value)) return `${at}.masked_value must be a masked value (never raw content)`;
    if (!isStr(f.reason, 160) || !f.reason) return `${at}.reason must be a short string`;
  }
  return null;
}

function validateRiskReasons(reasons, index) {
  if (!Array.isArray(reasons) || reasons.length > 20) return `events[${index}].risk_reasons must be an array of at most 20 reasons`;
  for (let i = 0; i < reasons.length; i++) {
    const r = reasons[i];
    const at = `events[${index}].risk_reasons[${i}]`;
    if (!r || typeof r !== 'object' || Object.keys(r).sort().join(',') !== 'code,description,points') {
      return `${at} must have exactly code, points, description`;
    }
    if (typeof r.code !== 'string' || !REASON_CODE_RE.test(r.code)) return `${at}.code is invalid`;
    if (!Number.isInteger(r.points) || r.points < -100 || r.points > 100) return `${at}.points must be an integer between -100 and 100`;
    if (!isStr(r.description, 160) || !r.description) return `${at}.description must be a short string`;
  }
  return null;
}

function validateLegacy(item, index) {
  const { outcome, document_name: documentName, printer_name: printerName, user_name: userName, page_count: pageCount, occurred_at: occurredAt } = item;
  if (!outcome || !LEGACY_OUTCOMES.includes(outcome)) {
    return `events[${index}].outcome must be one of: ${LEGACY_OUTCOMES.join(', ')}`;
  }
  if (!printerName || typeof printerName !== 'string') return `events[${index}].printer_name is required`;
  if (documentName !== undefined && documentName !== null && typeof documentName !== 'string') {
    return `events[${index}].document_name must be a string or null`;
  }
  if (userName !== undefined && userName !== null && typeof userName !== 'string') {
    return `events[${index}].user_name must be a string or null`;
  }
  if (pageCount !== undefined && pageCount !== null && (!Number.isInteger(pageCount) || pageCount < 0)) {
    return `events[${index}].page_count must be a non-negative integer or null`;
  }
  if (!occurredAt || Number.isNaN(Date.parse(occurredAt))) return `events[${index}].occurred_at must be a valid timestamp`;
  return null;
}

function oneOf(item, key, list, index) {
  return list.includes(item[key]) ? null : `events[${index}].${key} must be one of: ${list.join(', ')}`;
}

// Returns an error string or null.
function validatePrintEventItem(item, index) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return `events[${index}] must be an object`;
  const isSecurity = item.event_id !== undefined && item.event_id !== null;
  const accepted = isSecurity ? SECURITY_FIELDS : LEGACY_FIELDS;
  for (const key of Object.keys(item)) {
    if (!accepted.has(key)) {
      // A key from the new shape on an event without event_id, or an unknown key (e.g. document text).
      if (item[key] === null || item[key] === undefined) continue;
      return SECURITY_FIELDS.has(key)
        ? `events[${index}].${key} requires event_id (print security event)`
        : `events[${index}].${key} is not an accepted field`;
    }
  }
  if (!isSecurity) return validateLegacy(item, index);

  if (typeof item.event_id !== 'string' || !UUID_RE.test(item.event_id)) return `events[${index}].event_id must be a UUID`;
  if (!PRINT_OUTCOMES.includes(item.outcome)) return `events[${index}].outcome must be one of: ${PRINT_OUTCOMES.join(', ')}`;
  if (!isStr(item.printer_name, 260) || !item.printer_name) return `events[${index}].printer_name is required`;
  for (const [key, max] of [['document_name', 260], ['user_name', 256], ['matched_rule', 300], ['policy_hash', 128],
    ['enforcement_detail', 300], ['destination_evidence', 300], ['inspection_detail', 300]]) {
    const err = optStr(item, key, max, index);
    if (err) return err;
  }
  if (!isStr(item.job_key, 400) || !item.job_key) return `events[${index}].job_key is required`;
  if (item.job_id !== undefined && item.job_id !== null && (!Number.isInteger(item.job_id) || item.job_id < 0)) {
    return `events[${index}].job_id must be a non-negative integer`;
  }
  if (item.page_count !== undefined && item.page_count !== null && (!Number.isInteger(item.page_count) || item.page_count < 0)) {
    return `events[${index}].page_count must be a non-negative integer or null`;
  }
  for (const [key, list] of [['lifecycle', PRINT_LIFECYCLES], ['decision', PRINT_ACTIONS], ['decision_reason', PRINT_DECISION_REASONS],
    ['policy_source', PRINT_POLICY_SOURCES], ['enforcement_result', PRINT_ENFORCEMENT_RESULTS], ['hold_result', PRINT_HOLD_RESULTS],
    ['destination_type', PRINT_DESTINATIONS], ['destination_confidence', DESTINATION_CONFIDENCE],
    ['inspection_status', PRINT_INSPECTION_STATUSES], ['verdict', PRINT_VERDICTS]]) {
    const err = oneOf(item, key, list, index);
    if (err) return err;
  }
  if (typeof item.would_block !== 'boolean') return `events[${index}].would_block must be a boolean`;
  if (typeof item.possible_leakage !== 'boolean') return `events[${index}].possible_leakage must be a boolean`;
  if (item.policy_id !== undefined && item.policy_id !== null && (typeof item.policy_id !== 'string' || !UUID_RE.test(item.policy_id))) {
    return `events[${index}].policy_id must be a UUID or null`;
  }
  for (const key of ['occurred_at', 'observed_at']) {
    if (!item[key] || Number.isNaN(Date.parse(item[key]))) return `events[${index}].${key} must be a valid timestamp`;
  }
  if (item.submitted_at !== undefined && item.submitted_at !== null && Number.isNaN(Date.parse(item.submitted_at))) {
    return `events[${index}].submitted_at must be a valid timestamp or null`;
  }

  let err = checkMeta(item.printer_meta, PRINTER_META_KEYS, 'printer_meta', index)
    || checkMeta(item.document_meta, DOCUMENT_META_KEYS, 'document_meta', index)
    || checkMeta(item.user_context, USER_CONTEXT_KEYS, 'user_context', index);
  if (err) return err;
  if (item.document_meta.spool_format != null && !SPOOL_FORMATS.includes(item.document_meta.spool_format)) {
    return `events[${index}].document_meta.spool_format is not a known spool format`;
  }
  if (item.document_meta.source_path_status !== 'not_provided_by_spooler') {
    return `events[${index}].document_meta.source_path_status must be not_provided_by_spooler`;
  }
  // No application was attributed (the spooler never reports one), so a
  // decision can't rest on an application rule.
  const appDecision = item.decision_reason === 'blocked_app' || item.decision_reason === 'allowed_app'
    || (typeof item.matched_rule === 'string' && item.matched_rule.startsWith('app:'));
  if (appDecision && !item.user_context.application) {
    return `events[${index}] cites an application rule but no application was attributed`;
  }

  err = validateFindings(item.findings, index) || validateRiskReasons(item.risk_reasons, index);
  if (err) return err;
  if (typeof item.confidence !== 'number' || item.confidence < 0 || item.confidence > 1) return `events[${index}].confidence must be between 0 and 1`;
  if (!Number.isInteger(item.risk_score) || item.risk_score < 0 || item.risk_score > 100) return `events[${index}].risk_score must be an integer 0-100`;
  if (item.risk_band !== bandOf(item.risk_score)) return `events[${index}].risk_band must be ${bandOf(item.risk_score)} for risk_score ${item.risk_score}`;
  if (item.findings.length === 0 && (item.risk_score !== 0 || !['clean', 'unclassified'].includes(item.verdict))) {
    return `events[${index}] without findings must have risk_score 0 and verdict clean or unclassified`;
  }

  // Outcome / decision / enforcement agree (same rule as 0038's CHECK).
  const { outcome, decision, enforcement_result: enf, would_block: would, possible_leakage: leak } = item;
  const consistent =
    (outcome === 'allowed' && enf === 'not_requested' && leak === false && (decision === 'allow' || would === true))
    || (outcome === 'blocked' && decision === 'block' && would === false && enf === 'succeeded' && leak === false)
    || (outcome === 'attempted' && decision === 'block' && would === false && ['failed', 'unconfirmed', 'too_late'].includes(enf) && leak === true);
  if (!consistent) {
    return `events[${index}]: outcome ${outcome} is inconsistent with decision ${decision} / enforcement_result ${enf} / would_block / possible_leakage`;
  }
  return null;
}

function toPrintRow(endpointId, item) {
  const row = {
    endpoint_id: endpointId,
    outcome: item.outcome,
    document_name: maskTitle(item.document_name) || null,
    printer_name: item.printer_name,
    user_name: item.user_name || null,
    page_count: item.page_count ?? null,
    occurred_at: item.occurred_at,
  };
  if (item.event_id === undefined || item.event_id === null) return row;
  return {
    ...row,
    event_id: item.event_id,
    job_key: item.job_key,
    job_id: item.job_id ?? null,
    lifecycle: item.lifecycle,
    decision: item.decision,
    decision_reason: item.decision_reason,
    matched_rule: item.matched_rule ?? null,
    would_block: item.would_block,
    policy_source: item.policy_source,
    policy_hash: item.policy_hash ?? null,
    policy_id: item.policy_id ?? null,
    enforcement_result: item.enforcement_result,
    enforcement_detail: item.enforcement_detail ?? null,
    possible_leakage: item.possible_leakage,
    hold_result: item.hold_result,
    destination_type: item.destination_type,
    destination_confidence: item.destination_confidence,
    destination_evidence: item.destination_evidence ?? null,
    printer_meta: item.printer_meta,
    document_meta: item.document_meta,
    user_context: item.user_context,
    inspection_status: item.inspection_status,
    inspection_detail: item.inspection_detail ?? null,
    findings: item.findings,
    verdict: item.verdict,
    confidence: Math.round(item.confidence * 100) / 100,
    risk_score: item.risk_score,
    risk_band: item.risk_band,
    risk_reasons: item.risk_reasons,
    submitted_at: item.submitted_at ?? null,
    observed_at: item.observed_at,
  };
}

module.exports = {
  PRINT_POLICY_TYPES,
  PRINT_DETECTORS,
  PRINT_CATEGORIES,
  PRINT_DESTINATIONS,
  PRINT_ACTIONS,
  PRINT_OUTCOMES,
  PRINT_DECISION_REASONS,
  PRINT_ENFORCEMENT_RESULTS,
  PRINT_INSPECTION_STATUSES,
  PRINT_VERDICTS,
  APP_RULES_UNSUPPORTED,
  validatePrintConfig,
  validatePrintEventItem,
  toPrintRow,
  bandOf,
};
