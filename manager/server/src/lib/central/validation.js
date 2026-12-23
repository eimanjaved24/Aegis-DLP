// Central Security Event Processing Engine, Phase 1: canonical event validation.
//
// The normalizers produce valid events by construction; this is the strict
// gate in front of persistence (and the rule set a later source or a
// regression has to pass). It mirrors the CHECK constraints of migration
// 0069, so a row that passes here is not refused by the database, and a bug
// in a normalizer becomes a counted rejection instead of a failed batch.
//
// validateCanonicalEvent() never throws:
//   { ok: true } | { ok: false, errors: [{ field, code }] }

const {
  SOURCE_TABLES, MODULES_FOR_TABLE, ATTRIBUTIONS, ATTRIBUTION_BASES, CLASSIFICATIONS, SEVERITIES, RISK_BANDS,
  FORBIDDEN_METADATA_KEYS, EVENT_FIELDS, MAX_METADATA_BYTES, MAX_INDICATORS, MAX_FLAGS,
} = require('./constants');
const { UUID_RE, ipAddress } = require('./util');
const { MIN_PLAUSIBLE_TIME_MS, MAX_FUTURE_SKEW_MS } = require('../ueba/constants');

const FIELD_SET = new Set(EVENT_FIELDS);
const FORBIDDEN = new Set(FORBIDDEN_METADATA_KEYS);
const SID_RE = /^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$/;

const isStr = (v) => typeof v === 'string';
const isInt = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
const isUuid = (v) => isStr(v) && UUID_RE.test(v);

function parseTs(v) {
  if (!isStr(v)) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

function validateCanonicalEvent(e, ctx = {}) {
  try {
    return validateUnsafe(e, ctx);
  } catch (_) {
    // Contract: never throws. An event that breaks the validator itself
    // (hostile getter, exotic object) is simply not valid.
    return { ok: false, errors: [{ field: '(event)', code: 'unreadable' }] };
  }
}

function validateUnsafe(e, ctx) {
  const now = ctx.now || new Date();
  const errors = [];
  const bad = (field, code) => errors.push({ field, code });

  if (!e || typeof e !== 'object' || Array.isArray(e)) return { ok: false, errors: [{ field: '(event)', code: 'not_an_object' }] };

  for (const k of Object.keys(e)) if (!FIELD_SET.has(k)) bad(k, 'unknown_field');

  // identity of the event and its source
  if (!isUuid(e.event_id)) bad('event_id', 'invalid_uuid');
  if (!isInt(e.schema_version, 1, 32767)) bad('schema_version', 'invalid');
  if (!isInt(e.normalizer_version, 1, 32767)) bad('normalizer_version', 'invalid');
  if (!isStr(e.source_table) || !Object.hasOwn(SOURCE_TABLES, e.source_table)) bad('source_table', 'unknown_source_table');
  else if (!(MODULES_FOR_TABLE[e.source_table] || []).includes(e.source_module)) bad('source_module', 'module_not_valid_for_table');
  if (!isUuid(e.source_row_id)) bad('source_row_id', 'invalid_uuid');
  if (e.source_event_id !== null && e.source_event_id !== undefined && !isUuid(e.source_event_id)) bad('source_event_id', 'invalid_uuid');
  if (!isStr(e.event_type) || e.event_type.length > 64 || !/^[a-z0-9_]+(\.[a-z0-9_]+)+$/.test(e.event_type)) bad('event_type', 'invalid');
  if (!isUuid(e.endpoint_id)) bad('endpoint_id', 'invalid_uuid');

  // time
  const ts = parseTs(e.event_timestamp);
  if (!ts) bad('event_timestamp', 'invalid');
  else if (ts.getTime() < MIN_PLAUSIBLE_TIME_MS) bad('event_timestamp', 'implausible');
  else if (ts.getTime() > now.getTime() + MAX_FUTURE_SKEW_MS) bad('event_timestamp', 'in_the_future');
  if (e.ingestion_timestamp !== null && e.ingestion_timestamp !== undefined) {
    const it = parseTs(e.ingestion_timestamp);
    if (!it) bad('ingestion_timestamp', 'invalid');
    else if (it.getTime() < MIN_PLAUSIBLE_TIME_MS) bad('ingestion_timestamp', 'implausible');
    else if (it.getTime() > now.getTime() + MAX_FUTURE_SKEW_MS) bad('ingestion_timestamp', 'in_the_future');
  }

  // attribution: all-or-nothing and consistent (mirrors the table's CHECKs)
  const basis = ATTRIBUTION_BASES[e.attribution_basis];
  if (!ATTRIBUTIONS.includes(e.user_attribution)) bad('user_attribution', 'invalid');
  if (!basis) bad('attribution_basis', 'invalid');
  else if (basis.attribution !== e.user_attribution) bad('attribution_basis', 'inconsistent_with_attribution');
  else if (basis.confidence !== e.attribution_confidence) bad('attribution_confidence', 'inconsistent_with_basis');
  const hasUser = e.user_id !== null && e.user_id !== undefined;
  if (hasUser && (!isStr(e.user_id) || e.user_id.length < 1 || e.user_id.length > 256)) bad('user_id', 'invalid');
  if (['confirmed', 'inferred'].includes(e.user_attribution) && !hasUser) bad('user_id', 'required_for_attribution');
  if (['device_level', 'unresolved'].includes(e.user_attribution) && (hasUser || (e.user_sid !== null && e.user_sid !== undefined))) {
    bad('user_id', 'not_allowed_without_attribution');
  }
  if (e.user_sid !== null && e.user_sid !== undefined && (!isStr(e.user_sid) || !SID_RE.test(e.user_sid))) bad('user_sid', 'invalid');
  if (e.windows_session_id !== null && e.windows_session_id !== undefined && !isInt(e.windows_session_id, 0, 65535)) bad('windows_session_id', 'invalid');

  // process
  if (e.process_id !== null && e.process_id !== undefined && !isInt(e.process_id, 0, 2147483647)) bad('process_id', 'invalid');
  if (e.process_name !== null && e.process_name !== undefined
    && (!isStr(e.process_name) || e.process_name.length < 1 || e.process_name.length > 260 || /[\\/]/.test(e.process_name))) {
    bad('process_name', 'invalid_or_contains_path');
  }

  // file identity
  if (e.file_content_hash !== null && e.file_content_hash !== undefined && !(isStr(e.file_content_hash) && /^[0-9a-f]{64}$/.test(e.file_content_hash))) bad('file_content_hash', 'invalid');
  if (e.file_path_hash !== null && e.file_path_hash !== undefined && !(isStr(e.file_path_hash) && /^fp1-[0-9a-f]{32}$/.test(e.file_path_hash))) bad('file_path_hash', 'invalid');
  if (e.file_extension !== null && e.file_extension !== undefined && !(isStr(e.file_extension) && /^[a-z0-9_+-]{1,32}$/.test(e.file_extension))) bad('file_extension', 'invalid');
  if (e.file_location_type !== null && e.file_location_type !== undefined && !(isStr(e.file_location_type) && /^[a-z0-9_]{1,32}$/.test(e.file_location_type))) bad('file_location_type', 'invalid');

  // network identity
  for (const f of ['source_address', 'destination_address']) {
    if (e[f] !== null && e[f] !== undefined && ipAddress(e[f]) !== e[f]) bad(f, 'invalid_ip');
  }
  for (const f of ['source_port', 'destination_port']) {
    if (e[f] !== null && e[f] !== undefined && !isInt(e[f], 0, 65535)) bad(f, 'invalid_port');
  }
  if (e.destination_host !== null && e.destination_host !== undefined
    && (!isStr(e.destination_host) || e.destination_host.length < 1 || e.destination_host.length > 253 || e.destination_host !== e.destination_host.toLowerCase())) {
    bad('destination_host', 'invalid');
  }

  // what the source reported
  if (e.classification !== null && e.classification !== undefined && !CLASSIFICATIONS.includes(e.classification)) bad('classification', 'invalid');
  if (e.source_risk_score !== null && e.source_risk_score !== undefined && !isInt(e.source_risk_score, 0, 100)) bad('source_risk_score', 'out_of_range');
  if (e.source_risk_band !== null && e.source_risk_band !== undefined && !RISK_BANDS.includes(e.source_risk_band)) bad('source_risk_band', 'invalid');
  if (e.source_decision !== null && e.source_decision !== undefined && !(isStr(e.source_decision) && /^[a-z0-9_]{1,32}$/.test(e.source_decision))) bad('source_decision', 'invalid');
  if (e.severity !== null && e.severity !== undefined && !SEVERITIES.includes(e.severity)) bad('severity', 'invalid');
  if (e.correlation_id !== null && e.correlation_id !== undefined && !isUuid(e.correlation_id)) bad('correlation_id', 'invalid_uuid');

  if (!Array.isArray(e.risk_indicators) || e.risk_indicators.length > MAX_INDICATORS
    || !e.risk_indicators.every((t) => isStr(t) && /^[a-z0-9_:.-]{1,64}$/.test(t))
    || e.risk_indicators.join(',').length > 1024) {
    bad('risk_indicators', 'invalid');
  }
  if (!Array.isArray(e.quality_flags) || e.quality_flags.length > MAX_FLAGS || !e.quality_flags.every((t) => isStr(t) && /^[a-z0-9_]{1,40}$/.test(t))) {
    bad('quality_flags', 'invalid');
  }

  // metadata: a bounded plain object with no forbidden keys, scalars only
  const m = e.metadata;
  if (!m || typeof m !== 'object' || Array.isArray(m)) bad('metadata', 'not_an_object');
  else {
    for (const [k, v] of Object.entries(m)) {
      if (FORBIDDEN.has(k)) bad('metadata', 'forbidden_key');
      else if (k === 'source_keys') {
        if (!v || typeof v !== 'object' || Array.isArray(v) || !Object.values(v).every(isStr)
          || Object.keys(v).some((kk) => FORBIDDEN.has(kk))) bad('metadata', 'invalid_source_keys');
      } else if (!(isStr(v) || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v)))) bad('metadata', 'non_scalar_value');
    }
    let size = 0;
    try { size = Buffer.byteLength(JSON.stringify(m), 'utf8'); } catch (_) { size = Infinity; }
    if (size > MAX_METADATA_BYTES) bad('metadata', 'too_large');
  }

  return errors.length ? { ok: false, errors } : { ok: true };
}

// First error as a short rejection token ("validation:event_timestamp:in_the_future").
function rejectionReason(result) {
  const first = result.errors[0];
  return `validation:${first.field}:${first.code}`.replace(/[^a-z0-9_:.-]/g, '_').slice(0, 120);
}

module.exports = { validateCanonicalEvent, rejectionReason };
