// Validation and row mapping for the two text-finding event sources added in
// migration 0031: clipboard_events and screen_text_events. Both carry one
// finding per event -- either a PII match (PiiDiscoveryDetector output,
// already masked on the agent) or a flagged URL host -- plus provenance.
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

function validateClipboardEventItem(item, index) {
  if (!isPlainObject(item)) return `events[${index}] must be an object`;
  const unknown = rejectUnknown(item, CLIPBOARD_FIELDS, index);
  if (unknown) return unknown;

  if (!VALID_CLIPBOARD_EVENT_TYPES.has(item.event_type)) {
    return `events[${index}].event_type must be one of: ${[...VALID_CLIPBOARD_EVENT_TYPES].join(', ')}`;
  }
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

// endpointId always comes from the authenticated bearer token, never the body.
function toClipboardRow(endpointId, item) {
  const paste = item.event_type !== 'copy';
  return {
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
