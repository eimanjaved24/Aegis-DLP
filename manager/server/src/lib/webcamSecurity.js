// Webcam security (migration 0067, docs/WEBCAM_INTEGRATION_ARCHITECTURE.md):
// validation of the agent's webcam events, the monitor_webcam policy config
// and the console query.
//
// Metadata only. Unknown fields are refused, so an image, frame, thumbnail or
// bounding box can never be stored, even by a modified agent. Modes: log_only
// and blackout (migration 0071: the agent covers the screen while a phone or
// camera is in view; detections then say whether it did, screen_blackout).
// The table enforces the same rules.

'use strict';

const { PROVENANCE_KEYS, validatePolicyProvenance, provenanceColumns } = require('./policyProvenance');
const { isServiceSid } = require('./userActivity');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SID_RE = /^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$/;
const CONTROL_RE = /[\x00-\x1f\x7f]/;
const MODEL_RE = /^[A-Za-z0-9._-]{1,64}$/;
const DEVICE_RE = /^camera-([0-9]|1[0-5])$/;

const DETECTION_TYPES = Object.freeze({ phone_detected: 'phone', camera_device_detected: 'camera' });
// Why each status event happened; null = the event carries no reason.
const STATUS_REASONS = Object.freeze({
  webcam_monitoring_started: null,
  webcam_monitoring_stopped: Object.freeze(['policy_disabled', 'session_locked', 'session_not_eligible', 'helper_ended', 'agent_stopping', 'settings_changed']),
  webcam_unavailable: Object.freeze(['camera_not_opened', 'camera_disconnected']),
  webcam_detection_error: Object.freeze(['model_unavailable', 'model_rejected', 'inference_failed', 'capture_failed', 'worker_crashed', 'worker_stalled']),
});
const EVENT_TYPES = Object.freeze([...Object.keys(DETECTION_TYPES), ...Object.keys(STATUS_REASONS)]);
const CLASSES = Object.freeze(Object.values(DETECTION_TYPES));

const EVENT_KEYS = Object.freeze([
  'event_id', 'schema_version', 'event_type', 'occurred_at', 'windows_session_id', 'user_name', 'user_sid', 'user_attribution',
  'webcam_device_id', 'detection_class', 'confidence', 'model_name', 'model_version', 'supported_classes', 'detection_source',
  'status_reason', 'recurrence_count', 'first_seen_at', 'last_seen_at', 'mode', 'policy_id', 'screen_blackout',
]);
const MODES = Object.freeze(['log_only', 'blackout']);
const DETECTION_ONLY = ['detection_class', 'confidence', 'recurrence_count', 'first_seen_at', 'last_seen_at'];

const MAX_EVENTS_PER_BATCH = 500;
// A clock this far ahead of the manager is the agent's clock being wrong.
const MAX_FUTURE_SKEW_MS = 10 * 60 * 1000;

const isNull = (v) => v === undefined || v === null;
const oneOf = (v, list) => typeof v === 'string' && list.includes(v);
const intIn = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
const matches = (v, re) => typeof v === 'string' && re.test(v);
const text = (v, max) => typeof v === 'string' && v.length >= 1 && v.length <= max && !CONTROL_RE.test(v);
function instant(v) {
  if (typeof v !== 'string' || v.length > 40) return null;
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? null : ms;
}

function validateWebcamEventItem(e, index, now = Date.now()) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.includes(k) && !PROVENANCE_KEYS.includes(k)) return `${at}.${k} is not an accepted field`;

  if (!matches(e.event_id, UUID_RE)) return `${at}.event_id must be a UUID`;
  if (e.schema_version !== 1) return `${at}.schema_version must be 1`;
  if (!oneOf(e.event_type, EVENT_TYPES)) return `${at}.event_type must be one of: ${EVENT_TYPES.join(', ')}`;
  if (!oneOf(e.mode, MODES)) return `${at}.mode must be log_only or blackout`;
  if (!isNull(e.screen_blackout)) {
    if (typeof e.screen_blackout !== 'boolean') return `${at}.screen_blackout must be true or false`;
    if (e.mode !== 'blackout' || !DETECTION_TYPES[e.event_type]) return `${at}.screen_blackout is only for detections in blackout mode`;
  }
  const latest = now + MAX_FUTURE_SKEW_MS;
  const occurred = instant(e.occurred_at);
  if (occurred === null) return `${at}.occurred_at must be a valid timestamp`;
  if (occurred > latest) return `${at}.occurred_at is in the future`;

  if (!isNull(e.windows_session_id) && !intIn(e.windows_session_id, 1, 65535)) return `${at}.windows_session_id must be an integer 1..65535 (session 0 has no user)`;
  if (e.user_attribution === 'console_session') {
    if (!text(e.user_name, 256)) return `${at}.user_name must be DOMAIN\\user (1-256 printable characters)`;
    if (isNull(e.windows_session_id)) return `${at}.windows_session_id is required with a user`;
    if (!isNull(e.user_sid) && !matches(e.user_sid, SID_RE)) return `${at}.user_sid must be a Windows SID`;
    if (isServiceSid(e.user_sid)) return `${at}.user_sid is a service or system account, not a person`;
  } else if (e.user_attribution !== 'unresolved') {
    return `${at}.user_attribution must be console_session or unresolved`;
  } else if (!isNull(e.user_name) || !isNull(e.user_sid)) {
    return `${at}: an unresolved user carries no user_name or user_sid`;
  }

  if (!isNull(e.webcam_device_id) && !matches(e.webcam_device_id, DEVICE_RE)) return `${at}.webcam_device_id must be camera-0 to camera-15`;
  for (const k of ['model_name', 'model_version']) {
    if (!isNull(e[k]) && !matches(e[k], MODEL_RE)) return `${at}.${k} is not valid`;
  }
  if (!isNull(e.policy_id) && !matches(e.policy_id, UUID_RE)) return `${at}.policy_id must be a UUID or null`;
  const provenance = validatePolicyProvenance(e, at);
  if (provenance) return provenance;

  const cls = DETECTION_TYPES[e.event_type];
  if (cls) {
    if (e.detection_class !== cls) return `${at}.detection_class must be ${cls} for ${e.event_type}`;
    if (typeof e.confidence !== 'number' || !(e.confidence >= 0 && e.confidence <= 1)) return `${at}.confidence must be a number from 0 to 1`;
    if (isNull(e.model_name) || isNull(e.model_version)) return `${at}: a detection names its model_name and model_version`;
    if (e.detection_source !== 'webcam_model') return `${at}.detection_source must be webcam_model for a detection`;
    if (!intIn(e.recurrence_count, 1, 1000000)) return `${at}.recurrence_count must be an integer 1..1000000`;
    const first = instant(e.first_seen_at);
    const last = instant(e.last_seen_at);
    if (first === null || last === null) return `${at}: a detection needs first_seen_at and last_seen_at`;
    if (first > last || last > latest) return `${at}: first_seen_at must not be after last_seen_at, nor last_seen_at in the future`;
    if (!isNull(e.status_reason)) return `${at}.status_reason is only for status events`;
    if (!isNull(e.supported_classes)) return `${at}.supported_classes is only for webcam_monitoring_started`;
    return null;
  }

  for (const k of DETECTION_ONLY) if (!isNull(e[k])) return `${at}.${k} is only for detections`;
  if (e.detection_source !== 'agent') return `${at}.detection_source must be agent for a status event`;
  const reasons = STATUS_REASONS[e.event_type];
  if (!reasons && !isNull(e.status_reason)) return `${at}.status_reason must be null for ${e.event_type}`;
  if (reasons && !oneOf(e.status_reason, reasons)) return `${at}.status_reason must be one of: ${reasons.join(', ')}`;
  if (!isNull(e.supported_classes)) {
    const s = e.supported_classes;
    if (reasons) return `${at}.supported_classes is only for webcam_monitoring_started`;
    if (!Array.isArray(s) || s.length < 1 || new Set(s).size !== s.length || !s.every((c) => oneOf(c, CLASSES))) {
      return `${at}.supported_classes must list distinct classes out of: ${CLASSES.join(', ')}`;
    }
  }
  return null;
}

function toWebcamRow(endpointId, e) {
  const row = { endpoint_id: endpointId };
  for (const k of EVENT_KEYS) row[k] = isNull(e[k]) ? null : e[k];
  return { ...row, ...provenanceColumns(e) };
}

// --- monitor_webcam policy config ------------------------------------------

const CONFIG_INTEGERS = Object.freeze({
  camera_id: [0, 15], capture_fps: [2, 5], detection_interval_seconds: [1, 10], throttle_seconds: [10, 3600], incident_window_minutes: [1, 1440],
  blackout_seconds: [5, 600],
});
const CONFIG_DEFAULTS = Object.freeze({
  mode: 'log_only',
  camera_id: 0,
  capture_fps: 2,
  detection_interval_seconds: 1,
  // null: the threshold shipped with the model the agent has.
  confidence_threshold: null,
  throttle_seconds: 60,
  monitored_users: Object.freeze([]),
  excluded_users: Object.freeze([]),
  raise_incidents: true,
  incident_severity: 'warning',
  incident_window_minutes: 15,
  // blackout mode: the longest one blackout lasts (it ends sooner once nothing is seen)
  blackout_seconds: 30,
});
const SEVERITIES = ['info', 'warning', 'critical'];

// -> { value } or { error }. null/undefined = every default (stored as null).
function validateWebcamConfig(cfg) {
  if (isNull(cfg)) return { value: null };
  if (typeof cfg !== 'object' || Array.isArray(cfg)) return { error: 'webcam_config must be an object' };
  const out = {};
  for (const [k, v] of Object.entries(cfg)) {
    const at = `webcam_config.${k}`;
    if (k === 'mode') {
      if (!oneOf(v, MODES)) return { error: `${at} must be log_only or blackout` };
      out[k] = v;
    } else if (Object.hasOwn(CONFIG_INTEGERS, k)) {
      const [min, max] = CONFIG_INTEGERS[k];
      if (!intIn(v, min, max)) return { error: `${at} must be an integer ${min}..${max}` };
      out[k] = v;
    } else if (k === 'confidence_threshold') {
      if (v === null) continue; // the model's own default
      if (typeof v !== 'number' || !(v >= 0.1 && v <= 0.95)) return { error: `${at} must be a number from 0.1 to 0.95, or null for the model's default` };
      out[k] = v;
    } else if (k === 'monitored_users' || k === 'excluded_users') {
      if (!Array.isArray(v) || v.length > 200 || !v.every((u) => text(u, 256) && u.trim())) {
        return { error: `${at} must be a list of at most 200 account names` };
      }
      out[k] = [...new Set(v.map((u) => u.trim()))];
    } else if (k === 'raise_incidents') {
      if (typeof v !== 'boolean') return { error: `${at} must be true or false` };
      out[k] = v;
    } else if (k === 'incident_severity') {
      if (!oneOf(v, SEVERITIES)) return { error: `${at} must be one of: ${SEVERITIES.join(', ')}` };
      out[k] = v;
    } else {
      return { error: `${at} is not a known setting` };
    }
  }
  return { value: out };
}

// --- console query ----------------------------------------------------------

const SORTS = Object.freeze(['occurred_at', 'received_at', 'confidence', 'event_type']);

function parseWebcamQuery(query = {}) {
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const v = {
    page: Math.max(1, Math.trunc(Number(query.page)) || 1),
    pageSize: Math.min(200, Math.max(1, Math.trunc(Number(query.pageSize)) || 50)),
    endpointId: pick('endpoint_id'),
    userName: pick('user_name'),
    eventType: pick('event_type'),
    from: pick('from'),
    to: pick('to'),
    minConfidence: pick('min_confidence'),
    maxConfidence: pick('max_confidence'),
    sort: pick('sort') || 'occurred_at',
    order: pick('order') || 'desc',
  };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  // No PostgREST filter syntax characters: the value goes into an or() filter.
  if (v.userName && (!text(v.userName, 256) || /[,()"*]/.test(v.userName))) return { error: 'user_name is invalid' };
  if (v.eventType && !EVENT_TYPES.includes(v.eventType)) return { error: `event_type must be one of: ${EVENT_TYPES.join(', ')}` };
  for (const k of ['from', 'to']) {
    if (!v[k]) continue;
    const ms = Date.parse(v[k]);
    if (Number.isNaN(ms)) return { error: `${k} must be a valid date` };
    v[k] = new Date(ms).toISOString();
  }
  if (v.from && v.to && Date.parse(v.from) > Date.parse(v.to)) return { error: 'from must not be after to' };
  for (const [k, name] of [['minConfidence', 'min_confidence'], ['maxConfidence', 'max_confidence']]) {
    if (v[k] === null) continue;
    const n = Number(v[k]);
    if (!(n >= 0 && n <= 1)) return { error: `${name} must be a number from 0 to 1` };
    v[k] = n;
  }
  if (v.minConfidence !== null && v.maxConfidence !== null && v.minConfidence > v.maxConfidence) {
    return { error: 'min_confidence must not exceed max_confidence' };
  }
  if (!SORTS.includes(v.sort)) return { error: `sort must be one of: ${SORTS.join(', ')}` };
  if (!['asc', 'desc'].includes(v.order)) return { error: 'order must be asc or desc' };
  return { value: v };
}

module.exports = {
  EVENT_TYPES,
  DETECTION_TYPES,
  STATUS_REASONS,
  EVENT_KEYS,
  MAX_EVENTS_PER_BATCH,
  CONFIG_DEFAULTS,
  validateWebcamEventItem,
  toWebcamRow,
  validateWebcamConfig,
  parseWebcamQuery,
};
