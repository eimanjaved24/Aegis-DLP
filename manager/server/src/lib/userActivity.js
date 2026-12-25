// User activity monitoring (migration 0058): validation of the agent's
// session / idle / application-usage events, the monitor_user_activity
// policy config, and the user-attribution fields added to USB, browser-upload
// and phishing events.
//
// Everything is metadata: no keystrokes, pointer positions, typed text,
// window titles, screenshots, clipboard or document contents, URLs. Unknown
// fields are refused, so nothing more can be smuggled in later by accident.

'use strict';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SID_RE = /^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$/;
// Accounts that are never a person (SYSTEM, LOCAL SERVICE, NETWORK SERVICE,
// Window Manager DWM-*, font driver UMFD-*).
const SERVICE_SID_RE = /^S-1-5-(18|19|20)$|^S-1-5-(90|96)-/;
const CONTROL_RE = /[\x00-\x1f\x7f]/;

const SESSION_TYPES = Object.freeze([
  'session.logon', 'session.logoff', 'session.lock', 'session.unlock',
  'session.disconnect', 'session.reconnect', 'session.observed', 'session.end_unobserved',
]);
const ACTIVITY_TYPES = Object.freeze(['activity.idle', 'activity.active']);
const APP_TYPES = Object.freeze(['app.usage']);
const EVENT_TYPES = Object.freeze([...SESSION_TYPES, ...ACTIVITY_TYPES, ...APP_TYPES]);
// Reported by the Service Control Manager only.
const SCM_TYPES = new Set(['session.logon', 'session.logoff', 'session.lock', 'session.unlock', 'session.disconnect', 'session.reconnect']);

const EVENT_KEYS = Object.freeze([
  'event_id', 'schema_version', 'event_type', 'occurred_at', 'session_key', 'windows_session_id',
  'user_sid', 'user_name', 'user_resolution', 'account_scope', 'session_kind', 'source', 'confidence',
  'started_at', 'ended_at', 'duration_seconds', 'idle_seconds', 'end_reason',
  'process_name', 'executable_path', 'publisher', 'process_id', 'foreground_seconds', 'activations',
]);
const APP_ONLY_KEYS = ['process_name', 'executable_path', 'publisher', 'process_id', 'foreground_seconds', 'activations'];

const MAX_EVENTS_PER_BATCH = 1000;
const MAX_SECONDS = 31 * 86400;
// A clock this far ahead of the manager is the agent's clock being wrong.
const MAX_FUTURE_SKEW_MS = 10 * 60 * 1000;

const isNull = (v) => v === undefined || v === null;
const oneOf = (v, list) => typeof v === 'string' && list.includes(v);
const intIn = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;
const text = (v, max) => typeof v === 'string' && v.length >= 1 && v.length <= max && !CONTROL_RE.test(v);

function instant(v) {
  if (typeof v !== 'string' || v.length > 40) return null;
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? null : ms;
}

function isServiceSid(sid) {
  return typeof sid === 'string' && SERVICE_SID_RE.test(sid);
}

// DOMAIN\user, at most 256 characters, no control characters.
function validUserName(v) {
  return text(v, 256);
}

function validateUserActivityEventItem(e, index, now = Date.now()) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.includes(k)) return `${at}.${k} is not an accepted field`;

  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  if (e.schema_version !== 1) return `${at}.schema_version must be 1`;
  if (!oneOf(e.event_type, EVENT_TYPES)) return `${at}.event_type must be one of: ${EVENT_TYPES.join(', ')}`;
  const occurred = instant(e.occurred_at);
  if (occurred === null) return `${at}.occurred_at must be a valid timestamp`;
  if (occurred > now + MAX_FUTURE_SKEW_MS) return `${at}.occurred_at is in the future`;
  if (typeof e.session_key !== 'string' || !UUID_RE.test(e.session_key)) return `${at}.session_key must be a UUID`;
  if (!intIn(e.windows_session_id, 1, 65535)) return `${at}.windows_session_id must be an integer 1..65535 (session 0 is never a user)`;

  if (!oneOf(e.user_resolution, ['session_token', 'session_query', 'unresolved'])) return `${at}.user_resolution is not known`;
  if (e.user_resolution === 'unresolved') {
    if (!isNull(e.user_sid) || !isNull(e.user_name)) return `${at}: an unresolved user carries no user_sid or user_name`;
  } else {
    if (!validUserName(e.user_name)) return `${at}.user_name must be DOMAIN\\user (1-256 printable characters)`;
    if (!isNull(e.user_sid) && !(typeof e.user_sid === 'string' && SID_RE.test(e.user_sid))) return `${at}.user_sid must be a Windows SID`;
  }
  if (isServiceSid(e.user_sid)) return `${at}.user_sid is a service or system account, not a person`;
  if (!oneOf(e.account_scope, ['local', 'domain', 'unknown'])) return `${at}.account_scope is not known`;
  if (!oneOf(e.session_kind, ['console', 'remote', 'unknown'])) return `${at}.session_kind is not known`;
  if (!oneOf(e.source, ['scm', 'wts_reconcile', 'helper', 'agent', 'logind', 'logind_reconcile'])) return `${at}.source is not known`;
  if (!oneOf(e.confidence, ['confirmed', 'inferred'])) return `${at}.confidence is not known`;

  // Source / confidence rules (also enforced by the table).
  if (SCM_TYPES.has(e.event_type) && (!['scm', 'logind'].includes(e.source) || e.confidence !== 'confirmed')) {
    return `${at}: ${e.event_type} is reported by the Service Control Manager (or systemd-logind) and is always confirmed`;
  }
  if (e.event_type === 'session.observed' && (e.confidence !== 'inferred' || !['wts_reconcile', 'logind_reconcile', 'agent'].includes(e.source))) {
    return `${at}: session.observed is always inferred (the start of the session was not seen)`;
  }
  if (e.event_type === 'session.end_unobserved' && (e.confidence !== 'inferred' || !['wts_reconcile', 'logind_reconcile', 'agent'].includes(e.source))) {
    return `${at}: session.end_unobserved is always inferred`;
  }
  if ((ACTIVITY_TYPES.includes(e.event_type) || APP_TYPES.includes(e.event_type)) && e.source !== 'helper') {
    return `${at}: ${e.event_type} comes from the session helper`;
  }

  for (const k of ['started_at', 'ended_at']) {
    if (!isNull(e[k]) && instant(e[k]) === null) return `${at}.${k} must be a valid timestamp or null`;
  }
  for (const k of ['duration_seconds', 'idle_seconds']) {
    if (!isNull(e[k]) && !intIn(e[k], 0, MAX_SECONDS)) return `${at}.${k} must be an integer 0..${MAX_SECONDS}`;
  }

  if (e.event_type === 'session.end_unobserved') {
    if (!isNull(e.ended_at)) return `${at}: an unobserved end has no end time (it is never invented)`;
    if (!oneOf(e.end_reason, ['agent_restart', 'system_restart', 'session_missing'])) return `${at}.end_reason is not known`;
  } else if (e.event_type === 'session.logoff') {
    if (e.end_reason !== 'logoff') return `${at}.end_reason must be logoff`;
    if (e.ended_at !== e.occurred_at) return `${at}.ended_at must equal occurred_at for a logoff`;
  } else {
    if (!isNull(e.end_reason)) return `${at}.end_reason is only for session ends`;
    if (e.event_type !== 'app.usage' && !isNull(e.ended_at)) return `${at}.ended_at is only for session ends and app usage`;
  }

  if (e.event_type === 'app.usage') {
    if (!text(e.process_name, 260) || /[\\/]/.test(e.process_name)) return `${at}.process_name must be an executable name (no path)`;
    if (!isNull(e.executable_path) && !text(e.executable_path, 1024)) return `${at}.executable_path must be printable text of at most 1024 characters`;
    if (!isNull(e.publisher) && !text(e.publisher, 256)) return `${at}.publisher must be printable text of at most 256 characters`;
    if (!isNull(e.process_id) && !intIn(e.process_id, 1, 2 ** 31 - 1)) return `${at}.process_id must be a positive integer`;
    if (!intIn(e.foreground_seconds, 0, 3600)) return `${at}.foreground_seconds must be an integer 0..3600`;
    if (!intIn(e.activations, 0, 100000)) return `${at}.activations must be an integer 0..100000`;
    const s = instant(e.started_at);
    const f = instant(e.ended_at);
    if (s === null || f === null) return `${at}: app.usage needs started_at and ended_at`;
    if (f < s || f - s > 3600 * 1000) return `${at}: an app.usage interval is 0..1 hour long`;
    if (e.foreground_seconds > Math.ceil((f - s) / 1000)) return `${at}.foreground_seconds exceeds the interval`;
  } else {
    for (const k of APP_ONLY_KEYS) if (!isNull(e[k])) return `${at}.${k} is only for app.usage`;
  }
  return null;
}

function toUserActivityRow(endpointId, e) {
  const row = { endpoint_id: endpointId };
  for (const k of EVENT_KEYS) row[k] = isNull(e[k]) ? null : e[k];
  return row;
}

// --- monitor_user_activity policy config -----------------------------------

const CONFIG_BOOLEANS = ['track_sessions', 'track_idle', 'track_applications', 'record_executable_path', 'record_publisher'];
const CONFIG_DEFAULTS = Object.freeze({
  track_sessions: true,
  track_idle: true,
  track_applications: true,
  // Paths can name a user's folders; off unless an admin opts in.
  record_executable_path: false,
  record_publisher: true,
  idle_threshold_seconds: 300,
  sample_interval_seconds: 15,
  excluded_users: Object.freeze([]),
});

// -> { value } or { error }. null/undefined = every default (stored as null).
function validateUserActivityConfig(cfg) {
  if (cfg === undefined || cfg === null) return { value: null };
  if (typeof cfg !== 'object' || Array.isArray(cfg)) return { error: 'user_activity_config must be an object' };
  const out = {};
  for (const [k, v] of Object.entries(cfg)) {
    if (CONFIG_BOOLEANS.includes(k)) {
      if (typeof v !== 'boolean') return { error: `user_activity_config.${k} must be true or false` };
      out[k] = v;
    } else if (k === 'idle_threshold_seconds') {
      if (!intIn(v, 60, 7200)) return { error: 'user_activity_config.idle_threshold_seconds must be an integer 60..7200' };
      out[k] = v;
    } else if (k === 'sample_interval_seconds') {
      if (!intIn(v, 5, 300)) return { error: 'user_activity_config.sample_interval_seconds must be an integer 5..300' };
      out[k] = v;
    } else if (k === 'excluded_users') {
      if (!Array.isArray(v) || v.length > 200 || !v.every((u) => text(u, 256))) {
        return { error: 'user_activity_config.excluded_users must be a list of at most 200 account names' };
      }
      out[k] = [...new Set(v.map((u) => u.trim()).filter(Boolean))];
    } else {
      return { error: `user_activity_config.${k} is not a known setting` };
    }
  }
  return { value: out };
}

// --- user attribution on USB / browser / phishing events -------------------

const PROCESS_ATTRIBUTION_KEYS = Object.freeze(['user_attribution', 'user_name', 'user_sid', 'windows_session_id']);

// Browser upload / phishing: the account of the BROWSER PROCESS's own token.
// All four fields optional (older agents send none).
function validateProcessAttribution(e, at) {
  const a = e.user_attribution;
  if (isNull(a)) {
    if (!isNull(e.user_name) || !isNull(e.user_sid)) return `${at}: user_name / user_sid need user_attribution`;
  } else if (!oneOf(a, ['process_token', 'unresolved'])) {
    return `${at}.user_attribution must be process_token or unresolved`;
  } else if (a === 'process_token') {
    if (!validUserName(e.user_name)) return `${at}.user_name must be DOMAIN\\user`;
    if (!isNull(e.user_sid) && !(typeof e.user_sid === 'string' && SID_RE.test(e.user_sid))) return `${at}.user_sid must be a Windows SID`;
  } else if (!isNull(e.user_name) || !isNull(e.user_sid)) {
    return `${at}: an unresolved user carries no user_name or user_sid`;
  }
  if (isServiceSid(e.user_sid)) return `${at}.user_sid is a service or system account, not a person`;
  if (!isNull(e.windows_session_id) && !intIn(e.windows_session_id, 0, 65535)) return `${at}.windows_session_id must be an integer 0..65535`;
  return null;
}

function processAttributionColumns(e) {
  const attribution = isNull(e.user_attribution) ? null : e.user_attribution;
  const person = attribution === 'process_token' && !isServiceSid(e.user_sid);
  return {
    user_attribution: attribution,
    user_name: person ? e.user_name : null,
    user_sid: person && !isNull(e.user_sid) ? e.user_sid : null,
    windows_session_id: isNull(e.windows_session_id) ? null : e.windows_session_id,
  };
}

// USB: the user of the active, unlocked CONSOLE session (a device is plugged
// in physically), else device-level only.
const USB_ATTRIBUTION_KEYS = Object.freeze(['user_attribution', 'attributed_user_name', 'attributed_user_sid', 'attributed_session_id']);
const USB_ATTRIBUTIONS = Object.freeze(['console_session', 'no_console_user', 'console_locked', 'unavailable']);

function validateUsbAttribution(e, at) {
  const a = e.user_attribution;
  if (isNull(a)) {
    if (!isNull(e.attributed_user_name) || !isNull(e.attributed_user_sid) || !isNull(e.attributed_session_id)) {
      return `${at}: attributed_* fields need user_attribution`;
    }
    return null;
  }
  if (!oneOf(a, USB_ATTRIBUTIONS)) return `${at}.user_attribution must be one of: ${USB_ATTRIBUTIONS.join(', ')}`;
  if (a === 'console_session') {
    if (!validUserName(e.attributed_user_name)) return `${at}.attributed_user_name must be DOMAIN\\user`;
    if (!intIn(e.attributed_session_id, 1, 65535)) return `${at}.attributed_session_id must be an integer 1..65535`;
    if (!isNull(e.attributed_user_sid) && !(typeof e.attributed_user_sid === 'string' && SID_RE.test(e.attributed_user_sid))) {
      return `${at}.attributed_user_sid must be a Windows SID`;
    }
    if (isServiceSid(e.attributed_user_sid)) return `${at}.attributed_user_sid is a service or system account, not a person`;
  } else if (!isNull(e.attributed_user_name) || !isNull(e.attributed_user_sid) || !isNull(e.attributed_session_id)) {
    return `${at}: only console_session attribution names a user`;
  }
  return null;
}

function usbAttributionColumns(e) {
  const a = isNull(e.user_attribution) ? null : e.user_attribution;
  const person = a === 'console_session';
  return {
    user_attribution: a,
    attributed_user_name: person ? e.attributed_user_name : null,
    attributed_user_sid: person && !isNull(e.attributed_user_sid) ? e.attributed_user_sid : null,
    attributed_session_id: person ? e.attributed_session_id : null,
  };
}

module.exports = {
  EVENT_TYPES,
  SESSION_TYPES,
  MAX_EVENTS_PER_BATCH,
  CONFIG_DEFAULTS,
  PROCESS_ATTRIBUTION_KEYS,
  USB_ATTRIBUTION_KEYS,
  isServiceSid,
  validateUserActivityEventItem,
  toUserActivityRow,
  validateUserActivityConfig,
  validateProcessAttribution,
  processAttributionColumns,
  validateUsbAttribution,
  usbAttributionColumns,
};
