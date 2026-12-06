// UEBA behavioural alerts -- storage (UEBA completion, Phase 3).
//
//   upsertBehavioralAlert(client, candidate, { now })        ueba_alert_upsert
//   transitionBehavioralAlert(client, alertId, { action, actor, resolution,
//                                                note, now })  ueba_alert_transition
//   getBehavioralAlert(client, alertId)
//   listBehavioralAlerts(client, { status, severity, userId, limit })
//   listAlertOccurrences(client, alertId, { limit })
//
// All through the server's service-role client; the two writes are database
// functions (migration 0053) so verification, dedupe, grouping, the
// notification bridge and the audit row each happen in one transaction.
// Database failures never throw: { ok: false, reason, error }. Bad arguments
// are programmer errors and throw TypeError. No logging here.

'use strict';

const { isValidId, isPlainObject } = require('../contract');
const {
  ALERT_TRIGGER,
  ALERT_SEVERITIES,
  ALERT_STATUSES,
  ALERT_RESOLUTIONS,
  ALERT_ACTIONS,
} = require('./alertConfig');

const ALERTS_TABLE = 'ueba_behavioral_alerts';
const OCCURRENCES_TABLE = 'ueba_behavioral_alert_occurrences';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_LIST = 500;
const TRIGGERS = Object.values(ALERT_TRIGGER);
const CANDIDATE_KEYS = new Set([
  'user_id', 'trigger_type', 'severity', 'title', 'summary', 'details',
  'persistence_id', 'anomaly_result_id', 'risk_level',
]);

function resolveNowIso(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) throw new TypeError('options.now must return a valid Date');
  return value.toISOString();
}

function requireUuid(value, name) {
  if (typeof value !== 'string' || !UUID_RE.test(value)) throw new TypeError(`${name} must be a uuid`);
}

function validateCandidate(c) {
  if (!isPlainObject(c)) throw new TypeError('candidate must be an object');
  for (const key of Object.keys(c)) {
    if (!CANDIDATE_KEYS.has(key)) throw new TypeError(`candidate: unknown field "${key}"`);
  }
  if (!isValidId(c.user_id)) throw new TypeError('candidate.user_id is required (1-128 characters)');
  if (!TRIGGERS.includes(c.trigger_type)) throw new TypeError('candidate.trigger_type is unknown');
  if (!ALERT_SEVERITIES.includes(c.severity)) throw new TypeError('candidate.severity is unknown');
  if (c.trigger_type === ALERT_TRIGGER.PERSISTENT_ANOMALY) requireUuid(c.persistence_id, 'candidate.persistence_id');
  if (c.trigger_type === ALERT_TRIGGER.EXTREME_ANOMALY) requireUuid(c.anomaly_result_id, 'candidate.anomaly_result_id');
  if (c.details !== undefined && !isPlainObject(c.details)) throw new TypeError('candidate.details must be an object');
}

// -> { ok: true, outcome, alertId, dedupeKey, notificationAlertId }
//    outcome: created | grouped | severity_raised | duplicate
//    { ok: false, reason: 'evidence_not_found' | 'invalid_candidate' | 'db_error', error }
async function upsertBehavioralAlert(client, candidate, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  validateCandidate(candidate);
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  const nowIso = resolveNowIso(options.now);
  const { data, error } = await client.rpc('ueba_alert_upsert', { p_candidate: candidate, p_now: nowIso });
  if (error) {
    const reason = error.code === 'P0002' ? 'evidence_not_found' : error.code === '22023' ? 'invalid_candidate' : 'db_error';
    return { ok: false, reason, error: error.message };
  }
  if (!isPlainObject(data) || typeof data.outcome !== 'string') return { ok: false, reason: 'invalid_store_result' };
  return {
    ok: true,
    outcome: data.outcome,
    alertId: data.alert_id,
    dedupeKey: data.dedupe_key,
    notificationAlertId: data.notification_alert_id || null,
  };
}

// actor: { id, ip? } -- the VERIFIED caller (req.user.id, getClientIp(req)).
// -> { ok: true, changed, alert } | { ok: false, reason, alert? }
//    reason: not_found | invalid_transition | group_already_open |
//            actor_not_permitted | invalid_request | db_error
async function transitionBehavioralAlert(client, alertId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  requireUuid(alertId, 'alertId');
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  const { action, actor, resolution = null, note = null } = options;
  if (!ALERT_ACTIONS.includes(action)) throw new TypeError(`action must be one of ${ALERT_ACTIONS.join(', ')}`);
  if (!isPlainObject(actor)) throw new TypeError('actor ({ id, ip }) is required');
  requireUuid(actor.id, 'actor.id');
  if (actor.ip !== undefined && actor.ip !== null && (typeof actor.ip !== 'string' || actor.ip.length > 64)) {
    throw new TypeError('actor.ip must be a string of at most 64 characters');
  }
  if (resolution !== null && !ALERT_RESOLUTIONS.includes(resolution)) throw new TypeError('resolution is unknown');
  if (note !== null && (typeof note !== 'string' || note.length < 1 || note.length > 2000)) {
    throw new TypeError('note must be 1-2000 characters');
  }
  const nowIso = resolveNowIso(options.now);
  const { data, error } = await client.rpc('ueba_alert_transition', {
    p_alert_id: alertId,
    p_action: action,
    p_actor: { id: actor.id, ip: actor.ip || null },
    p_resolution: resolution,
    p_note: note,
    p_now: nowIso,
  });
  if (error) {
    const reason = error.code === '42501' ? 'actor_not_permitted' : error.code === '22023' ? 'invalid_request' : 'db_error';
    return { ok: false, reason, error: error.message };
  }
  if (!isPlainObject(data)) return { ok: false, reason: 'invalid_store_result' };
  if (data.ok !== true) return { ok: false, reason: data.reason, alert: data.alert || null };
  return { ok: true, changed: data.changed === true, alert: data.alert };
}

async function getBehavioralAlert(client, alertId) {
  requireUuid(alertId, 'alertId');
  const { data, error } = await client.from(ALERTS_TABLE).select('*').eq('id', alertId).limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, alert: Array.isArray(data) && data.length > 0 ? data[0] : null };
}

function checkLimit(limit, fallback) {
  if (limit === undefined) return fallback;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIST) throw new TypeError(`limit must be an integer from 1 to ${MAX_LIST}`);
  return limit;
}

function checkList(values, allowed, name) {
  if (values === undefined) return undefined;
  const list = Array.isArray(values) ? values : [values];
  if (list.length === 0 || !list.every((v) => allowed.includes(v))) throw new TypeError(`${name} must be from ${allowed.join(', ')}`);
  return list;
}

// Newest activity first. Bounded.
async function listBehavioralAlerts(client, query = {}) {
  if (!isPlainObject(query)) throw new TypeError('query must be an object');
  const statuses = checkList(query.status, ALERT_STATUSES, 'status');
  const severities = checkList(query.severity, ALERT_SEVERITIES, 'severity');
  if (query.userId !== undefined && !isValidId(query.userId)) throw new TypeError('userId is invalid');
  const limit = checkLimit(query.limit, 100);
  let q = client.from(ALERTS_TABLE).select('*');
  if (statuses) q = q.in('status', statuses);
  if (severities) q = q.in('severity', severities);
  if (query.userId !== undefined) q = q.eq('user_id', query.userId);
  const { data, error } = await q.order('last_seen_at', { ascending: false }).limit(limit);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, rows: data || [] };
}

// The evidence an alert was raised and updated for, newest first.
async function listAlertOccurrences(client, alertId, query = {}) {
  requireUuid(alertId, 'alertId');
  if (!isPlainObject(query)) throw new TypeError('query must be an object');
  const limit = checkLimit(query.limit, 100);
  const { data, error } = await client
    .from(OCCURRENCES_TABLE)
    .select('*')
    .eq('alert_id', alertId)
    .order('evidence_at', { ascending: false })
    .limit(limit);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, rows: data || [] };
}

module.exports = {
  upsertBehavioralAlert,
  transitionBehavioralAlert,
  getBehavioralAlert,
  listBehavioralAlerts,
  listAlertOccurrences,
  ALERTS_TABLE,
  OCCURRENCES_TABLE,
};
