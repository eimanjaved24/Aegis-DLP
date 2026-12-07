// UEBA behavioural risk escalation -- storage (UEBA completion, Phase 4).
//
//   recordEscalation(client, candidate, { policy, riskAlertMinLevel, now })
//                                             ueba_escalation_record (0054)
//   getEscalation(client, escalationId)
//   listEscalations(client, { userId, triggerType, from, to, limit })
//
// The write is one database function, so verification, the append-only
// history row, the cooldown and the risk_escalation alert (with its
// notification) happen in one transaction under the per-user lock.
// Database failures never throw: { ok: false, reason, error }. Bad arguments
// are programmer errors and throw TypeError. No logging here.

'use strict';

const { isValidId, isPlainObject, normalizeTime } = require('../contract');
const { RISK_ALERT_LEVELS } = require('../alerts/alertConfig');
const { ESCALATION_TRIGGER, toPolicyRecord } = require('./escalationPolicy');

const ESCALATIONS_TABLE = 'ueba_risk_escalations';
const RECORD_FUNCTION = 'ueba_escalation_record';
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRIGGERS = Object.values(ESCALATION_TRIGGER);
const CANDIDATE_KEYS = new Set([
  'user_id', 'trigger_type', 'to_score_id', 'from_score_id', 'title', 'summary', 'details',
]);
const MAX_LIST = 500;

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
  requireUuid(c.to_score_id, 'candidate.to_score_id');
  if (c.from_score_id !== null && c.from_score_id !== undefined) requireUuid(c.from_score_id, 'candidate.from_score_id');
  if (typeof c.title !== 'string' || c.title.length < 1 || c.title.length > 200) throw new TypeError('candidate.title must be 1-200 characters');
  if (typeof c.summary !== 'string' || c.summary.length < 1 || c.summary.length > 1000) {
    throw new TypeError('candidate.summary must be 1-1000 characters');
  }
  if (c.details !== undefined && !isPlainObject(c.details)) throw new TypeError('candidate.details must be an object');
}

// -> { ok: true, outcome: 'recorded' | 'duplicate', escalationId, escalationKey,
//      alertEffect, alertId, notificationAlertId }
//    { ok: false, reason: 'not_qualifying' | 'invalid_candidate' | 'db_error', error }
async function recordEscalation(client, candidate, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  validateCandidate(candidate);
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  const policy = toPolicyRecord(options.policy);
  const riskAlertMinLevel = options.riskAlertMinLevel === undefined ? 'high' : options.riskAlertMinLevel;
  if (!RISK_ALERT_LEVELS.includes(riskAlertMinLevel)) {
    throw new TypeError(`riskAlertMinLevel must be one of ${RISK_ALERT_LEVELS.join(', ')}`);
  }
  const nowIso = resolveNowIso(options.now);
  const payload = {
    user_id: candidate.user_id,
    trigger_type: candidate.trigger_type,
    to_score_id: candidate.to_score_id,
    from_score_id: candidate.from_score_id || null,
    title: candidate.title,
    summary: candidate.summary,
    details: candidate.details || {},
    policy,
    risk_alert_min_level: riskAlertMinLevel,
  };
  const { data, error } = await client.rpc(RECORD_FUNCTION, { p_candidate: payload, p_now: nowIso });
  if (error) {
    const reason = error.code === 'P0002' ? 'not_qualifying' : error.code === '22023' ? 'invalid_candidate' : 'db_error';
    return { ok: false, reason, error: error.message };
  }
  if (!isPlainObject(data) || typeof data.outcome !== 'string') return { ok: false, reason: 'invalid_store_result' };
  return {
    ok: true,
    outcome: data.outcome,
    escalationId: data.escalation_id,
    escalationKey: data.escalation_key,
    alertEffect: data.alert_effect,
    alertId: data.alert_id || null,
    notificationAlertId: data.notification_alert_id || null,
  };
}

async function getEscalation(client, escalationId) {
  requireUuid(escalationId, 'escalationId');
  const { data, error } = await client.from(ESCALATIONS_TABLE).select('*').eq('id', escalationId).limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, escalation: Array.isArray(data) && data.length > 0 ? data[0] : null };
}

// Newest first. `from` inclusive, `to` exclusive (on created_at). Bounded.
async function listEscalations(client, query = {}) {
  if (!isPlainObject(query)) throw new TypeError('query must be an object');
  if (query.userId !== undefined && !isValidId(query.userId)) throw new TypeError('userId is invalid');
  if (query.triggerType !== undefined && !TRIGGERS.includes(query.triggerType)) {
    throw new TypeError(`triggerType must be one of ${TRIGGERS.join(', ')}`);
  }
  const fromIso = query.from === undefined ? null : normalizeTime(query.from);
  const toIso = query.to === undefined ? null : normalizeTime(query.to);
  if (query.from !== undefined && fromIso === null) throw new TypeError('from must be an ISO 8601 time with an offset');
  if (query.to !== undefined && toIso === null) throw new TypeError('to must be an ISO 8601 time with an offset');
  const limit = query.limit === undefined ? 100 : query.limit;
  if (!Number.isInteger(limit) || limit < 1 || limit > MAX_LIST) throw new TypeError(`limit must be an integer from 1 to ${MAX_LIST}`);

  let q = client.from(ESCALATIONS_TABLE).select('*');
  if (query.userId !== undefined) q = q.eq('user_id', query.userId);
  if (query.triggerType !== undefined) q = q.eq('trigger_type', query.triggerType);
  if (fromIso !== null) q = q.gte('created_at', fromIso);
  if (toIso !== null) q = q.lt('created_at', toIso);
  const { data, error } = await q.order('created_at', { ascending: false }).limit(limit);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, rows: data || [] };
}

module.exports = {
  ESCALATIONS_TABLE,
  RECORD_FUNCTION,
  recordEscalation,
  getEscalation,
  listEscalations,
};
