// UEBA risk pipeline -- job bookkeeping (UEBA completion, Phase 5).
// Thin wrappers over the migration 0055 functions. See docs/ueba-risk-pipeline.md.
//
//   listCandidates(client, { after, limit, maxScan, overlapSeconds, configHash })
//   markProgress(client, userId, { outcome, scoreId, checkedAt, now })
//   listPipelineUsers(client, { after, limit })
//   listBackfillInstants(client, userId, { from, to, limit })
//
// Database failures never throw: { ok: false, reason, error }. Bad arguments
// are programmer errors and throw TypeError. No logging here.

'use strict';

const { isValidId, normalizeTime, isPlainObject } = require('../contract');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HASH_RE = /^[0-9a-f]{64}$/;
const PROGRESS_TABLE = 'ueba_risk_pipeline_progress';

function requireInt(value, name, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) throw new TypeError(`${name} must be an integer from ${min} to ${max}`);
}

function requireTime(value, name) {
  const iso = normalizeTime(value);
  if (iso === null) throw new TypeError(`${name} must be a valid Date or ISO 8601 time with an offset`);
  return iso;
}

function optionalUser(value, name) {
  if (value === undefined || value === null) return null;
  if (!isValidId(value)) throw new TypeError(`${name} must be a user id (1-128 characters)`);
  return value;
}

function dbError(error) {
  return { ok: false, reason: error.code === '22023' ? 'invalid_arguments' : 'db_error', error: error.message };
}

// -> { ok: true, users, nextAfter, more, checkpoint }
async function listCandidates(client, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const after = optionalUser(options.after, 'after');
  requireInt(options.limit, 'limit', 1, 500);
  requireInt(options.maxScan, 'maxScan', 1, 10000);
  requireInt(options.overlapSeconds, 'overlapSeconds', 0, 3600);
  if (typeof options.configHash !== 'string' || !HASH_RE.test(options.configHash)) throw new TypeError('configHash must be a sha256 hex string');
  const { data, error } = await client.rpc('ueba_risk_pipeline_candidates', {
    p_after: after,
    p_limit: options.limit,
    p_max_scan: options.maxScan,
    p_overlap_seconds: options.overlapSeconds,
    p_config_hash: options.configHash,
  });
  if (error) return dbError(error);
  if (!isPlainObject(data) || !Array.isArray(data.users)) return { ok: false, reason: 'invalid_result' };
  const checkpoint = normalizeTime(data.checkpoint);
  if (checkpoint === null) return { ok: false, reason: 'invalid_result' };
  return { ok: true, users: data.users, nextAfter: data.next_after || null, more: data.more === true, checkpoint };
}

// outcome 'completed' needs scoreId; 'no_evidence' must not have one.
async function markProgress(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const { outcome, scoreId = null } = options;
  if (outcome !== 'completed' && outcome !== 'no_evidence') throw new TypeError('outcome must be completed or no_evidence');
  if ((outcome === 'completed') !== (scoreId !== null)) throw new TypeError('scoreId is required exactly when outcome is completed');
  if (scoreId !== null && (typeof scoreId !== 'string' || !UUID_RE.test(scoreId))) throw new TypeError('scoreId must be a uuid');
  const checkedAt = requireTime(options.checkedAt, 'checkedAt');
  const nowIso = requireTime(options.now === undefined ? new Date() : options.now, 'now');
  const { data, error } = await client.rpc('ueba_risk_pipeline_mark', {
    p_user_id: userId,
    p_outcome: outcome,
    p_score_id: scoreId,
    p_checked_at: checkedAt,
    p_now: nowIso,
  });
  if (error) return error.code === 'P0002' ? { ok: false, reason: 'score_not_found', error: error.message } : dbError(error);
  return { ok: true, progress: isPlainObject(data) ? data : null };
}

async function getProgress(client, userId) {
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const { data, error } = await client.from(PROGRESS_TABLE).select('*').eq('user_id', userId).limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, progress: Array.isArray(data) && data.length > 0 ? data[0] : null };
}

// -> { ok: true, users, more }
async function listPipelineUsers(client, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const after = optionalUser(options.after, 'after');
  requireInt(options.limit, 'limit', 1, 1000);
  const { data, error } = await client.rpc('ueba_risk_pipeline_users', { p_after: after, p_limit: options.limit });
  if (error) return dbError(error);
  if (!isPlainObject(data) || !Array.isArray(data.users)) return { ok: false, reason: 'invalid_result' };
  return { ok: true, users: data.users, more: data.more === true };
}

// -> { ok: true, instants: [iso, ...] (oldest first), more }
async function listBackfillInstants(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const from = requireTime(options.from, 'from');
  const to = requireTime(options.to, 'to');
  requireInt(options.limit, 'limit', 1, 400);
  const { data, error } = await client.rpc('ueba_risk_backfill_instants', {
    p_user_id: userId, p_from: from, p_to: to, p_limit: options.limit,
  });
  if (error) return dbError(error);
  if (!isPlainObject(data) || !Array.isArray(data.instants)) return { ok: false, reason: 'invalid_result' };
  const instants = data.instants.map((t) => normalizeTime(t));
  if (instants.some((t) => t === null)) return { ok: false, reason: 'invalid_result' };
  return { ok: true, instants, more: data.more === true };
}

module.exports = {
  PROGRESS_TABLE,
  listCandidates,
  markProgress,
  getProgress,
  listPipelineUsers,
  listBackfillInstants,
};
