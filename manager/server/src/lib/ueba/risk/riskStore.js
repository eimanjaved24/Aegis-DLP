// UEBA user risk score -- storage (UEBA completion, Phase 2).
//
//   storeRiskSnapshot(client, snapshot, { now })       write one score
//   getRiskState(client, userId)                        current score of a user
//   listRiskHistory(client, userId, { from, to, limit }) a user's history
//   listRiskLeaderboard(client, { limit, levels })      highest current scores
//
// Writes go through ueba_risk_store (migration 0052): one transaction,
// serialised per user, keyed by (user_id, as_of, config_hash). Storing the
// same evidence twice writes nothing; new evidence for the same instant
// re-derives the row (revision + 1); an older instant never moves the
// current state backwards. Nothing is incremented, so retries, replays and
// concurrent writers cannot inflate a score.
//
// Database failures never throw: they return { ok: false, reason, error }.
// Bad arguments are programmer errors and throw TypeError.

'use strict';

const { isValidId, normalizeTime, isPlainObject } = require('../contract');
const { RISK_LEVEL } = require('./riskConfig');

const SCORES_TABLE = 'ueba_user_risk_scores';
const STATE_TABLE = 'ueba_user_risk_state';
const STORE_FUNCTION = 'ueba_risk_store';

const SCORE_COLUMNS = Object.freeze([
  'id', 'user_id', 'as_of', 'window_start', 'status', 'score', 'risk_level',
  'threshold_medium', 'threshold_high', 'threshold_critical',
  'raw_score', 'anomaly_component', 'persistence_component', 'diversity_multiplier',
  'classified_count', 'flagged_count', 'anomalous_count', 'suspicious_count',
  'persistent_episode_count', 'family_count', 'components',
  'evidence_hash', 'scoring_version', 'config_hash', 'revision',
  'calculated_at', 'created_at', 'updated_at',
]);

const STATE_COLUMNS = Object.freeze([
  'user_id', 'latest_score_id', 'status', 'score', 'risk_level', 'as_of',
  'scoring_version', 'config_hash', 'level_since',
  'previous_status', 'previous_score', 'previous_level', 'previous_as_of', 'updated_at',
]);

// The snapshot fields the database function reads.
const SNAPSHOT_FIELDS = Object.freeze(SCORE_COLUMNS.filter((c) => !['id', 'revision', 'created_at', 'updated_at'].includes(c)));

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;

function resolveClock(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) throw new TypeError('options.now must return a valid Date');
  return value.toISOString();
}

function checkLimit(limit) {
  const value = limit === undefined ? DEFAULT_LIMIT : limit;
  if (!Number.isInteger(value) || value < 1 || value > MAX_LIMIT) {
    throw new TypeError(`limit must be an integer between 1 and ${MAX_LIMIT}`);
  }
  return value;
}

async function storeRiskSnapshot(client, snapshot, options = {}) {
  if (!isPlainObject(snapshot)) throw new TypeError('snapshot must be the object computeUserRisk() returned');
  for (const field of SNAPSHOT_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(snapshot, field)) throw new TypeError(`snapshot.${field} is missing`);
  }
  const nowIso = resolveClock(options.now);
  const payload = {};
  for (const field of SNAPSHOT_FIELDS) payload[field] = snapshot[field];

  const { data, error } = await client.rpc(STORE_FUNCTION, { p_snapshot: payload, p_now: nowIso });
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  if (!isPlainObject(data) || !isPlainObject(data.snapshot)) return { ok: false, reason: 'invalid_store_result' };
  return {
    ok: true,
    snapshot: data.snapshot,
    snapshotChanged: data.snapshot_changed === true,
    stateChanged: data.state_changed === true,
    previous: isPlainObject(data.previous) ? data.previous : null,
    current: isPlainObject(data.current) ? data.current : null,
  };
}

async function getRiskState(client, userId) {
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const { data, error } = await client.from(STATE_TABLE).select(STATE_COLUMNS.join(',')).eq('user_id', userId).limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, state: Array.isArray(data) && data.length > 0 ? data[0] : null };
}

// Newest first. `from` inclusive, `to` exclusive.
async function listRiskHistory(client, userId, query = {}) {
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const limit = checkLimit(query.limit);
  const fromIso = query.from === undefined ? null : normalizeTime(query.from);
  const toIso = query.to === undefined ? null : normalizeTime(query.to);
  if (query.from !== undefined && fromIso === null) throw new TypeError('from must be an ISO 8601 time with an offset');
  if (query.to !== undefined && toIso === null) throw new TypeError('to must be an ISO 8601 time with an offset');

  let builder = client.from(SCORES_TABLE).select(SCORE_COLUMNS.join(',')).eq('user_id', userId);
  if (fromIso !== null) builder = builder.gte('as_of', fromIso);
  if (toIso !== null) builder = builder.lt('as_of', toIso);
  builder = builder.order('as_of', { ascending: false }).limit(limit);
  const { data, error } = await builder;
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, rows: data || [] };
}

// Highest current score first; users without a score are not listed.
async function listRiskLeaderboard(client, query = {}) {
  const limit = checkLimit(query.limit);
  const levels = query.levels;
  if (levels !== undefined) {
    const valid = Object.values(RISK_LEVEL);
    if (!Array.isArray(levels) || levels.length === 0 || !levels.every((l) => valid.includes(l))) {
      throw new TypeError('levels must be a non-empty array of risk levels');
    }
  }
  let builder = client.from(STATE_TABLE).select(STATE_COLUMNS.join(',')).eq('status', 'scored');
  if (levels !== undefined) builder = builder.in('risk_level', levels);
  builder = builder.order('score', { ascending: false }).limit(limit);
  const { data, error } = await builder;
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, rows: data || [] };
}

module.exports = {
  SCORES_TABLE,
  STATE_TABLE,
  STORE_FUNCTION,
  SCORE_COLUMNS,
  STATE_COLUMNS,
  DEFAULT_LIMIT,
  MAX_LIMIT,
  storeRiskSnapshot,
  getRiskState,
  listRiskHistory,
  listRiskLeaderboard,
};
