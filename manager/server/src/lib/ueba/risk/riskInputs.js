// UEBA user risk score -- evidence reads (UEBA completion, Phase 2).
//
//   resolveLatestAsOf(client, userId, { notAfter })   newest scored instant
//   loadRiskInputs(client, userId, { asOf, config })  evidence for one score
//
// Both are bounded reads through the server's service-role supabase-js client
// (passed in by the caller, like every other UEBA module). The evidence query
// is the database function ueba_risk_inputs (migration 0052), so the window,
// the "persistent as of" rule and the row cap are applied in one place.
//
// Database failures never throw: they return { ok: false, reason, error }.
// Bad arguments are programmer errors and throw TypeError.

'use strict';

const { isValidId, normalizeTime, isPlainObject } = require('../contract');

const RESULTS_TABLE = 'ueba_anomaly_results';
const INPUTS_FUNCTION = 'ueba_risk_inputs';
const DAY_SECONDS = 86400;

function requireUser(userId) {
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
}

function requireTime(value, name) {
  const iso = value instanceof Date ? normalizeTime(value) : normalizeTime(value);
  if (iso === null) throw new TypeError(`${name} must be a valid Date or ISO 8601 time with an offset`);
  return iso;
}

// The newest observation time stored for the user, not later than notAfter.
// Observation rows are written for every scored day (NORMAL included), so this
// is the end of the user's latest scored local day: the natural as_of.
// -> { ok: true, asOf: iso | null } (null: the user has no observation yet)
async function resolveLatestAsOf(client, userId, { notAfter } = {}) {
  requireUser(userId);
  const limit = requireTime(notAfter, 'notAfter');
  const { data, error } = await client
    .from(RESULTS_TABLE)
    .select('occurred_at')
    .eq('user_id', userId)
    .lte('occurred_at', limit)
    .order('occurred_at', { ascending: false })
    .limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  const row = Array.isArray(data) && data.length > 0 ? data[0] : null;
  if (!row) return { ok: true, asOf: null };
  const asOf = normalizeTime(row.occurred_at);
  if (asOf === null) return { ok: false, reason: 'invalid_evidence_time' };
  return { ok: true, asOf };
}

function numberOrNull(value) {
  if (value === null || value === undefined) return null;
  const n = typeof value === 'number' ? value : Number(value);
  return Number.isFinite(n) ? n : null;
}

// -> { ok: true, inputs } in the shape computeUserRisk() expects.
async function loadRiskInputs(client, userId, { asOf, config } = {}) {
  requireUser(userId);
  const asOfIso = requireTime(asOf, 'asOf');
  if (!isPlainObject(config) || !Number.isInteger(config.windowDays) || !Number.isInteger(config.maxEvidenceRows)) {
    throw new TypeError('config is required (resolveRiskConfig)');
  }

  const { data, error } = await client.rpc(INPUTS_FUNCTION, {
    p_user_id: userId,
    p_as_of: asOfIso,
    p_window_seconds: config.windowDays * DAY_SECONDS,
    p_max_rows: config.maxEvidenceRows,
  });
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  if (!isPlainObject(data) || !Array.isArray(data.flagged) || !Array.isArray(data.episodes)) {
    return { ok: false, reason: 'invalid_evidence' };
  }

  // Numeric columns can arrive as strings from some drivers; normalise them
  // here so the engine only ever sees numbers or null.
  const flagged = data.flagged.map((r) => ({
    id: r.id,
    activity_type: r.activity_type,
    occurred_at: r.occurred_at,
    anomaly_level: r.anomaly_level,
    absolute_score: numberOrNull(r.absolute_score),
    threshold_anomalous: numberOrNull(r.threshold_anomalous),
    sample_count: r.sample_count === null || r.sample_count === undefined ? null : numberOrNull(r.sample_count),
  }));
  const episodes = data.episodes.map((e) => ({
    id: e.id,
    activity_type: e.activity_type,
    persistence_trigger_at: e.persistence_trigger_at,
    closed_at: e.closed_at === undefined ? null : e.closed_at,
    last_detected_at: e.last_detected_at,
    window_seconds: numberOrNull(e.window_seconds),
  }));

  return {
    ok: true,
    inputs: {
      user_id: userId,
      as_of: normalizeTime(data.as_of) || asOfIso,
      window_start: normalizeTime(data.window_start),
      classified_count: Number(data.classified_count),
      flagged_total: Number(data.flagged_total),
      truncated: data.truncated === true,
      flagged,
      episodes,
    },
  };
}

module.exports = { resolveLatestAsOf, loadRiskInputs, RESULTS_TABLE, INPUTS_FUNCTION };
