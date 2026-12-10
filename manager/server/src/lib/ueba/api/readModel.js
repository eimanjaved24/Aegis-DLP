// UEBA completion, Phase 5: the read side behind routes/uebaRisk.js and
// routes/uebaAlerts.js. See docs/ueba-risk-pipeline.md ("API").
//
// Every list is bounded (limit 1..500, default 100) and keyset-paginated
// through the migration 0055 functions: `next_cursor` is an opaque token for
// the next page (null on the last page), stable under concurrent inserts.
// Query values arrive as strings from the URL; everything is validated here
// and a caller mistake is a UebaInputError (HTTP 400), never a 500.
//
// Projections are explicit: a response carries what an investigator needs
// (ids, codes, numbers, times), not every stored column. In particular the
// anomaly row's source_event_id (a pointer to raw activity) is not returned.
//
// No business logic is duplicated: scores, alerts and escalations are read as
// the Phase 2-4 engines stored them, and alert changes go through the Phase 3
// transition function.

'use strict';

const { UebaInputError } = require('../repository');
const { canonicalUserIdForQuery, UUID_RE } = require('../identity');
const { isValidId } = require('../contract');
const { SCORE_COLUMNS, STATE_COLUMNS, RISK_LEVEL, configHash, DEFAULT_RISK_CONFIG } = require('../risk');
const { ALERT_STATUSES, ALERT_SEVERITIES, ALERT_TRIGGER } = require('../alerts/alertConfig');
const { ESCALATION_TRIGGER, toPolicyRecord } = require('../escalation/escalationPolicy');
const escalationStore = require('../escalation/escalationStore');

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 500;
const DAY_MS = 86400000;
// A timestamptz as the database serialises it, e.g. 2026-12-09T10:00:00.123456+00:00
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}(:?\d{2})?)$/;

const ANOMALY_COLUMNS = Object.freeze([
  'id', 'user_id', 'activity_type', 'occurred_at', 'window_start', 'window_end',
  'observed_value', 'baseline_mean', 'baseline_standard_deviation', 'sample_count',
  'deviation', 'deviation_direction', 'z_score', 'method', 'primary_score', 'absolute_score',
  'anomaly_level', 'threshold_suspicious', 'threshold_anomalous', 'threshold_source', 'reason',
  'calculated_at', 'created_at',
]);
const EPISODE_COLUMNS = Object.freeze([
  'id', 'user_id', 'activity_type', 'status', 'first_detected_at', 'last_detected_at',
  'became_persistent_at', 'closed_at', 'close_reason', 'observation_window_start',
  'observation_window_end', 'window_seconds', 'persistence_threshold', 'min_distinct_periods',
  'qualifying_anomaly_count', 'anomalous_count', 'suspicious_count', 'distinct_period_count',
  'total_anomaly_count', 'latest_anomaly_level', 'latest_anomaly_result_id', 'created_at', 'updated_at',
]);
const ALERT_COLUMNS = Object.freeze([
  'id', 'user_id', 'trigger_type', 'activity_type', 'severity', 'status', 'title', 'summary',
  'first_seen_at', 'last_seen_at', 'occurrence_count', 'risk_score_id', 'risk_status', 'risk_score',
  'risk_level', 'risk_as_of', 'scoring_version', 'config_hash', 'persistence_id',
  'acknowledged_at', 'acknowledged_by', 'resolved_at', 'resolved_by', 'resolution', 'resolution_note',
  'created_at', 'updated_at',
]);
const OCCURRENCE_COLUMNS = Object.freeze([
  'dedupe_key', 'alert_id', 'trigger_type', 'severity', 'evidence_at', 'persistence_id',
  'anomaly_result_id', 'risk_score_id', 'escalation_id', 'details', 'effect', 'created_at',
]);
const ESCALATION_COLUMNS = Object.freeze([
  'id', 'user_id', 'trigger_type', 'severity', 'from_score_id', 'from_status', 'from_level',
  'from_score', 'from_as_of', 'to_score_id', 'to_status', 'to_level', 'to_score', 'to_as_of',
  'delta', 'level_since', 'scoring_version', 'config_hash', 'policy_version', 'policy_hash',
  'policy', 'risk_alert_min_level', 'summary', 'details', 'alert_id', 'alert_effect', 'source', 'created_at',
]);
const HISTORY_COLUMNS = Object.freeze(SCORE_COLUMNS.filter((c) => c !== 'components'));

const ANOMALY_LEVELS = Object.freeze(['SUSPICIOUS', 'ANOMALOUS']);
const EPISODE_STATUSES = Object.freeze(['TRACKING', 'PERSISTENT', 'RECOVERED', 'EXPIRED']);
const RISK_LEVELS = Object.freeze(Object.values(RISK_LEVEL));
const ALERT_TRIGGERS = Object.freeze(Object.values(ALERT_TRIGGER));
const ESCALATION_TRIGGERS = Object.freeze(Object.values(ESCALATION_TRIGGER));

function pick(row, columns) {
  const out = {};
  for (const c of columns) out[c] = row[c] === undefined ? null : row[c];
  return out;
}

// ---------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------

function parseUser(raw, name = 'user_id') {
  const id = canonicalUserIdForQuery(raw);
  if (!id || !isValidId(id)) throw new UebaInputError(`${name} is not valid`);
  return id;
}

function optionalUser(raw) {
  return raw === undefined || raw === '' ? null : parseUser(raw);
}

function parseUuid(raw, name) {
  if (typeof raw !== 'string' || !UUID_RE.test(raw)) throw new UebaInputError(`${name} must be a valid id`);
  return raw.toLowerCase();
}

function parseLimit(raw) {
  if (raw === undefined || raw === '') return DEFAULT_LIMIT;
  const n = Number(raw);
  if (typeof raw !== 'string' && typeof raw !== 'number') throw new UebaInputError('limit must be a positive integer');
  if (!Number.isInteger(n) || n < 1 || n > MAX_LIMIT) throw new UebaInputError(`limit must be an integer from 1 to ${MAX_LIMIT}`);
  return n;
}

// Comma-separated list (or repeated parameter) of allowed values.
function parseList(raw, allowed, name, transform = (v) => v) {
  if (raw === undefined || raw === '') return null;
  const parts = (Array.isArray(raw) ? raw : [raw]).flatMap((v) => String(v).split(',')).map((v) => transform(v.trim()));
  if (parts.length === 0 || parts.length > allowed.length || !parts.every((p) => allowed.includes(p))) {
    throw new UebaInputError(`${name} must be from: ${allowed.join(', ')}`);
  }
  return [...new Set(parts)];
}

function parseTime(raw, name) {
  if (typeof raw !== 'string' || raw.length > 40) throw new UebaInputError(`${name} must be an ISO 8601 time`);
  const t = new Date(raw);
  if (Number.isNaN(t.getTime())) throw new UebaInputError(`${name} must be an ISO 8601 time`);
  return t;
}

// [from, to) with defaults (to = now, from = to - defaultDays) and a cap.
function parseWindow(query, { defaultDays, maxDays, now }) {
  const to = query.to === undefined || query.to === '' ? now : parseTime(query.to, 'to');
  const from = query.from === undefined || query.from === ''
    ? new Date(to.getTime() - defaultDays * DAY_MS)
    : parseTime(query.from, 'from');
  if (to <= from) throw new UebaInputError('to must be after from');
  if (to - from > maxDays * DAY_MS) throw new UebaInputError(`time range may not exceed ${maxDays} days`);
  return { from: from.toISOString(), to: to.toISOString() };
}

// Opaque keyset cursors.
function encodeCursor(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function decodeTimeCursor(raw) {
  if (raw === undefined || raw === '') return null;
  try {
    if (typeof raw !== 'string' || raw.length > 200) throw new Error('bad');
    const { t, i } = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    // Kept verbatim: timestamptz has microseconds, a JS Date only
    // milliseconds, and a truncated key would skip rows on the next page.
    if (typeof t !== 'string' || t.length > 40 || !TIMESTAMP_RE.test(t) || Number.isNaN(Date.parse(t))
        || typeof i !== 'string' || !UUID_RE.test(i)) throw new Error('bad');
    return { ts: t, id: i };
  } catch (_) {
    throw new UebaInputError('cursor is not valid');
  }
}

function decodeScoreCursor(raw) {
  if (raw === undefined || raw === '') return null;
  try {
    if (typeof raw !== 'string' || raw.length > 400) throw new Error('bad');
    const { s, u } = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    if (!Number.isInteger(s) || s < 0 || s > 100 || !isValidId(u)) throw new Error('bad');
    return { score: s, user: u };
  } catch (_) {
    throw new UebaInputError('cursor is not valid');
  }
}

function page(rows, limit, columns, cursorOf) {
  return {
    data: rows.map((r) => pick(r, columns)),
    limit,
    next_cursor: rows.length === limit ? encodeCursor(cursorOf(rows[rows.length - 1])) : null,
  };
}

async function rpcRows(client, name, args) {
  const { data, error } = await client.rpc(name, args);
  if (error) {
    if (error.code === '22023') throw new UebaInputError('invalid query');
    throw new Error(`${name}: ${error.message}`);
  }
  return Array.isArray(data) ? data : [];
}

async function selectOne(client, table, columns, column, value) {
  const { data, error } = await client.from(table).select(columns.join(',')).eq(column, value).limit(1);
  if (error) throw new Error(`${table}: ${error.message}`);
  return Array.isArray(data) && data.length > 0 ? pick(data[0], columns) : null;
}

// ---------------------------------------------------------------------
// Risk
// ---------------------------------------------------------------------

// The engine configuration the server runs with (no secrets: weights, bands,
// thresholds and the policy, plus their hashes).
function describeConfig(config) {
  return {
    risk: { ...config.riskConfig, config_hash: configHash(config.riskConfig) },
    alerts: { ...config.alertConfig },
    escalation: toPolicyRecord(config.policy),
  };
}

async function riskOverview(client, { query = {}, now = new Date(), config }) {
  let trendDays = 30;
  if (query.trend_days !== undefined && query.trend_days !== '') {
    trendDays = Number(query.trend_days);
    if (!Number.isInteger(trendDays) || trendDays < 1 || trendDays > 90) throw new UebaInputError('trend_days must be an integer from 1 to 90');
  }
  const activeHash = configHash(config ? config.riskConfig : DEFAULT_RISK_CONFIG);
  const { data, error } = await client.rpc('ueba_api_risk_overview', {
    p_now: now.toISOString(), p_trend_days: trendDays, p_config_hash: activeHash,
  });
  if (error) throw new Error(`ueba_api_risk_overview: ${error.message}`);
  return { ...data, config_hash: activeHash, generated_at: now.toISOString() };
}

async function listRiskUsers(client, query = {}) {
  const levels = parseList(query.level, RISK_LEVELS, 'level', (v) => v.toLowerCase());
  let minScore = null;
  if (query.min_score !== undefined && query.min_score !== '') {
    minScore = Number(query.min_score);
    if (!Number.isInteger(minScore) || minScore < 0 || minScore > 100) throw new UebaInputError('min_score must be an integer from 0 to 100');
  }
  const limit = parseLimit(query.limit);
  const cursor = decodeScoreCursor(query.cursor);
  const rows = await rpcRows(client, 'ueba_api_risk_users', {
    p_levels: levels, p_min_score: minScore, p_limit: limit,
    p_after_score: cursor ? cursor.score : null, p_after_user: cursor ? cursor.user : null,
  });
  return page(rows, limit, STATE_COLUMNS, (r) => ({ s: r.score, u: r.user_id }));
}

// Current state + the snapshot it points at (with its explanation).
async function getRiskUser(client, rawUserId) {
  const userId = parseUser(rawUserId, 'userId');
  const state = await selectOne(client, 'ueba_user_risk_state', STATE_COLUMNS, 'user_id', userId);
  if (!state) return null;
  const snapshot = await selectOne(client, 'ueba_user_risk_scores', SCORE_COLUMNS, 'id', state.latest_score_id);
  return { user_id: userId, state, snapshot };
}

async function listRiskHistory(client, rawUserId, query = {}, now = new Date()) {
  const userId = parseUser(rawUserId, 'userId');
  const { from, to } = parseWindow(query, { defaultDays: 30, maxDays: 366, now });
  const limit = parseLimit(query.limit);
  const cursor = decodeTimeCursor(query.cursor);
  const rows = await rpcRows(client, 'ueba_api_risk_history', {
    p_user_id: userId, p_from: from, p_to: to, p_limit: limit,
    p_before_ts: cursor ? cursor.ts : null, p_before_id: cursor ? cursor.id : null,
  });
  return { ...page(rows, limit, HISTORY_COLUMNS, (r) => ({ t: r.as_of, i: r.id })), user_id: userId, from, to };
}

// ---------------------------------------------------------------------
// Anomalies and episodes
// ---------------------------------------------------------------------

async function listAnomalies(client, query = {}, now = new Date()) {
  const { from, to } = parseWindow(query, { defaultDays: 7, maxDays: 90, now });
  const userId = optionalUser(query.user_id);
  const levels = parseList(query.level, ANOMALY_LEVELS, 'level', (v) => v.toUpperCase());
  let family = null;
  if (query.family !== undefined && query.family !== '') {
    if (typeof query.family !== 'string' || !/^[a-z][a-z0-9_]{0,63}$/.test(query.family)) throw new UebaInputError('family is not valid');
    family = query.family;
  }
  const limit = parseLimit(query.limit);
  const cursor = decodeTimeCursor(query.cursor);
  const rows = await rpcRows(client, 'ueba_api_anomalies', {
    p_from: from, p_to: to, p_user_id: userId, p_levels: levels, p_family: family, p_limit: limit,
    p_before_ts: cursor ? cursor.ts : null, p_before_id: cursor ? cursor.id : null,
  });
  return { ...page(rows, limit, ANOMALY_COLUMNS, (r) => ({ t: r.occurred_at, i: r.id })), from, to };
}

async function listPersistentAnomalies(client, query = {}) {
  const statuses = parseList(query.status, EPISODE_STATUSES, 'status', (v) => v.toUpperCase());
  const userId = optionalUser(query.user_id);
  const limit = parseLimit(query.limit);
  const cursor = decodeTimeCursor(query.cursor);
  const rows = await rpcRows(client, 'ueba_api_persistent_anomalies', {
    p_statuses: statuses, p_user_id: userId, p_limit: limit,
    p_before_ts: cursor ? cursor.ts : null, p_before_id: cursor ? cursor.id : null,
  });
  return page(rows, limit, EPISODE_COLUMNS, (r) => ({ t: r.created_at, i: r.id }));
}

// ---------------------------------------------------------------------
// Alerts and escalations
// ---------------------------------------------------------------------

async function listAlerts(client, query = {}) {
  const statuses = parseList(query.status, ALERT_STATUSES, 'status', (v) => v.toLowerCase());
  const severities = parseList(query.severity, ALERT_SEVERITIES, 'severity', (v) => v.toLowerCase());
  const triggers = parseList(query.trigger, ALERT_TRIGGERS, 'trigger', (v) => v.toLowerCase());
  const userId = optionalUser(query.user_id);
  const limit = parseLimit(query.limit);
  const cursor = decodeTimeCursor(query.cursor);
  const rows = await rpcRows(client, 'ueba_api_alerts', {
    p_statuses: statuses, p_severities: severities, p_triggers: triggers, p_user_id: userId, p_limit: limit,
    p_before_ts: cursor ? cursor.ts : null, p_before_id: cursor ? cursor.id : null,
  });
  return page(rows, limit, ALERT_COLUMNS, (r) => ({ t: r.created_at, i: r.id }));
}

// Alert + its occurrences (the evidence references, newest first, max 100).
async function getAlert(client, rawId) {
  const id = parseUuid(rawId, 'id');
  const alert = await selectOne(client, 'ueba_behavioral_alerts', ALERT_COLUMNS, 'id', id);
  if (!alert) return null;
  const { data, error } = await client
    .from('ueba_behavioral_alert_occurrences')
    .select(OCCURRENCE_COLUMNS.join(','))
    .eq('alert_id', id)
    .order('evidence_at', { ascending: false })
    .limit(100);
  if (error) throw new Error(`ueba_behavioral_alert_occurrences: ${error.message}`);
  return { alert, occurrences: (data || []).map((r) => pick(r, OCCURRENCE_COLUMNS)) };
}

async function listEscalations(client, query = {}, now = new Date()) {
  const { from, to } = parseWindow(query, { defaultDays: 30, maxDays: 366, now });
  const userId = optionalUser(query.user_id);
  const triggers = parseList(query.trigger, ESCALATION_TRIGGERS, 'trigger', (v) => v.toLowerCase());
  const limit = parseLimit(query.limit);
  const cursor = decodeTimeCursor(query.cursor);
  const rows = await rpcRows(client, 'ueba_api_escalations', {
    p_user_id: userId, p_triggers: triggers, p_from: from, p_to: to, p_limit: limit,
    p_before_ts: cursor ? cursor.ts : null, p_before_id: cursor ? cursor.id : null,
  });
  return { ...page(rows, limit, ESCALATION_COLUMNS, (r) => ({ t: r.created_at, i: r.id })), from, to };
}

// ---------------------------------------------------------------------
// Investigation bundle
// ---------------------------------------------------------------------

// One user's state, open alerts, active episodes, recent escalations and
// baseline module status. Each part is bounded. `baseline` is read through
// the injected getBaseline (lib/ueba/baseline/service.js) so the baseline
// shape stays owned by that module.
async function userSummary(client, rawUserId, { getBaseline } = {}) {
  const userId = parseUser(rawUserId, 'userId');
  const [risk, alerts, episodes, escalations, baseline] = await Promise.all([
    getRiskUser(client, userId),
    rpcRows(client, 'ueba_api_alerts', {
      p_statuses: ['open', 'acknowledged'], p_severities: null, p_triggers: null, p_user_id: userId,
      p_limit: 50, p_before_ts: null, p_before_id: null,
    }),
    rpcRows(client, 'ueba_api_persistent_anomalies', {
      p_statuses: ['TRACKING', 'PERSISTENT'], p_user_id: userId, p_limit: 50, p_before_ts: null, p_before_id: null,
    }),
    // the user's newest escalations, whenever recorded (Phase 4 store)
    escalationStore.listEscalations(client, { userId, limit: 20 }).then((r) => {
      if (!r.ok) throw new Error(`ueba_risk_escalations: ${r.error || r.reason}`);
      return r.rows;
    }),
    getBaseline ? getBaseline(userId) : Promise.resolve(null),
  ]);
  const hasAnything = risk || alerts.length || episodes.length || escalations.length || baseline;
  if (!hasAnything) return null;
  return {
    user_id: userId,
    risk: risk ? { state: risk.state, snapshot: risk.snapshot } : null,
    open_alerts: alerts.map((r) => pick(r, ALERT_COLUMNS)),
    active_episodes: episodes.map((r) => pick(r, EPISODE_COLUMNS)),
    recent_escalations: escalations.map((r) => pick(r, ESCALATION_COLUMNS)),
    baseline: baseline
      ? {
        status: baseline.status === undefined ? null : baseline.status,
        status_reason: baseline.status_reason === undefined ? null : baseline.status_reason,
        calculated_at: baseline.calculated_at === undefined ? null : baseline.calculated_at,
        modules: (baseline.modules || []).map((m) => ({
          module: m.module, activity_type: m.activity_type, status: m.status,
          status_reason: m.status_reason, telemetry_status: m.telemetry_status,
        })),
      }
      : null,
  };
}

module.exports = {
  UebaInputError,
  DEFAULT_LIMIT,
  MAX_LIMIT,
  ANOMALY_COLUMNS,
  EPISODE_COLUMNS,
  ALERT_COLUMNS,
  OCCURRENCE_COLUMNS,
  ESCALATION_COLUMNS,
  HISTORY_COLUMNS,
  parseUuid,
  describeConfig,
  riskOverview,
  listRiskUsers,
  getRiskUser,
  listRiskHistory,
  listAnomalies,
  listPersistentAnomalies,
  listAlerts,
  getAlert,
  listEscalations,
  userSummary,
};
