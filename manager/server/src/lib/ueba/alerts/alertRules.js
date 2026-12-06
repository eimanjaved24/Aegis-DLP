// UEBA behavioural alerts -- the rules (UEBA completion, Phase 3).
//
//   evaluateAlertCandidates({ userId, state, inputs, config }) -> candidates
//
// Pure and deterministic: no I/O, no clock. The inputs are Phase 2's own
// artefacts, so there is no second scoring system:
//   state   the user's ueba_user_risk_state row (0052): the current score,
//           band and level_since
//   inputs  ueba_risk_inputs() at state.as_of, as normalised by
//           risk/riskInputs.js: the flagged anomaly rows in the risk window and
//           the persistent episodes that COUNT at as_of (Phase 2's three
//           rules: persistent by then, not closed, own window not expired)
//
// Triggers (master plan section 10.2):
//   persistent_anomaly  every episode in inputs.episodes
//   extreme_anomaly     every ANOMALOUS flagged row with
//                       absolute_score >= extremeFactor x threshold_anomalous
//   risk_threshold      state is 'scored' and its level is >= riskMinLevel
//                       (high | critical); severity = the level
//
// A candidate names the evidence; ueba_alert_upsert (0053) re-reads and
// verifies it, derives the dedupe key, activity and evidence time from the
// stored rows, and decides create / group / duplicate. Titles and summaries
// carry codes and numbers only -- never the person's name or event content.

'use strict';

const { isValidId, isPlainObject, isFiniteNumber } = require('../contract');
const { ALERT_TRIGGER, RISK_ALERT_LEVELS, resolveAlertConfig } = require('./alertConfig');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const TRIGGER_ORDER = [ALERT_TRIGGER.RISK_THRESHOLD, ALERT_TRIGGER.PERSISTENT_ANOMALY, ALERT_TRIGGER.EXTREME_ANOMALY];

function round(value, digits = 4) {
  const f = 10 ** digits;
  return Math.round(value * f) / f;
}

function clip(text, max) {
  return text.length <= max ? text : `${text.slice(0, max - 1)}…`;
}

function persistentCandidates(userId, inputs, config) {
  const seen = new Set();
  const out = [];
  for (const e of inputs.episodes) {
    if (!isPlainObject(e) || typeof e.id !== 'string' || !UUID_RE.test(e.id) || !isValidId(e.activity_type)) continue;
    const id = e.id.toLowerCase();
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({
      user_id: userId,
      trigger_type: ALERT_TRIGGER.PERSISTENT_ANOMALY,
      severity: config.persistentSeverity,
      persistence_id: id,
      title: clip(`Persistent anomaly: ${e.activity_type}`, 200),
      summary: clip(
        `Repeated anomalies in ${e.activity_type} formed a persistent episode`
          + (Number.isSafeInteger(e.window_seconds) ? ` (persistence window ${Math.round(e.window_seconds / 3600)} h).` : '.'),
        1000,
      ),
      details: {
        reason: 'episode_persistent',
        window_seconds: Number.isSafeInteger(e.window_seconds) ? e.window_seconds : null,
        persistence_trigger_at: e.persistence_trigger_at || null,
        last_detected_at: e.last_detected_at || null,
      },
      sort: `${e.activity_type}\u0000${id}`,
    });
  }
  return out;
}

function extremeCandidates(userId, inputs, config) {
  const seen = new Set();
  const out = [];
  for (const r of inputs.flagged) {
    if (!isPlainObject(r) || r.anomaly_level !== 'ANOMALOUS') continue;
    if (typeof r.id !== 'string' || !UUID_RE.test(r.id) || !isValidId(r.activity_type)) continue;
    if (!isFiniteNumber(r.absolute_score) || !isFiniteNumber(r.threshold_anomalous) || r.threshold_anomalous <= 0) continue;
    const ratio = r.absolute_score / r.threshold_anomalous;
    if (ratio < config.extremeFactor) continue; // inclusive lower bound
    const id = r.id.toLowerCase();
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({
      user_id: userId,
      trigger_type: ALERT_TRIGGER.EXTREME_ANOMALY,
      severity: config.extremeSeverity,
      anomaly_result_id: id,
      title: clip(`Extreme anomaly: ${r.activity_type}`, 200),
      summary: clip(
        `One ${r.activity_type} observation scored ${round(ratio, 2)}x its anomalous threshold `
          + `(alert factor ${config.extremeFactor}).`,
        1000,
      ),
      details: {
        reason: 'score_far_past_threshold',
        absolute_score: round(r.absolute_score),
        threshold_anomalous: round(r.threshold_anomalous),
        ratio: round(ratio),
        extreme_factor: config.extremeFactor,
        sample_count: Number.isSafeInteger(r.sample_count) ? r.sample_count : null,
        occurred_at: r.occurred_at || null,
      },
      sort: `${r.activity_type}\u0000${r.occurred_at}\u0000${id}`,
    });
  }
  return out;
}

function riskCandidate(userId, state, config) {
  if (!isPlainObject(state) || state.status !== 'scored') return [];
  const level = state.risk_level;
  if (!RISK_ALERT_LEVELS.includes(level)) return [];
  if (RISK_ALERT_LEVELS.indexOf(level) < RISK_ALERT_LEVELS.indexOf(config.riskMinLevel)) return [];
  if (!state.level_since) return [];
  return [{
    user_id: userId,
    trigger_type: ALERT_TRIGGER.RISK_THRESHOLD,
    severity: level,
    risk_level: level,
    title: `User risk ${level}`,
    summary: clip(`The user's behavioural risk score is ${state.score} (${level}), at this level since ${state.level_since}.`, 1000),
    details: {
      reason: 'risk_level_reached',
      score: state.score,
      risk_level: level,
      level_since: state.level_since,
      as_of: state.as_of,
      scoring_version: state.scoring_version,
      config_hash: state.config_hash,
      min_level: config.riskMinLevel,
    },
    sort: level,
  }];
}

function compare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function evaluateAlertCandidates({ userId, state = null, inputs, config } = {}) {
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const resolved = resolveAlertConfig(config);
  if (!isPlainObject(inputs) || !Array.isArray(inputs.flagged) || !Array.isArray(inputs.episodes)) {
    throw new TypeError('inputs must be risk inputs (flagged and episodes arrays)');
  }
  if (inputs.user_id !== undefined && inputs.user_id !== userId) throw new TypeError('inputs belong to another user');
  if (state !== null && (!isPlainObject(state) || (state.user_id !== undefined && state.user_id !== userId))) {
    throw new TypeError('state must be the same user\'s risk state or null');
  }
  const all = [
    ...riskCandidate(userId, state, resolved),
    ...persistentCandidates(userId, inputs, resolved),
    ...extremeCandidates(userId, inputs, resolved),
  ];
  all.sort((a, b) => compare(TRIGGER_ORDER.indexOf(a.trigger_type), TRIGGER_ORDER.indexOf(b.trigger_type)) || compare(a.sort, b.sort));
  return all.map(({ sort, ...candidate }) => Object.freeze(candidate));
}

module.exports = { evaluateAlertCandidates };
