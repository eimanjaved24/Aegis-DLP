// UEBA behavioural risk escalation -- the rules (UEBA completion, Phase 4).
//
//   evaluateEscalationCandidates({ userId, to, from, state, policy }) -> candidates
//
// Pure and deterministic: no I/O, no clock. Inputs are Phase 2's stored
// artefacts, so there is no second scoring system:
//   to     a ueba_user_risk_scores row (normally the user's current snapshot)
//   from   the user's latest snapshot under the same config_hash with an
//          earlier as_of, or null when there is none
//   state  the user's ueba_user_risk_state row (sustained_critical is judged
//          only when `to` is the state's current snapshot)
//
// Triggers (master plan section 11; parameters from the policy):
//   level_increase      to is scored, rank(to) > rank(from), to >= min level.
//                       No earlier scored level (first score, or from is
//                       insufficient_data) counts as rank 0 (owner decision).
//   score_jump          to.score - from.score >= jumpPoints and
//                       to.as_of - from.as_of <= jumpDays (both inclusive)
//   sustained_critical  current state critical and
//                       to.as_of - level_since >= sustainedDays (inclusive;
//                       evidence time, so a stale state never accumulates days)
//   de_escalation       both scored and rank(to) < rank(from) (history only)
//
// ueba_escalation_record (0054) re-checks every condition against the stored
// snapshots, derives the predecessor itself, builds the escalation key and
// decides the alert effect (covered / cooldown / alert). Titles and summaries
// carry codes and numbers only -- never the person's id.

'use strict';

const { isValidId, isPlainObject } = require('../contract');
const { ESCALATION_TRIGGER, resolveEscalationPolicy } = require('./escalationPolicy');

const RANK = Object.freeze({ low: 1, medium: 2, high: 3, critical: 4 });
const DAY_MS = 86400000;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function rankOf(snapshot) {
  if (!snapshot || snapshot.status !== 'scored') return 0;
  return RANK[snapshot.risk_level] || 0;
}

function round(value, digits = 2) {
  const f = 10 ** digits;
  return Math.round(value * f) / f;
}

function checkSnapshot(s, userId, name) {
  if (!isPlainObject(s)) throw new TypeError(`${name} must be a risk snapshot`);
  if (typeof s.id !== 'string' || !UUID_RE.test(s.id)) throw new TypeError(`${name}.id must be a uuid`);
  if (s.user_id !== userId) throw new TypeError(`${name} belongs to another user`);
  if (!['scored', 'insufficient_data'].includes(s.status)) throw new TypeError(`${name}.status is unknown`);
  if (Number.isNaN(Date.parse(s.as_of))) throw new TypeError(`${name}.as_of must be a time`);
  if (s.status === 'scored' && (!Number.isInteger(s.score) || !RANK[s.risk_level])) {
    throw new TypeError(`${name} is scored but has no score or level`);
  }
}

function levelText(snapshot) {
  if (!snapshot) return 'no earlier level';
  return snapshot.status === 'scored' ? snapshot.risk_level : 'insufficient data';
}

function evaluateEscalationCandidates({ userId, to, from = null, state = null, policy } = {}) {
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  const p = resolveEscalationPolicy(policy);
  checkSnapshot(to, userId, 'to');
  if (from !== null) {
    checkSnapshot(from, userId, 'from');
    if (from.config_hash !== to.config_hash) throw new TypeError('from must be scored under the same configuration as to');
    if (!(Date.parse(from.as_of) < Date.parse(to.as_of))) throw new TypeError('from must be earlier than to');
  }
  if (state !== null && (!isPlainObject(state) || state.user_id !== userId)) {
    throw new TypeError('state must be the same user\'s risk state or null');
  }

  const toRank = rankOf(to);
  const fromRank = rankOf(from);
  const base = { user_id: userId, to_score_id: to.id.toLowerCase(), from_score_id: from ? from.id.toLowerCase() : null };
  const out = [];

  // level_increase
  if (to.status === 'scored' && toRank > fromRank && toRank >= RANK[p.minEscalationLevel]) {
    out.push({
      ...base,
      trigger_type: ESCALATION_TRIGGER.LEVEL_INCREASE,
      title: `Risk escalation: level ${to.risk_level}`,
      summary: `The user's behavioural risk level rose from ${levelText(from)} to ${to.risk_level} `
        + `(score ${from && from.status === 'scored' ? `${from.score} to ` : ''}${to.score}; `
        + `policy minimum ${p.minEscalationLevel}).`,
      details: {
        reason: 'level_increase',
        from_level: from && from.status === 'scored' ? from.risk_level : null,
        to_level: to.risk_level,
        from_score: from && from.status === 'scored' ? from.score : null,
        to_score: to.score,
        min_escalation_level: p.minEscalationLevel,
      },
    });
  }

  // score_jump
  if (from && from.status === 'scored' && to.status === 'scored') {
    const delta = to.score - from.score;
    const elapsedMs = Date.parse(to.as_of) - Date.parse(from.as_of);
    if (delta >= p.jumpPoints && elapsedMs <= p.jumpDays * DAY_MS) {
      out.push({
        ...base,
        trigger_type: ESCALATION_TRIGGER.SCORE_JUMP,
        title: `Risk escalation: score +${delta}`,
        summary: `The user's behavioural risk score rose from ${from.score} to ${to.score} (+${delta}) `
          + `within ${round(elapsedMs / DAY_MS)} days (policy: at least ${p.jumpPoints} points within ${p.jumpDays} days).`,
        details: {
          reason: 'score_jump',
          from_score: from.score,
          to_score: to.score,
          delta,
          elapsed_days: round(elapsedMs / DAY_MS, 4),
          jump_points: p.jumpPoints,
          jump_days: p.jumpDays,
          to_level: to.risk_level,
        },
      });
    }
  }

  // sustained_critical
  if (state && state.latest_score_id && state.latest_score_id.toLowerCase() === base.to_score_id
      && state.status === 'scored' && state.risk_level === 'critical' && to.risk_level === 'critical'
      && state.level_since) {
    const sinceMs = Date.parse(to.as_of) - Date.parse(state.level_since);
    if (sinceMs >= p.sustainedDays * DAY_MS) {
      out.push({
        ...base,
        trigger_type: ESCALATION_TRIGGER.SUSTAINED_CRITICAL,
        title: 'Risk escalation: sustained critical',
        summary: `The user's behavioural risk has been critical for ${round(sinceMs / DAY_MS)} days of evidence `
          + `(score ${to.score}; policy: ${p.sustainedDays} days).`,
        details: {
          reason: 'sustained_critical',
          to_score: to.score,
          level_since: state.level_since,
          critical_days: round(sinceMs / DAY_MS, 4),
          sustained_days: p.sustainedDays,
        },
      });
    }
  }

  // de_escalation (history only)
  if (from && from.status === 'scored' && to.status === 'scored' && toRank < fromRank) {
    out.push({
      ...base,
      trigger_type: ESCALATION_TRIGGER.DE_ESCALATION,
      title: `Risk de-escalation: level ${to.risk_level}`,
      summary: `The user's behavioural risk level fell from ${from.risk_level} to ${to.risk_level} `
        + `(score ${from.score} to ${to.score}).`,
      details: {
        reason: 'de_escalation',
        from_level: from.risk_level,
        to_level: to.risk_level,
        from_score: from.score,
        to_score: to.score,
      },
    });
  }

  return out.map((c) => Object.freeze(c));
}

module.exports = { evaluateEscalationCandidates, RISK_LEVEL_RANK: RANK };
