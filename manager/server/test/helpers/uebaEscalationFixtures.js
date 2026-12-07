// TEST FIXTURES ONLY. Never import this from src/.
//
// Hand-built risk snapshots in the shape storeRiskSnapshot() takes, so an
// escalation test controls the score directly and stores it through the
// real ueba_risk_store (0052). Synthetic users and values only.

'use strict';

const crypto = require('node:crypto');
const { DEFAULT_RISK_CONFIG, configHash } = require('../../src/lib/ueba/risk/riskConfig');

const CONFIG_HASH = configHash(DEFAULT_RISK_CONFIG);
const DAY_MS = 86400000;
const BASE = Date.parse('2026-10-01T00:00:00.000Z');

const dayIso = (d, hours = 0) => new Date(BASE + d * DAY_MS + hours * 3600000).toISOString();
const clockAt = (d, hours = 0) => () => new Date(BASE + d * DAY_MS + hours * 3600000);

function levelFor(score) {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

// score null -> insufficient_data
function snapshotPayload(userId, asOf, score, over = {}) {
  const scored = score !== null;
  const configHashValue = over.config_hash || CONFIG_HASH;
  return {
    user_id: userId,
    as_of: asOf,
    window_start: new Date(Date.parse(asOf) - 14 * DAY_MS).toISOString(),
    status: scored ? 'scored' : 'insufficient_data',
    score: scored ? score : null,
    risk_level: scored ? levelFor(score) : null,
    threshold_medium: 25,
    threshold_high: 50,
    threshold_critical: 75,
    raw_score: scored ? score / 10 : 0,
    anomaly_component: scored ? score / 10 : 0,
    persistence_component: 0,
    diversity_multiplier: 1,
    classified_count: scored ? 1 : 0,
    flagged_count: 0,
    anomalous_count: 0,
    suspicious_count: 0,
    persistent_episode_count: 0,
    family_count: 0,
    components: {},
    evidence_hash: crypto.createHash('sha256').update(`${userId}|${asOf}|${score}|${over.salt || ''}`).digest('hex'),
    scoring_version: 1,
    config_hash: configHashValue,
    calculated_at: asOf,
    ...Object.fromEntries(Object.entries(over).filter(([k]) => k !== 'salt')),
  };
}

module.exports = { CONFIG_HASH, DAY_MS, dayIso, clockAt, levelFor, snapshotPayload };
