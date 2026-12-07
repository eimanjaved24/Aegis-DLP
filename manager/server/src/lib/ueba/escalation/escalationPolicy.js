// UEBA behavioural risk escalation -- policy (UEBA completion, Phase 4).
//
// Only the settings the master plan (section 11) defines, with its defaults.
// Invalid values throw at load and are never silently replaced by defaults
// (same rule as anomalyConfig.js, risk/riskConfig.js, alerts/alertConfig.js).
//
// Environment (optional): UEBA_RISK_ESCALATION_POLICY, a JSON object with any
// subset of:
//   minEscalationLevel  lowest level a level_increase escalates at
//                       (medium | high | critical)                 default medium
//   jumpPoints          score_jump: rise of at least this many points
//                       (integer 1-100)                            default 20
//   jumpDays            ... since a previous snapshot at most this many days
//                       older (0 < days <= 90)                     default 3
//   sustainedDays       sustained_critical: critical for at least this many
//                       days of evidence time (0 < days <= 90)     default 3
//   cooldownHours       per user per trigger, no second escalation alert
//                       within this many hours of evidence time; the
//                       escalation is still recorded (0 = off, <= 720)
//                                                                  default 24
// The upper bounds are sanity limits: 90 days is the longest risk window
// (riskConfig windowDays), 720 h is 30 days. The database function checks
// the same bounds.

'use strict';

const { isFiniteNumber, isPlainObject } = require('../contract');
const { canonicalJson, sha256 } = require('../risk/riskConfig');

const ESCALATION_TRIGGER = Object.freeze({
  LEVEL_INCREASE: 'level_increase',
  SCORE_JUMP: 'score_jump',
  SUSTAINED_CRITICAL: 'sustained_critical',
  DE_ESCALATION: 'de_escalation',
});

// Outcome of an escalation for the risk_escalation alert (see 0054).
const ESCALATION_ALERT_EFFECT = Object.freeze({
  CREATED: 'created',
  GROUPED: 'grouped',
  SEVERITY_RAISED: 'severity_raised',
  COVERED: 'covered',
  SUPPRESSED: 'suppressed',
  NONE: 'none',
});

// Change whenever the meaning of a policy setting changes.
const ESCALATION_POLICY_VERSION = 1;

const ESCALATION_MIN_LEVELS = Object.freeze(['medium', 'high', 'critical']);

const DEFAULT_ESCALATION_POLICY = Object.freeze({
  minEscalationLevel: 'medium',
  jumpPoints: 20,
  jumpDays: 3,
  sustainedDays: 3,
  cooldownHours: 24,
});

const KNOWN_KEYS = new Set(Object.keys(DEFAULT_ESCALATION_POLICY));

function days(value, name) {
  if (!isFiniteNumber(value) || value <= 0 || value > 90) {
    throw new TypeError(`ueba escalation policy: ${name} must be a number of days greater than 0 and at most 90`);
  }
  return value;
}

function resolveEscalationPolicy(overrides) {
  if (overrides !== undefined && !isPlainObject(overrides)) throw new TypeError('ueba escalation policy must be an object');
  const input = overrides || {};
  for (const key of Object.keys(input)) {
    if (!KNOWN_KEYS.has(key)) throw new TypeError(`ueba escalation policy: unknown setting "${key}"`);
  }
  const pick = (key) => (input[key] === undefined ? DEFAULT_ESCALATION_POLICY[key] : input[key]);

  const minEscalationLevel = pick('minEscalationLevel');
  if (!ESCALATION_MIN_LEVELS.includes(minEscalationLevel)) {
    throw new TypeError(`ueba escalation policy: minEscalationLevel must be one of ${ESCALATION_MIN_LEVELS.join(', ')}`);
  }
  const jumpPoints = pick('jumpPoints');
  if (!Number.isInteger(jumpPoints) || jumpPoints < 1 || jumpPoints > 100) {
    throw new TypeError('ueba escalation policy: jumpPoints must be an integer from 1 to 100');
  }
  const cooldownHours = pick('cooldownHours');
  if (!isFiniteNumber(cooldownHours) || cooldownHours < 0 || cooldownHours > 720) {
    throw new TypeError('ueba escalation policy: cooldownHours must be a number from 0 to 720');
  }
  return Object.freeze({
    minEscalationLevel,
    jumpPoints,
    jumpDays: days(pick('jumpDays'), 'jumpDays'),
    sustainedDays: days(pick('sustainedDays'), 'sustainedDays'),
    cooldownHours,
  });
}

// Identifies the policy version + every setting (key-order independent).
function policyHash(policy) {
  return sha256(canonicalJson({ policy_version: ESCALATION_POLICY_VERSION, policy: resolveEscalationPolicy(policy) }));
}

// The policy as the database function receives and stores it.
function toPolicyRecord(policy) {
  const p = resolveEscalationPolicy(policy);
  return {
    version: ESCALATION_POLICY_VERSION,
    hash: policyHash(p),
    min_escalation_level: p.minEscalationLevel,
    jump_points: p.jumpPoints,
    jump_days: p.jumpDays,
    sustained_days: p.sustainedDays,
    cooldown_hours: p.cooldownHours,
  };
}

// Pure over its argument so it can be tested without touching process.env.
function loadEscalationPolicyFromEnv(env = process.env) {
  const raw = env.UEBA_RISK_ESCALATION_POLICY;
  if (raw === undefined || raw.trim() === '') return resolveEscalationPolicy({});
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new TypeError('UEBA_RISK_ESCALATION_POLICY must be valid JSON');
  }
  if (!isPlainObject(parsed)) throw new TypeError('UEBA_RISK_ESCALATION_POLICY must be a JSON object');
  return resolveEscalationPolicy(parsed);
}

module.exports = {
  ESCALATION_TRIGGER,
  ESCALATION_ALERT_EFFECT,
  ESCALATION_POLICY_VERSION,
  ESCALATION_MIN_LEVELS,
  DEFAULT_ESCALATION_POLICY,
  resolveEscalationPolicy,
  policyHash,
  toPolicyRecord,
  loadEscalationPolicyFromEnv,
};
