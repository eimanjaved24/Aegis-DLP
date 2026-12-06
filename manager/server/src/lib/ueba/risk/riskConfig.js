// UEBA user risk score -- configuration (UEBA completion, Phase 2).
//
// Every weight, window and level band of the risk score lives ONLY here (and
// in the environment). The defaults are initial values calibrated on synthetic
// scenarios (docs/ueba-risk-scoring.md), not tuned on real data: change them
// through the environment as the team learns what normal looks like.
//
// Every stored score carries RISK_SCORING_VERSION and configHash(config), so a
// score can always be traced to the exact formula and parameters it came from.
// Bump RISK_SCORING_VERSION whenever the formula in riskScore.js changes.
//
// Environment (all optional; invalid values throw at load, they are never
// silently replaced by defaults -- same rule as anomalyConfig.js):
//   UEBA_RISK_WINDOW_DAYS               evidence window, days            default 14
//   UEBA_RISK_HALF_LIFE_DAYS            recency half-life, days          default 7
//   UEBA_RISK_SUSPICIOUS_WEIGHT         weight of a SUSPICIOUS row       default 0.4
//   UEBA_RISK_ANOMALOUS_WEIGHT          weight of an ANOMALOUS row       default 1
//   UEBA_RISK_MAGNITUDE_CAP             max |score| / anomalous thr.     default 2
//   UEBA_RISK_FULL_CONFIDENCE_SAMPLES   baseline days for full confidence default 21
//   UEBA_RISK_FAMILY_CAP                max anomaly sum per family       default 3
//   UEBA_RISK_AGGREGATE_FAMILY_WEIGHT   weight of overall/daily families default 0.5
//   UEBA_RISK_PERSISTENCE_WEIGHT        per family with a persistent episode, default 1.5
//   UEBA_RISK_DIVERSITY_STEP            per extra specific family        default 0.15
//   UEBA_RISK_DIVERSITY_CAP             max diversity multiplier         default 1.6
//   UEBA_RISK_DIVERSITY_MIN_CONTRIBUTION  min own contribution for a family
//                                       to count toward diversity        default 0.25
//   UEBA_RISK_CURVE_K                   saturation constant              default 5
//   UEBA_RISK_LEVELS                    JSON {"medium":25,"high":50,"critical":75}
//   UEBA_RISK_MAX_EVIDENCE_ROWS         flagged rows read per score      default 2000

'use strict';

const crypto = require('node:crypto');
const { isFiniteNumber, isPlainObject } = require('../contract');

// The formula version. Part of every stored score and of the config hash.
const RISK_SCORING_VERSION = 1;

const RISK_LEVEL = Object.freeze({
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
});

const RISK_STATUS = Object.freeze({
  SCORED: 'scored',
  INSUFFICIENT_DATA: 'insufficient_data',
});

// Detection activity families (the part of activity_type before ':'). These
// two summarise the others (all activity / per-day activity), so a burst in a
// specific family usually shows in them too: they count at a reduced weight
// and never count toward category diversity.
const AGGREGATE_FAMILIES = Object.freeze(['overall_activity', 'daily_activity']);

const DEFAULT_RISK_CONFIG = Object.freeze({
  windowDays: 14,
  halfLifeDays: 7,
  levelWeights: Object.freeze({ SUSPICIOUS: 0.4, ANOMALOUS: 1 }),
  magnitudeCap: 2,
  fullConfidenceSamples: 21,
  familyCap: 3,
  aggregateFamilyWeight: 0.5,
  persistenceWeight: 1.5,
  diversityStep: 0.15,
  diversityCap: 1.6,
  // A quarter of one fresh, full-confidence ANOMALOUS row at its threshold:
  // a 13-day-old SUSPICIOUS trace at |z| 2.4 (0.4 x 0.8 x 0.28 = ~0.09) no
  // longer raises the multiplier,
  // while any persistent family (1.5) and any real anomaly do.
  diversityMinContribution: 0.25,
  curveK: 5,
  levels: Object.freeze({ medium: 25, high: 50, critical: 75 }),
  maxEvidenceRows: 2000,
});

const KNOWN_KEYS = new Set(Object.keys(DEFAULT_RISK_CONFIG));

function num(value, name, { min, max, minExclusive = false, integer = false }) {
  if (!isFiniteNumber(value)) throw new TypeError(`ueba risk config: ${name} must be a finite number`);
  if (integer && !Number.isInteger(value)) throw new TypeError(`ueba risk config: ${name} must be an integer`);
  if (minExclusive ? !(value > min) : value < min) {
    throw new TypeError(`ueba risk config: ${name} must be ${minExclusive ? '>' : '>='} ${min}`);
  }
  if (value > max) throw new TypeError(`ueba risk config: ${name} must be <= ${max}`);
  return value;
}

function resolveLevels(levels) {
  if (!isPlainObject(levels)) throw new TypeError('ueba risk config: levels must be an object');
  for (const key of Object.keys(levels)) {
    if (!['medium', 'high', 'critical'].includes(key)) throw new TypeError(`ueba risk config: unknown level "${key}"`);
  }
  const medium = num(levels.medium, 'levels.medium', { min: 1, max: 100, integer: true });
  const high = num(levels.high, 'levels.high', { min: 1, max: 100, integer: true });
  const critical = num(levels.critical, 'levels.critical', { min: 1, max: 100, integer: true });
  if (!(medium < high && high < critical)) {
    throw new TypeError('ueba risk config: levels must be ascending: medium < high < critical');
  }
  return Object.freeze({ medium, high, critical });
}

function resolveLevelWeights(weights) {
  if (!isPlainObject(weights)) throw new TypeError('ueba risk config: levelWeights must be an object');
  for (const key of Object.keys(weights)) {
    if (!['SUSPICIOUS', 'ANOMALOUS'].includes(key)) throw new TypeError(`ueba risk config: unknown level weight "${key}"`);
  }
  const suspicious = num(weights.SUSPICIOUS, 'levelWeights.SUSPICIOUS', { min: 0, max: 10, minExclusive: true });
  const anomalous = num(weights.ANOMALOUS, 'levelWeights.ANOMALOUS', { min: 0, max: 10, minExclusive: true });
  if (!(suspicious <= anomalous)) {
    throw new TypeError('ueba risk config: a SUSPICIOUS row cannot weigh more than an ANOMALOUS one');
  }
  return Object.freeze({ SUSPICIOUS: suspicious, ANOMALOUS: anomalous });
}

// overrides: any subset of DEFAULT_RISK_CONFIG (levelWeights / levels may be
// partial). Invalid configuration is an operator/programmer error: TypeError.
function resolveRiskConfig(overrides) {
  if (overrides !== undefined && !isPlainObject(overrides)) throw new TypeError('ueba risk config must be an object');
  const input = overrides || {};
  for (const key of Object.keys(input)) {
    if (!KNOWN_KEYS.has(key)) throw new TypeError(`ueba risk config: unknown setting "${key}"`);
  }
  const d = DEFAULT_RISK_CONFIG;
  const pick = (key) => (input[key] === undefined ? d[key] : input[key]);

  const config = {
    windowDays: num(pick('windowDays'), 'windowDays', { min: 1, max: 90, integer: true }),
    halfLifeDays: num(pick('halfLifeDays'), 'halfLifeDays', { min: 0, max: 90, minExclusive: true }),
    levelWeights: resolveLevelWeights({ ...d.levelWeights, ...(input.levelWeights || {}) }),
    magnitudeCap: num(pick('magnitudeCap'), 'magnitudeCap', { min: 1, max: 10 }),
    fullConfidenceSamples: num(pick('fullConfidenceSamples'), 'fullConfidenceSamples', { min: 1, max: 365, integer: true }),
    familyCap: num(pick('familyCap'), 'familyCap', { min: 0, max: 100, minExclusive: true }),
    aggregateFamilyWeight: num(pick('aggregateFamilyWeight'), 'aggregateFamilyWeight', { min: 0, max: 1 }),
    persistenceWeight: num(pick('persistenceWeight'), 'persistenceWeight', { min: 0, max: 100 }),
    diversityStep: num(pick('diversityStep'), 'diversityStep', { min: 0, max: 1 }),
    diversityCap: num(pick('diversityCap'), 'diversityCap', { min: 1, max: 10 }),
    diversityMinContribution: num(pick('diversityMinContribution'), 'diversityMinContribution', { min: 0, max: 100 }),
    curveK: num(pick('curveK'), 'curveK', { min: 0, max: 1000, minExclusive: true }),
    levels: resolveLevels({ ...d.levels, ...(input.levels || {}) }),
    maxEvidenceRows: num(pick('maxEvidenceRows'), 'maxEvidenceRows', { min: 1, max: 10000, integer: true }),
  };
  return Object.freeze(config);
}

const ENV_NUMBERS = Object.freeze([
  ['UEBA_RISK_WINDOW_DAYS', 'windowDays'],
  ['UEBA_RISK_HALF_LIFE_DAYS', 'halfLifeDays'],
  ['UEBA_RISK_MAGNITUDE_CAP', 'magnitudeCap'],
  ['UEBA_RISK_FULL_CONFIDENCE_SAMPLES', 'fullConfidenceSamples'],
  ['UEBA_RISK_FAMILY_CAP', 'familyCap'],
  ['UEBA_RISK_AGGREGATE_FAMILY_WEIGHT', 'aggregateFamilyWeight'],
  ['UEBA_RISK_PERSISTENCE_WEIGHT', 'persistenceWeight'],
  ['UEBA_RISK_DIVERSITY_STEP', 'diversityStep'],
  ['UEBA_RISK_DIVERSITY_CAP', 'diversityCap'],
  ['UEBA_RISK_DIVERSITY_MIN_CONTRIBUTION', 'diversityMinContribution'],
  ['UEBA_RISK_CURVE_K', 'curveK'],
  ['UEBA_RISK_MAX_EVIDENCE_ROWS', 'maxEvidenceRows'],
]);

function readNumber(env, name) {
  const raw = env[name];
  if (raw === undefined || raw === '') return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value)) throw new TypeError(`${name} must be a finite number`);
  return value;
}

// Pure over its argument so it can be tested without touching process.env.
function loadRiskConfigFromEnv(env = process.env) {
  const overrides = {};
  for (const [name, key] of ENV_NUMBERS) {
    const value = readNumber(env, name);
    if (value !== undefined) overrides[key] = value;
  }
  const weights = {};
  const susp = readNumber(env, 'UEBA_RISK_SUSPICIOUS_WEIGHT');
  const anom = readNumber(env, 'UEBA_RISK_ANOMALOUS_WEIGHT');
  if (susp !== undefined) weights.SUSPICIOUS = susp;
  if (anom !== undefined) weights.ANOMALOUS = anom;
  if (Object.keys(weights).length > 0) overrides.levelWeights = weights;

  const rawLevels = env.UEBA_RISK_LEVELS;
  if (rawLevels !== undefined && rawLevels !== '') {
    try {
      overrides.levels = JSON.parse(rawLevels);
    } catch {
      throw new TypeError('UEBA_RISK_LEVELS must be valid JSON');
    }
  }
  return resolveRiskConfig(overrides);
}

// JSON with object keys sorted at every depth: equal configs -> equal text.
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

// Identifies formula version + every parameter. Two scores with the same
// config hash were computed by the same rules.
function configHash(config) {
  return sha256(canonicalJson({ scoring_version: RISK_SCORING_VERSION, config }));
}

// The level a score falls in under the given bands. Lower bounds inclusive.
function levelFor(score, levels) {
  if (!Number.isInteger(score) || score < 0 || score > 100) throw new TypeError('score must be an integer 0..100');
  if (score >= levels.critical) return RISK_LEVEL.CRITICAL;
  if (score >= levels.high) return RISK_LEVEL.HIGH;
  if (score >= levels.medium) return RISK_LEVEL.MEDIUM;
  return RISK_LEVEL.LOW;
}

module.exports = {
  RISK_SCORING_VERSION,
  RISK_LEVEL,
  RISK_STATUS,
  AGGREGATE_FAMILIES,
  DEFAULT_RISK_CONFIG,
  resolveRiskConfig,
  loadRiskConfigFromEnv,
  configHash,
  canonicalJson,
  sha256,
  levelFor,
};
