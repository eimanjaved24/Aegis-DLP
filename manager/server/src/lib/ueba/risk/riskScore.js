// UEBA user risk score -- the scoring engine (UEBA completion, Phase 2).
//
//   computeUserRisk(inputs, config, { now }) -> snapshot
//
// Pure and deterministic: the result depends only on the evidence passed in,
// the configuration and the injected clock (used for calculated_at only, never
// for the score). No I/O, no logging. Input is the evidence of
// ueba_risk_inputs() (migration 0052) as normalised by riskInputs.js.
//
// What counts as evidence (all already stored by the existing pipeline):
//   * SUSPICIOUS / ANOMALOUS rows of public.ueba_anomaly_results in the window
//     window_start < occurred_at <= as_of
//   * episodes of public.ueba_persistent_anomalies that were PERSISTENT at as_of:
//     the evidence that made them persistent is <= as_of, they were not closed
//     by as_of, and last_detected_at > as_of - window_seconds (their own window
//     still holds a qualifying anomaly). The same three rules as
//     ueba_risk_inputs (0052); the third keeps an episode nothing re-evaluates
//     (activity no longer observed, sweeper off) from counting forever
//   * the number of classified observations (NORMAL included) in the window,
//     which only decides whether the user was observed at all
// Unclassified levels (INSUFFICIENT_DATA, ZERO_VARIANCE, INVALID_INPUT) never
// contribute: a missing baseline is not risk.
//
// Anomaly rows carry no "severity" or "confidence" column (0047). They are
// derived from what IS stored:
//   severity    level weight x magnitude, magnitude = |score| / anomalous
//               threshold of that row, capped (a row at exactly its anomalous
//               threshold has magnitude 1)
//   confidence  sample_count / fullConfidenceSamples, capped at 1: sample_count
//               is the number of baseline days behind the row's mean and
//               standard deviation, so a thin baseline counts less
//
// Formula (RISK_SCORING_VERSION 1):
//   x(a)      = levelWeight(a) x magnitude(a) x confidence(a) x recency(a) x familyWeight(a)
//               recency(a) = 0.5 ^ (ageDays / halfLifeDays), age measured to as_of
//   F(f)      = min( sum of x(a) over family f, familyCap )
//   A         = sum of F(f)
//   P         = persistenceWeight x sum of familyWeight(f) over families with a
//               persistent episode
//   D         = min( 1 + diversityStep x max(0, specificFamilies - 1), diversityCap )
//   raw       = (A + P) x D
//   score     = round( 100 x (1 - e^(-raw / curveK)) )            0..100
//   family    = activity_type up to the first ':' (or '#', for hashed ids)
//   familyWeight = aggregateFamilyWeight for overall_activity / daily_activity, else 1
//   specificFamilies = non-aggregate families whose own contribution
//                F(f) + persistence(f) is at least diversityMinContribution, so a
//                negligible trace of a behaviour cannot raise the multiplier
//
// The configuration is normalised with resolveRiskConfig() on entry: a partial
// config is completed with the defaults, an invalid one throws TypeError, and
// config_hash always describes the configuration actually applied.
//
// Duplicate evidence cannot inflate the score:
//   * the store already keeps one row per (user, activity, occurred_at); here
//     every anomaly id and episode id is counted once even if passed twice
//   * a burst seen through many breakdown metrics of one activity is bounded
//     by familyCap; the aggregate families are down-weighted and excluded from
//     diversity, so one event stream is not counted as several behaviours
//   * persistence counts families, not episodes
//   * nothing is incremented: every score is re-derived from the evidence
//
// Status: 'scored' when the window holds at least one classified observation
// or persistent episode (score 0 then means "observed, nothing unusual");
// otherwise 'insufficient_data' with no score -- never a fabricated 0.

'use strict';

const { isValidId, normalizeTime, isFiniteNumber, isPlainObject } = require('../contract');
const { roundForDisplay } = require('../statistics');
const {
  RISK_SCORING_VERSION,
  RISK_STATUS,
  AGGREGATE_FAMILIES,
  resolveRiskConfig,
  configHash,
  canonicalJson,
  sha256,
  levelFor,
} = require('./riskConfig');

const DAY_MS = 86400000;
const FLAGGED_LEVELS = Object.freeze(['SUSPICIOUS', 'ANOMALOUS']);
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_TOP_CONTRIBUTORS = 10;
const MAX_LISTED_EPISODES = 10;
const MAX_LISTED_FAMILIES = 16;
const MAX_FAMILY_NAME = 64;

const SKIP = Object.freeze({
  INVALID: 'invalid_row',
  OUTSIDE_WINDOW: 'outside_window',
  EXPIRED: 'expired_episode',
  DUPLICATE: 'duplicate',
});

function resolveClock(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('ueba risk options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) {
    throw new TypeError('ueba risk options.now must return a valid Date');
  }
  return value.toISOString();
}

function familyOf(activityType) {
  const cut = activityType.search(/[:#]/);
  const family = cut === -1 ? activityType : activityType.slice(0, cut);
  return (family || activityType).slice(0, MAX_FAMILY_NAME);
}

function isAggregate(family) {
  return AGGREGATE_FAMILIES.includes(family);
}

function familyWeight(family, config) {
  return isAggregate(family) ? config.aggregateFamilyWeight : 1;
}

function compare(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

// -> { row } or { skip } for one flagged evidence row.
function acceptFlagged(raw, windowStartMs, asOfMs) {
  if (!isPlainObject(raw)) return { skip: SKIP.INVALID };
  const { id, activity_type: activityType, anomaly_level: level } = raw;
  if (typeof id !== 'string' || !UUID_RE.test(id) || !isValidId(activityType) || !FLAGGED_LEVELS.includes(level)) {
    return { skip: SKIP.INVALID };
  }
  const occurredAt = normalizeTime(raw.occurred_at);
  if (occurredAt === null) return { skip: SKIP.INVALID };
  const abs = raw.absolute_score;
  const threshold = raw.threshold_anomalous;
  if (!isFiniteNumber(abs) || abs < 0 || !isFiniteNumber(threshold) || !(threshold > 0)) return { skip: SKIP.INVALID };
  const t = Date.parse(occurredAt);
  if (!(t > windowStartMs && t <= asOfMs)) return { skip: SKIP.OUTSIDE_WINDOW };
  const sampleCount = Number.isSafeInteger(raw.sample_count) && raw.sample_count >= 0 ? raw.sample_count : null;
  return {
    row: {
      id: id.toLowerCase(),
      activity_type: activityType,
      family: familyOf(activityType),
      occurred_at: occurredAt,
      occurred_ms: t,
      anomaly_level: level,
      absolute_score: abs,
      threshold_anomalous: threshold,
      sample_count: sampleCount,
    },
  };
}

// -> { episode } or { skip } for one persistent episode.
function acceptEpisode(raw, asOfMs) {
  if (!isPlainObject(raw)) return { skip: SKIP.INVALID };
  if (typeof raw.id !== 'string' || !UUID_RE.test(raw.id) || !isValidId(raw.activity_type)) return { skip: SKIP.INVALID };
  const trigger = normalizeTime(raw.persistence_trigger_at);
  if (trigger === null) return { skip: SKIP.INVALID };
  const closedAt = raw.closed_at === null || raw.closed_at === undefined ? null : normalizeTime(raw.closed_at);
  if (raw.closed_at !== null && raw.closed_at !== undefined && closedAt === null) return { skip: SKIP.INVALID };
  const lastDetected = normalizeTime(raw.last_detected_at);
  if (lastDetected === null) return { skip: SKIP.INVALID };
  if (!Number.isSafeInteger(raw.window_seconds) || raw.window_seconds < 1) return { skip: SKIP.INVALID };
  // Persistent at as_of -- the same three rules as 0052 ueba_risk_inputs:
  //   1. the evidence that made it persistent is not later than as_of
  //   2. it was not closed by as_of
  if (Date.parse(trigger) > asOfMs || (closedAt !== null && Date.parse(closedAt) <= asOfMs)) {
    return { skip: SKIP.OUTSIDE_WINDOW };
  }
  //   3. its own window still holds a qualifying anomaly at as_of
  //      (last_detected_at > as_of - window_seconds; 0048's expiry boundary)
  if (!(Date.parse(lastDetected) > asOfMs - raw.window_seconds * 1000)) {
    return { skip: SKIP.EXPIRED };
  }
  return {
    episode: {
      id: raw.id.toLowerCase(),
      activity_type: raw.activity_type,
      family: familyOf(raw.activity_type),
      persistence_trigger_at: trigger,
    },
  };
}

function validateInputs(inputs) {
  if (!isPlainObject(inputs)) throw new TypeError('ueba risk inputs must be an object');
  if (!isValidId(inputs.user_id)) throw new TypeError('ueba risk inputs.user_id is invalid');
  const asOf = normalizeTime(inputs.as_of);
  const windowStart = normalizeTime(inputs.window_start);
  if (asOf === null || windowStart === null || Date.parse(windowStart) >= Date.parse(asOf)) {
    throw new TypeError('ueba risk inputs need as_of and an earlier window_start');
  }
  if (!Number.isSafeInteger(inputs.classified_count) || inputs.classified_count < 0) {
    throw new TypeError('ueba risk inputs.classified_count must be a non-negative integer');
  }
  if (!Array.isArray(inputs.flagged) || !Array.isArray(inputs.episodes)) {
    throw new TypeError('ueba risk inputs.flagged and inputs.episodes must be arrays');
  }
  return { asOf, windowStart };
}

// The evidence fingerprint: equal evidence -> equal hash, whatever the order
// the rows arrived in. calculated_at is not part of it.
function evidenceHash(asOf, windowStart, classifiedCount, flaggedTotal, truncated, rows, episodes) {
  return sha256(canonicalJson({
    as_of: asOf,
    window_start: windowStart,
    classified_count: classifiedCount,
    flagged_total: flaggedTotal,
    truncated,
    flagged: rows.map((r) => [r.id, r.activity_type, r.occurred_at, r.anomaly_level, r.absolute_score, r.threshold_anomalous, r.sample_count]),
    episodes: episodes.map((e) => [e.id, e.activity_type, e.persistence_trigger_at]),
  }));
}

function computeUserRisk(inputs, rawConfig, options = {}) {
  if (!isPlainObject(rawConfig)) throw new TypeError('ueba risk config must be an object (see resolveRiskConfig)');
  // Normalise: a partial config is completed with the defaults; an invalid one
  // throws here, before any arithmetic, so it can never surface as NaN.
  const config = resolveRiskConfig(rawConfig);
  if (!isPlainObject(options)) throw new TypeError('ueba risk options must be an object');
  const calculatedAt = resolveClock(options.now);
  const { asOf, windowStart } = validateInputs(inputs);
  const asOfMs = Date.parse(asOf);
  const windowStartMs = Date.parse(windowStart);

  const skipped = { invalid_row: 0, outside_window: 0, expired_episode: 0, duplicate: 0 };

  // Accept, de-duplicate by id, then sort so summation order (and therefore
  // every floating-point result) is independent of input order.
  const byId = new Map();
  for (const raw of inputs.flagged) {
    const { row, skip } = acceptFlagged(raw, windowStartMs, asOfMs);
    if (skip) { skipped[skip] += 1; continue; }
    if (byId.has(row.id)) { skipped.duplicate += 1; continue; }
    byId.set(row.id, row);
  }
  const rows = [...byId.values()].sort((a, b) => compare(a.family, b.family)
    || compare(a.activity_type, b.activity_type) || a.occurred_ms - b.occurred_ms || compare(a.id, b.id));

  const episodeById = new Map();
  for (const raw of inputs.episodes) {
    const { episode, skip } = acceptEpisode(raw, asOfMs);
    if (skip) { skipped[skip] += 1; continue; }
    if (episodeById.has(episode.id)) { skipped.duplicate += 1; continue; }
    episodeById.set(episode.id, episode);
  }
  const episodes = [...episodeById.values()].sort((a, b) => compare(a.family, b.family)
    || compare(a.activity_type, b.activity_type) || compare(a.id, b.id));

  const truncated = inputs.truncated === true;
  const flaggedTotal = Number.isSafeInteger(inputs.flagged_total) && inputs.flagged_total >= rows.length
    ? inputs.flagged_total : rows.length;
  // A classified count below the flagged rows would be inconsistent input;
  // never let it hide evidence.
  const classifiedCount = Math.max(inputs.classified_count, rows.length);

  // Per-row contributions.
  let unknownConfidence = 0;
  const contributions = rows.map((r) => {
    const magnitude = Math.min(r.absolute_score / r.threshold_anomalous, config.magnitudeCap);
    let confidence = 0;
    if (r.sample_count === null) unknownConfidence += 1;
    else confidence = Math.min(1, r.sample_count / config.fullConfidenceSamples);
    const ageDays = (asOfMs - r.occurred_ms) / DAY_MS;
    const recency = 0.5 ** (ageDays / config.halfLifeDays);
    const weight = familyWeight(r.family, config);
    const value = config.levelWeights[r.anomaly_level] * magnitude * confidence * recency * weight;
    return { row: r, magnitude, confidence, recency, weight, value };
  });

  // Families, in name order.
  const families = new Map();
  const familyEntry = (family) => {
    if (!families.has(family)) {
      families.set(family, {
        family,
        aggregate: isAggregate(family),
        weight: familyWeight(family, config),
        flagged: 0,
        anomalous: 0,
        suspicious: 0,
        uncapped: 0,
        contribution: 0,
        capped: false,
        persistent_episodes: 0,
        persistence: 0,
        diversity: false,
      });
    }
    return families.get(family);
  };
  for (const c of contributions) {
    const f = familyEntry(c.row.family);
    f.flagged += 1;
    if (c.row.anomaly_level === 'ANOMALOUS') f.anomalous += 1; else f.suspicious += 1;
    f.uncapped += c.value;
  }
  for (const e of episodes) familyEntry(e.family).persistent_episodes += 1;

  const familyList = [...families.values()].sort((a, b) => compare(a.family, b.family));
  let anomalyComponent = 0;
  let persistenceComponent = 0;
  let specificFamilies = 0;
  for (const f of familyList) {
    f.contribution = Math.min(f.uncapped, config.familyCap);
    f.capped = f.uncapped > config.familyCap;
    anomalyComponent += f.contribution;
    if (f.persistent_episodes > 0) {
      f.persistence = config.persistenceWeight * f.weight;
      persistenceComponent += f.persistence;
    }
    // A family raises the multiplier only with a non-negligible contribution
    // of its own (inclusive lower bound).
    f.diversity = !f.aggregate && f.contribution + f.persistence >= config.diversityMinContribution;
    if (f.diversity) specificFamilies += 1;
  }
  const diversity = Math.min(1 + config.diversityStep * Math.max(0, specificFamilies - 1), config.diversityCap);
  const rawScore = (anomalyComponent + persistenceComponent) * diversity;

  const observed = classifiedCount > 0 || episodes.length > 0;
  const status = observed ? RISK_STATUS.SCORED : RISK_STATUS.INSUFFICIENT_DATA;
  let score = null;
  let riskLevel = null;
  if (observed) {
    score = Math.min(100, Math.max(0, Math.round(100 * (1 - Math.exp(-rawScore / config.curveK)))));
    riskLevel = levelFor(score, config.levels);
  }

  const anomalousCount = rows.filter((r) => r.anomaly_level === 'ANOMALOUS').length;
  const top = contributions
    .filter((c) => c.value > 0)
    .sort((a, b) => b.value - a.value || compare(a.row.id, b.row.id))
    .slice(0, MAX_TOP_CONTRIBUTORS)
    .map((c) => ({
      anomaly_result_id: c.row.id,
      activity_type: c.row.activity_type,
      family: c.row.family,
      anomaly_level: c.row.anomaly_level,
      occurred_at: c.row.occurred_at,
      absolute_score: roundForDisplay(c.row.absolute_score),
      magnitude: roundForDisplay(c.magnitude),
      confidence: roundForDisplay(c.confidence),
      recency: roundForDisplay(c.recency),
      contribution: roundForDisplay(c.value),
    }));

  const components = {
    scoring_version: RISK_SCORING_VERSION,
    families: familyList
      .slice()
      .sort((a, b) => (b.contribution + b.persistence) - (a.contribution + a.persistence) || compare(a.family, b.family))
      .slice(0, MAX_LISTED_FAMILIES)
      .map((f) => ({
        family: f.family,
        aggregate: f.aggregate,
        weight: f.weight,
        flagged: f.flagged,
        anomalous: f.anomalous,
        suspicious: f.suspicious,
        anomaly: roundForDisplay(f.contribution),
        uncapped: roundForDisplay(f.uncapped),
        capped: f.capped,
        persistent_episodes: f.persistent_episodes,
        persistence: roundForDisplay(f.persistence),
        counts_for_diversity: f.diversity,
      })),
    top_contributors: top,
    persistent_episodes: episodes.slice(0, MAX_LISTED_EPISODES).map((e) => ({
      persistence_id: e.id,
      activity_type: e.activity_type,
      family: e.family,
      persistence_trigger_at: e.persistence_trigger_at,
    })),
    specific_family_count: specificFamilies,
    flagged_total: flaggedTotal,
    truncated,
    unknown_confidence: unknownConfidence,
    skipped,
    parameters: {
      window_days: config.windowDays,
      half_life_days: config.halfLifeDays,
      level_weights: { ...config.levelWeights },
      magnitude_cap: config.magnitudeCap,
      full_confidence_samples: config.fullConfidenceSamples,
      family_cap: config.familyCap,
      aggregate_family_weight: config.aggregateFamilyWeight,
      persistence_weight: config.persistenceWeight,
      diversity_step: config.diversityStep,
      diversity_cap: config.diversityCap,
      diversity_min_contribution: config.diversityMinContribution,
      curve_k: config.curveK,
    },
  };

  return Object.freeze({
    user_id: inputs.user_id,
    as_of: asOf,
    window_start: windowStart,
    status,
    score,
    risk_level: riskLevel,
    threshold_medium: config.levels.medium,
    threshold_high: config.levels.high,
    threshold_critical: config.levels.critical,
    raw_score: rawScore,
    anomaly_component: anomalyComponent,
    persistence_component: persistenceComponent,
    diversity_multiplier: diversity,
    classified_count: classifiedCount,
    flagged_count: rows.length,
    anomalous_count: anomalousCount,
    suspicious_count: rows.length - anomalousCount,
    persistent_episode_count: episodes.length,
    family_count: familyList.length,
    components,
    evidence_hash: evidenceHash(asOf, windowStart, classifiedCount, flaggedTotal, truncated, rows, episodes),
    scoring_version: RISK_SCORING_VERSION,
    config_hash: configHash(config),
    calculated_at: calculatedAt,
  });
}

module.exports = { computeUserRisk, familyOf, FLAGGED_LEVELS };
