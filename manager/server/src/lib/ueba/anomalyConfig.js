// UEBA-Lite anomaly detection -- classification levels and thresholds.
//
// Thresholds live ONLY here (and in the environment), never in the
// statistics layer or scattered through the detector. They are initial,
// configurable defaults, not permanent security rules and not tuned on real
// data: change them through the environment as the team learns what normal
// looks like.
//
// A threshold pair says: classify on the absolute score |s|
//     |s| <  suspicious                 -> NORMAL
//     suspicious <= |s| < anomalous     -> SUSPICIOUS
//     |s| >= anomalous                  -> ANOMALOUS
// Pairs are kept per scoring method, because the scores are not on the same
// footing: robust z (median/MAD) is conventionally read against 3.5, plain z
// against 2-3.
//
// Environment (all optional; invalid values throw at load, they are never
// silently replaced by defaults):
//   UEBA_ZSCORE_SUSPICIOUS, UEBA_ZSCORE_ANOMALOUS
//   UEBA_ROBUST_Z_SUSPICIOUS, UEBA_ROBUST_Z_ANOMALOUS
//   UEBA_ACTIVITY_THRESHOLDS  JSON, per-activity overrides, e.g.
//     {"file_access":{"zscore":{"suspicious":2.5,"anomalous":3.5}}}

'use strict';

const { METHOD, isValidId, isFiniteNumber, isPlainObject } = require('./contract');

// What the detector reports. The first three are classifications; the last
// three mean "not classified" and mirror the statistical status that caused
// it, so a missing baseline is never reported as an anomaly.
const ANOMALY_LEVEL = Object.freeze({
  NORMAL: 'NORMAL',
  SUSPICIOUS: 'SUSPICIOUS',
  ANOMALOUS: 'ANOMALOUS',
  INSUFFICIENT_DATA: 'INSUFFICIENT_DATA',
  ZERO_VARIANCE: 'ZERO_VARIANCE',
  INVALID_INPUT: 'INVALID_INPUT',
});

const CLASSIFIED_LEVELS = Object.freeze([
  ANOMALY_LEVEL.NORMAL,
  ANOMALY_LEVEL.SUSPICIOUS,
  ANOMALY_LEVEL.ANOMALOUS,
]);

function freezePair(pair) {
  return Object.freeze({ suspicious: pair.suspicious, anomalous: pair.anomalous });
}

const DEFAULT_ANOMALY_CONFIG = Object.freeze({
  thresholds: Object.freeze({
    [METHOD.ZSCORE]: freezePair({ suspicious: 2, anomalous: 3 }),
    [METHOD.ROBUST_Z]: freezePair({ suspicious: 2.5, anomalous: 3.5 }),
  }),
  // activity_type -> { method -> { suspicious, anomalous } }. Empty by
  // default: every activity uses the method defaults above.
  activityThresholds: Object.freeze({}),
});

function validatePair(pair, where) {
  if (!isPlainObject(pair)) throw new TypeError(`${where} must be an object with suspicious and anomalous`);
  const { suspicious, anomalous } = pair;
  if (!isFiniteNumber(suspicious) || !isFiniteNumber(anomalous)) {
    throw new TypeError(`${where}: suspicious and anomalous must be finite numbers`);
  }
  if (!(suspicious > 0)) throw new TypeError(`${where}: suspicious must be > 0`);
  if (!(anomalous > suspicious)) throw new TypeError(`${where}: anomalous must be greater than suspicious`);
  return freezePair(pair);
}

function resolveThresholdTable(overrides, base, where) {
  if (overrides === undefined) return base;
  if (!isPlainObject(overrides)) throw new TypeError(`${where} must be an object`);
  const table = { ...base };
  for (const [method, pair] of Object.entries(overrides)) {
    if (!Object.values(METHOD).includes(method)) {
      throw new TypeError(`${where}: unknown method "${method}"`);
    }
    table[method] = validatePair(pair, `${where}.${method}`);
  }
  return Object.freeze(table);
}

// overrides: { thresholds?: { zscore?: pair, robust_z?: pair },
//              activityThresholds?: { [activity_type]: { [method]: pair } } }
// Invalid configuration is an operator/programmer error and throws TypeError.
function resolveAnomalyConfig(overrides) {
  if (overrides !== undefined && !isPlainObject(overrides)) {
    throw new TypeError('ueba anomaly config must be an object');
  }
  const input = overrides || {};
  const thresholds = resolveThresholdTable(input.thresholds, DEFAULT_ANOMALY_CONFIG.thresholds, 'thresholds');

  const activityThresholds = {};
  if (input.activityThresholds !== undefined) {
    if (!isPlainObject(input.activityThresholds)) throw new TypeError('activityThresholds must be an object');
    for (const [activity, perMethod] of Object.entries(input.activityThresholds)) {
      if (!isValidId(activity) || activity === '__proto__') {
        throw new TypeError('activityThresholds contains an invalid activity_type key');
      }
      const table = resolveThresholdTable(perMethod, {}, `activityThresholds.${activity}`);
      activityThresholds[activity] = table;
    }
  }
  return Object.freeze({ thresholds, activityThresholds: Object.freeze(activityThresholds) });
}

function readNumber(env, name) {
  const raw = env[name];
  if (raw === undefined || raw === '') return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value)) throw new TypeError(`${name} must be a finite number`);
  return value;
}

// Builds the config from environment variables (defaults for anything unset).
// Pure over its argument so it can be tested without touching process.env.
function loadAnomalyConfigFromEnv(env = process.env) {
  const overrides = { thresholds: {} };

  for (const [method, prefix] of [
    [METHOD.ZSCORE, 'UEBA_ZSCORE'],
    [METHOD.ROBUST_Z, 'UEBA_ROBUST_Z'],
  ]) {
    const suspicious = readNumber(env, `${prefix}_SUSPICIOUS`);
    const anomalous = readNumber(env, `${prefix}_ANOMALOUS`);
    if (suspicious !== undefined || anomalous !== undefined) {
      const base = DEFAULT_ANOMALY_CONFIG.thresholds[method];
      overrides.thresholds[method] = {
        suspicious: suspicious !== undefined ? suspicious : base.suspicious,
        anomalous: anomalous !== undefined ? anomalous : base.anomalous,
      };
    }
  }

  const rawActivity = env.UEBA_ACTIVITY_THRESHOLDS;
  if (rawActivity !== undefined && rawActivity !== '') {
    try {
      overrides.activityThresholds = JSON.parse(rawActivity);
    } catch {
      throw new TypeError('UEBA_ACTIVITY_THRESHOLDS must be valid JSON');
    }
  }
  return resolveAnomalyConfig(overrides);
}

// The pair that applies to this activity and method, and where it came from.
function thresholdsFor(config, activityType, method) {
  const perActivity = Object.prototype.hasOwnProperty.call(config.activityThresholds, activityType)
    ? config.activityThresholds[activityType]
    : null;
  if (perActivity && Object.prototype.hasOwnProperty.call(perActivity, method)) {
    return { ...perActivity[method], source: 'activity_override' };
  }
  return { ...config.thresholds[method], source: 'default' };
}

module.exports = {
  ANOMALY_LEVEL,
  CLASSIFIED_LEVELS,
  DEFAULT_ANOMALY_CONFIG,
  resolveAnomalyConfig,
  loadAnomalyConfigFromEnv,
  thresholdsFor,
};
