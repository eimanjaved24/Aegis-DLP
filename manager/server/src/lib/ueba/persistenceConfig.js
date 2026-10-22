// UEBA-Lite persistent anomaly detection -- states and rules (Round 3).
//
// Every persistence rule lives ONLY here (and in the environment). The SQL
// function receives them as parameters; nothing is hard-coded in the engine
// or in the database. Defaults are initial, configurable values, not tuned on
// real data.
//
// A rule set says:
//   windowSeconds              rolling window; an anomaly counts while
//                              now - window < occurred_at <= now
//   minAnomalies               qualifying anomalies needed in the window
//                              (>= 2: one anomaly is never persistent)
//   countedLevels              which Round 2 levels qualify. Default
//                              ['ANOMALOUS']; add 'SUSPICIOUS' to let
//                              suspicious observations count too
//   minDistinctPeriods         the anomalies must fall in at least this many
//                              different periods of periodSeconds (default 1 =
//                              rule off). "Recurrence across evaluation
//                              periods": 3 anomalies inside one hour are one
//                              burst, not sustained behaviour, if you ask for
//                              3 distinct hours
//   periodSeconds              length of a period for the rule above. Periods
//                              are fixed UTC buckets (epoch / periodSeconds),
//                              not user-local days, so no working-hours
//                              assumption is made
//   recoveryNormalObservations consecutive NORMAL observations after the last
//                              anomaly that mean "back to normal" (applies to
//                              episodes that are or were persistent)
//
// Environment (all optional; invalid values throw at load, never silently
// replaced by defaults):
//   UEBA_PERSISTENCE_WINDOW_SECONDS, UEBA_PERSISTENCE_MIN_ANOMALIES,
//   UEBA_PERSISTENCE_COUNT_SUSPICIOUS (true|false|1|0),
//   UEBA_PERSISTENCE_RECOVERY_NORMALS, UEBA_PERSISTENCE_PERIOD_SECONDS,
//   UEBA_PERSISTENCE_MIN_DISTINCT_PERIODS,
//   UEBA_PERSISTENCE_ACTIVITY_RULES  JSON, per-activity overrides, e.g.
//     {"file_access":{"minAnomalies":5,"windowSeconds":43200}}

'use strict';

const { ANOMALY_LEVEL } = require('./anomalyConfig');
const { isValidId, isPlainObject } = require('./contract');

const PERSISTENCE_STATUS = Object.freeze({
  TRACKING: 'TRACKING',
  PERSISTENT: 'PERSISTENT',
  RECOVERED: 'RECOVERED',
  EXPIRED: 'EXPIRED',
});

const OPEN_STATUSES = Object.freeze([PERSISTENCE_STATUS.TRACKING, PERSISTENCE_STATUS.PERSISTENT]);
const CLOSED_STATUSES = Object.freeze([PERSISTENCE_STATUS.RECOVERED, PERSISTENCE_STATUS.EXPIRED]);

// Levels allowed to count toward persistence. NORMAL, INSUFFICIENT_DATA,
// ZERO_VARIANCE and INVALID_INPUT can never be confirmed anomalies.
const COUNTABLE_LEVELS = Object.freeze([ANOMALY_LEVEL.SUSPICIOUS, ANOMALY_LEVEL.ANOMALOUS]);

const LIMITS = Object.freeze({
  windowSeconds: Object.freeze({ min: 60, max: 2592000 }), // 1 minute .. 30 days
  minAnomalies: Object.freeze({ min: 2, max: 10000 }),
  recoveryNormalObservations: Object.freeze({ min: 1, max: 1000 }),
  periodSeconds: Object.freeze({ min: 60, max: 2592000 }),
  minDistinctPeriods: Object.freeze({ min: 1, max: 10000 }),
});

const DEFAULT_RULES = Object.freeze({
  windowSeconds: 86400,
  minAnomalies: 3,
  countedLevels: Object.freeze([ANOMALY_LEVEL.ANOMALOUS]),
  recoveryNormalObservations: 3,
  periodSeconds: 3600,
  minDistinctPeriods: 1,
});

const DEFAULT_PERSISTENCE_CONFIG = Object.freeze({
  rules: DEFAULT_RULES,
  // activity_type -> partial rule overrides. Empty by default.
  activityRules: Object.freeze({}),
});

const RULE_KEYS = Object.freeze(Object.keys(DEFAULT_RULES));

function checkInteger(value, name, where) {
  const { min, max } = LIMITS[name];
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new TypeError(`${where}.${name} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function checkLevels(levels, where) {
  if (!Array.isArray(levels) || levels.length === 0) {
    throw new TypeError(`${where}.countedLevels must be a non-empty array`);
  }
  for (const level of levels) {
    if (!COUNTABLE_LEVELS.includes(level)) {
      throw new TypeError(`${where}.countedLevels may only contain ${COUNTABLE_LEVELS.join(' and ')}`);
    }
  }
  return Object.freeze([...new Set(levels)].sort());
}

// Validates a complete rule set (all keys present).
function validateRules(rules, where) {
  const out = {
    windowSeconds: checkInteger(rules.windowSeconds, 'windowSeconds', where),
    minAnomalies: checkInteger(rules.minAnomalies, 'minAnomalies', where),
    countedLevels: checkLevels(rules.countedLevels, where),
    recoveryNormalObservations: checkInteger(rules.recoveryNormalObservations, 'recoveryNormalObservations', where),
    periodSeconds: checkInteger(rules.periodSeconds, 'periodSeconds', where),
    minDistinctPeriods: checkInteger(rules.minDistinctPeriods, 'minDistinctPeriods', where),
  };
  // A period rule the window can never satisfy would silently disable
  // persistence for this activity, so refuse it up front.
  const maxPeriodsInWindow = Math.floor(out.windowSeconds / out.periodSeconds) + 1;
  if (out.minDistinctPeriods > maxPeriodsInWindow) {
    throw new TypeError(
      `${where}.minDistinctPeriods (${out.minDistinctPeriods}) can never be met: the window holds at most ${maxPeriodsInWindow} period(s)`,
    );
  }
  return Object.freeze(out);
}

function mergeRules(base, partial, where) {
  if (!isPlainObject(partial)) throw new TypeError(`${where} must be an object`);
  for (const key of Object.keys(partial)) {
    if (!RULE_KEYS.includes(key)) throw new TypeError(`${where}: unknown rule "${key}"`);
  }
  return validateRules({ ...base, ...partial }, where);
}

// overrides: { rules?: partial rules, activityRules?: { [activity_type]: partial rules } }
// Invalid configuration is an operator/programmer error and throws TypeError.
function resolvePersistenceConfig(overrides) {
  if (overrides !== undefined && !isPlainObject(overrides)) {
    throw new TypeError('ueba persistence config must be an object');
  }
  const input = overrides || {};
  for (const key of Object.keys(input)) {
    if (key !== 'rules' && key !== 'activityRules') throw new TypeError(`ueba persistence config: unknown key "${key}"`);
  }
  const rules = input.rules === undefined
    ? validateRules(DEFAULT_RULES, 'rules')
    : mergeRules(DEFAULT_RULES, input.rules, 'rules');

  const activityRules = {};
  if (input.activityRules !== undefined) {
    if (!isPlainObject(input.activityRules)) throw new TypeError('activityRules must be an object');
    for (const [activity, partial] of Object.entries(input.activityRules)) {
      if (!isValidId(activity) || activity === '__proto__') {
        throw new TypeError('activityRules contains an invalid activity_type key');
      }
      activityRules[activity] = mergeRules(rules, partial, `activityRules.${activity}`);
    }
  }
  return Object.freeze({ rules, activityRules: Object.freeze(activityRules) });
}

function readInteger(env, name) {
  const raw = env[name];
  if (raw === undefined || raw === '') return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value) || !Number.isInteger(value)) throw new TypeError(`${name} must be an integer`);
  return value;
}

function readBoolean(env, name) {
  const raw = env[name];
  if (raw === undefined || raw === '') return undefined;
  const text = String(raw).trim().toLowerCase();
  if (text === 'true' || text === '1') return true;
  if (text === 'false' || text === '0') return false;
  throw new TypeError(`${name} must be true, false, 1 or 0`);
}

// Pure over its argument, so it can be tested without touching process.env.
function loadPersistenceConfigFromEnv(env = process.env) {
  const rules = {};
  const set = (key, value) => {
    if (value !== undefined) rules[key] = value;
  };
  set('windowSeconds', readInteger(env, 'UEBA_PERSISTENCE_WINDOW_SECONDS'));
  set('minAnomalies', readInteger(env, 'UEBA_PERSISTENCE_MIN_ANOMALIES'));
  set('recoveryNormalObservations', readInteger(env, 'UEBA_PERSISTENCE_RECOVERY_NORMALS'));
  set('periodSeconds', readInteger(env, 'UEBA_PERSISTENCE_PERIOD_SECONDS'));
  set('minDistinctPeriods', readInteger(env, 'UEBA_PERSISTENCE_MIN_DISTINCT_PERIODS'));
  const countSuspicious = readBoolean(env, 'UEBA_PERSISTENCE_COUNT_SUSPICIOUS');
  if (countSuspicious !== undefined) {
    rules.countedLevels = countSuspicious
      ? [ANOMALY_LEVEL.SUSPICIOUS, ANOMALY_LEVEL.ANOMALOUS]
      : [ANOMALY_LEVEL.ANOMALOUS];
  }

  const overrides = { rules };
  const rawActivity = env.UEBA_PERSISTENCE_ACTIVITY_RULES;
  if (rawActivity !== undefined && rawActivity !== '') {
    try {
      overrides.activityRules = JSON.parse(rawActivity);
    } catch {
      throw new TypeError('UEBA_PERSISTENCE_ACTIVITY_RULES must be valid JSON');
    }
  }
  return resolvePersistenceConfig(overrides);
}

// The rule set that applies to this activity, and where it came from.
function rulesFor(config, activityType) {
  if (Object.prototype.hasOwnProperty.call(config.activityRules, activityType)) {
    return { ...config.activityRules[activityType], source: 'activity_override' };
  }
  return { ...config.rules, source: 'default' };
}

module.exports = {
  PERSISTENCE_STATUS,
  OPEN_STATUSES,
  CLOSED_STATUSES,
  COUNTABLE_LEVELS,
  LIMITS,
  DEFAULT_RULES,
  DEFAULT_PERSISTENCE_CONFIG,
  resolvePersistenceConfig,
  loadPersistenceConfigFromEnv,
  rulesFor,
};
