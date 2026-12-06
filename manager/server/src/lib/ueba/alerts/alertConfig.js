// UEBA behavioural alerts -- configuration (UEBA completion, Phase 3).
//
// Only the settings the master plan (section 10.2) defines; nothing else is
// configurable. Invalid values throw at load and are never silently replaced
// by defaults (same rule as anomalyConfig.js and risk/riskConfig.js).
//
// Environment (all optional):
//   UEBA_ALERT_EXTREME_FACTOR        extreme_anomaly when |score| >= factor x
//                                    the row's anomalous threshold     default 2
//   UEBA_ALERT_PERSISTENT_SEVERITY   severity of persistent_anomaly    default high
//   UEBA_ALERT_EXTREME_SEVERITY      severity of extreme_anomaly       default medium
//   UEBA_ALERT_RISK_MIN_LEVEL        lowest risk level that raises a
//                                    risk_threshold alert (high |
//                                    critical); its severity is the
//                                    level itself                      default high

'use strict';

const { isFiniteNumber, isPlainObject } = require('../contract');

const ALERT_TRIGGER = Object.freeze({
  PERSISTENT_ANOMALY: 'persistent_anomaly',
  EXTREME_ANOMALY: 'extreme_anomaly',
  RISK_THRESHOLD: 'risk_threshold',
});

const ALERT_SEVERITIES = Object.freeze(['low', 'medium', 'high', 'critical']);
const ALERT_STATUSES = Object.freeze(['open', 'acknowledged', 'resolved', 'dismissed']);
const ALERT_RESOLUTIONS = Object.freeze(['true_positive', 'benign', 'false_positive']);
const ALERT_ACTIONS = Object.freeze(['acknowledge', 'resolve', 'dismiss', 'reopen']);
// Risk levels that may raise a risk_threshold alert (plan: "enters high or critical").
const RISK_ALERT_LEVELS = Object.freeze(['high', 'critical']);

const DEFAULT_ALERT_CONFIG = Object.freeze({
  extremeFactor: 2,
  persistentSeverity: 'high',
  extremeSeverity: 'medium',
  riskMinLevel: 'high',
});

const KNOWN_KEYS = new Set(Object.keys(DEFAULT_ALERT_CONFIG));

function severity(value, name) {
  if (!ALERT_SEVERITIES.includes(value)) {
    throw new TypeError(`ueba alert config: ${name} must be one of ${ALERT_SEVERITIES.join(', ')}`);
  }
  return value;
}

function resolveAlertConfig(overrides) {
  if (overrides !== undefined && !isPlainObject(overrides)) throw new TypeError('ueba alert config must be an object');
  const input = overrides || {};
  for (const key of Object.keys(input)) {
    if (!KNOWN_KEYS.has(key)) throw new TypeError(`ueba alert config: unknown setting "${key}"`);
  }
  const pick = (key) => (input[key] === undefined ? DEFAULT_ALERT_CONFIG[key] : input[key]);
  const extremeFactor = pick('extremeFactor');
  // >= 1: an "extreme" anomaly can never be weaker than an ordinary ANOMALOUS one.
  if (!isFiniteNumber(extremeFactor) || extremeFactor < 1 || extremeFactor > 100) {
    throw new TypeError('ueba alert config: extremeFactor must be a finite number from 1 to 100');
  }
  const riskMinLevel = pick('riskMinLevel');
  if (!RISK_ALERT_LEVELS.includes(riskMinLevel)) {
    throw new TypeError(`ueba alert config: riskMinLevel must be one of ${RISK_ALERT_LEVELS.join(', ')}`);
  }
  return Object.freeze({
    extremeFactor,
    persistentSeverity: severity(pick('persistentSeverity'), 'persistentSeverity'),
    extremeSeverity: severity(pick('extremeSeverity'), 'extremeSeverity'),
    riskMinLevel,
  });
}

// Pure over its argument so it can be tested without touching process.env.
function loadAlertConfigFromEnv(env = process.env) {
  const overrides = {};
  const raw = env.UEBA_ALERT_EXTREME_FACTOR;
  if (raw !== undefined && raw !== '') {
    const value = Number(raw);
    if (!Number.isFinite(value)) throw new TypeError('UEBA_ALERT_EXTREME_FACTOR must be a finite number');
    overrides.extremeFactor = value;
  }
  for (const [name, key] of [
    ['UEBA_ALERT_PERSISTENT_SEVERITY', 'persistentSeverity'],
    ['UEBA_ALERT_EXTREME_SEVERITY', 'extremeSeverity'],
    ['UEBA_ALERT_RISK_MIN_LEVEL', 'riskMinLevel'],
  ]) {
    if (env[name] !== undefined && env[name] !== '') overrides[key] = env[name].trim().toLowerCase();
  }
  return resolveAlertConfig(overrides);
}

module.exports = {
  ALERT_TRIGGER,
  ALERT_SEVERITIES,
  ALERT_STATUSES,
  ALERT_RESOLUTIONS,
  ALERT_ACTIONS,
  RISK_ALERT_LEVELS,
  DEFAULT_ALERT_CONFIG,
  resolveAlertConfig,
  loadAlertConfigFromEnv,
};
