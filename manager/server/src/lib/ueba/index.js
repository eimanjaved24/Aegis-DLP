// Public surface of the UEBA-Lite layers built so far: the statistical
// foundation (Round 1) and anomaly detection + storage primitives (Round 2).
// Later rounds import from here, not from the individual files.

'use strict';

const { analyzeBehavior } = require('./analyzeBehavior');
const {
  STATISTICAL_STATUS,
  SUPPORTING_STATUS,
  METHOD,
  TRANSFORM,
  DEFAULT_CONFIG,
  resolveConfig,
  validateObservation,
  validateBaseline,
} = require('./contract');
const { roundForDisplay } = require('./statistics');
const { detectAnomaly } = require('./anomalyDetector');
const {
  ANOMALY_LEVEL,
  CLASSIFIED_LEVELS,
  DEFAULT_ANOMALY_CONFIG,
  resolveAnomalyConfig,
  loadAnomalyConfigFromEnv,
} = require('./anomalyConfig');
const { anomalyResultToRow, saveAnomalyResult, listAnomalyResults } = require('./anomalyStore');

module.exports = {
  // Round 1: statistical foundation
  analyzeBehavior,
  STATISTICAL_STATUS,
  SUPPORTING_STATUS,
  METHOD,
  TRANSFORM,
  DEFAULT_CONFIG,
  resolveConfig,
  validateObservation,
  validateBaseline,
  roundForDisplay,
  // Round 2: anomaly detection and storage
  detectAnomaly,
  ANOMALY_LEVEL,
  CLASSIFIED_LEVELS,
  DEFAULT_ANOMALY_CONFIG,
  resolveAnomalyConfig,
  loadAnomalyConfigFromEnv,
  anomalyResultToRow,
  saveAnomalyResult,
  listAnomalyResults,
};
