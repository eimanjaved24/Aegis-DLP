// Public surface of the UEBA-Lite layers built so far: the statistical
// foundation (Round 1), anomaly detection + storage primitives (Round 2),
// persistent anomaly detection (Round 3), the user risk score (completion
// Phase 2, lib/ueba/risk/) and behavioural alerts (completion Phase 3,
// lib/ueba/alerts/).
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
const {
  PERSISTENCE_STATUS,
  OPEN_STATUSES,
  CLOSED_STATUSES,
  DEFAULT_PERSISTENCE_CONFIG,
  resolvePersistenceConfig,
  loadPersistenceConfigFromEnv,
} = require('./persistenceConfig');
const {
  TRANSITION,
  PERSISTENCE_RECORD_FIELDS,
  toPersistenceRecord,
  processAnomaly,
  evaluatePersistence,
  evaluateOpenPersistence,
  getPersistenceState,
  listActivePersistentAnomalies,
  getAnomalyActivity,
} = require('./persistentAnomaly');
const {
  RISK_SCORING_VERSION,
  RISK_LEVEL,
  RISK_STATUS,
  DEFAULT_RISK_CONFIG,
  resolveRiskConfig,
  loadRiskConfigFromEnv,
  configHash: riskConfigHash,
  levelFor: riskLevelFor,
  computeUserRisk,
  resolveLatestAsOf: resolveLatestRiskAsOf,
  loadRiskInputs,
  storeRiskSnapshot,
  getRiskState,
  listRiskHistory,
  listRiskLeaderboard,
  scoreUser,
} = require('./risk');
const {
  ALERT_TRIGGER,
  ALERT_SEVERITIES,
  ALERT_STATUSES,
  ALERT_RESOLUTIONS,
  ALERT_ACTIONS,
  DEFAULT_ALERT_CONFIG,
  resolveAlertConfig,
  loadAlertConfigFromEnv,
  evaluateAlertCandidates,
  upsertBehavioralAlert,
  transitionBehavioralAlert,
  getBehavioralAlert,
  listBehavioralAlerts,
  listAlertOccurrences,
  evaluateUserAlerts,
} = require('./alerts');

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
  // Round 3: persistent anomaly detection
  PERSISTENCE_STATUS,
  OPEN_STATUSES,
  CLOSED_STATUSES,
  TRANSITION,
  PERSISTENCE_RECORD_FIELDS,
  DEFAULT_PERSISTENCE_CONFIG,
  resolvePersistenceConfig,
  loadPersistenceConfigFromEnv,
  toPersistenceRecord,
  processAnomaly,
  evaluatePersistence,
  evaluateOpenPersistence,
  getPersistenceState,
  listActivePersistentAnomalies,
  getAnomalyActivity,
  // Completion Phase 2: user risk score
  RISK_SCORING_VERSION,
  RISK_LEVEL,
  RISK_STATUS,
  DEFAULT_RISK_CONFIG,
  resolveRiskConfig,
  loadRiskConfigFromEnv,
  riskConfigHash,
  riskLevelFor,
  computeUserRisk,
  resolveLatestRiskAsOf,
  loadRiskInputs,
  storeRiskSnapshot,
  getRiskState,
  listRiskHistory,
  listRiskLeaderboard,
  scoreUser,
  // Completion Phase 3: behavioural alerts
  ALERT_TRIGGER,
  ALERT_SEVERITIES,
  ALERT_STATUSES,
  ALERT_RESOLUTIONS,
  ALERT_ACTIONS,
  DEFAULT_ALERT_CONFIG,
  resolveAlertConfig,
  loadAlertConfigFromEnv,
  evaluateAlertCandidates,
  upsertBehavioralAlert,
  transitionBehavioralAlert,
  getBehavioralAlert,
  listBehavioralAlerts,
  listAlertOccurrences,
  evaluateUserAlerts,
};
