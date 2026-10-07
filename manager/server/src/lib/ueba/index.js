// Public surface of the UEBA statistical foundation. Later rounds (anomaly
// detection, risk scoring) import from here, not from the individual files.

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

module.exports = {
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
};
