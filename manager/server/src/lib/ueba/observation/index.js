// UEBA daily observation layer (Round 1). Not exported from lib/ueba/index.js:
// like detectionAdapter.js it needs the baseline layer and its service-role client.
const { getDailyObservations, listEligibleDays } = require('./dailyObservation');
const { getSyncCoverage } = require('./syncCoverage');
const { loadObservationConfig, DEFAULTS } = require('./config');
const { isValidDay, addDays, localDate, daysBetween } = require('./localDay');

module.exports = {
  getDailyObservations, listEligibleDays, getSyncCoverage, loadObservationConfig, DEFAULTS,
  isValidDay, addDays, localDate, daysBetween,
};
