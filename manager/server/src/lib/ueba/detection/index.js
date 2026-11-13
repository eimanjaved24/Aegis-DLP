// UEBA daily pipeline, Round 2: detection pipeline entry point.
const { runDailyDetection, processUserDays } = require('./dailyDetection');

module.exports = { runDailyDetection, processUserDays };