// UEBA-Lite Round 2: baseline calculation rules. Pure functions -- no
// database, no clock except what is passed in -- so the rules are testable
// and documented in one place.
//
// The database returns FACTS about a user's window (ueba_baseline_aggregate).
// These rules turn facts into a status:
//
//   user never seen in ueba_events      -> no baseline at all (not found)
//   seen, no usable event in window, but active since the window closed
//     (only today's in-progress day so far)    -> 'insufficient_data'
//   seen, but no usable event in window -> 'inactive'
//   too few events                      -> 'insufficient_data'
//   observation period too short        -> 'insufficient_data'
//   too few distinct active days        -> 'insufficient_data'
//   otherwise                           -> 'ready'
//
// Only 'ready' baselines carry statistics. A baseline is never manufactured
// from insufficient data, and outliers are never removed: unusual behaviour
// that really happened is part of what is normal for that user.

const { RULES_VERSION } = require('./config');

const STATUS = Object.freeze({
  READY: 'ready',
  INSUFFICIENT: 'insufficient_data',
  INACTIVE: 'inactive',
});

const REASONS = Object.freeze({
  NO_EVENTS_IN_WINDOW: 'no_events_in_window',
  NO_COMPLETE_DAY_YET: 'no_complete_day_yet',
  TOO_FEW_EVENTS: 'too_few_events',
  PERIOD_TOO_SHORT: 'observation_period_too_short',
  TOO_FEW_ACTIVE_DAYS: 'too_few_active_days',
});

// The sufficiency thresholds actually in force for a window of windowDays.
// A minimum observation period longer than the window could never be met, so
// it is clamped to the window.
function effectiveThresholds(config, windowDays) {
  return {
    min_events: config.minEvents,
    min_active_days: Math.min(config.minActiveDays, windowDays),
    min_observed_days: Math.min(config.minObservedDays, windowDays),
    top_n: config.topN,
  };
}

// facts: the object returned by ueba_baseline_aggregate.
// -> { status, reason, thresholds } or { status: null, reason: 'user_not_found' }
function decideStatus(facts, config, windowDays) {
  const days = windowDays || (facts && facts.window_days) || config.windowDays;
  const thresholds = effectiveThresholds(config, days);
  if (!facts || !facts.user_known) {
    return { status: null, reason: 'user_not_found', thresholds };
  }
  if (!facts.event_count) {
    // Active only on the current, still-in-progress day (e.g. a brand-new
    // user): not inactive, just not enough history yet.
    if (facts.last_event_any_at && new Date(facts.last_event_any_at) >= new Date(facts.observation_end)) {
      return { status: STATUS.INSUFFICIENT, reason: REASONS.NO_COMPLETE_DAY_YET, thresholds };
    }
    const reason = facts.excluded_bad_timestamp > 0
      ? `${REASONS.NO_EVENTS_IN_WINDOW};excluded_bad_timestamp=${facts.excluded_bad_timestamp}`
      : REASONS.NO_EVENTS_IN_WINDOW;
    return { status: STATUS.INACTIVE, reason, thresholds };
  }
  const reasons = [];
  if (facts.event_count < thresholds.min_events) reasons.push(REASONS.TOO_FEW_EVENTS);
  if (facts.observed_days < thresholds.min_observed_days) reasons.push(REASONS.PERIOD_TOO_SHORT);
  if (facts.active_days < thresholds.min_active_days) reasons.push(REASONS.TOO_FEW_ACTIVE_DAYS);
  if (reasons.length > 0) {
    return { status: STATUS.INSUFFICIENT, reason: reasons.join(','), thresholds };
  }
  return { status: STATUS.READY, reason: null, thresholds };
}

// When should this baseline next be recalculated? Users still short of data
// are re-checked sooner than complete baselines.
function nextRefreshAt(status, now, config) {
  const hours = status === STATUS.INSUFFICIENT
    ? Math.min(config.retryHours, config.refreshHours)
    : config.refreshHours;
  return new Date(now.getTime() + hours * 3600 * 1000);
}

// Maps a stored baseline (as returned by ueba_baseline_get) to the rows the
// statistical / anomaly engine consumes. `observed_value` is deliberately
// absent: it comes from the event being evaluated, not from the baseline.
//
//   user_id                       whose behaviour
//   activity_type                 overall_activity | application_usage | file_access
//   metric_key                    which behaviour within it (e.g. 'app:excel.exe')
//   baseline_mean                 mean DAILY count of that behaviour
//   baseline_standard_deviation   sample standard deviation of the daily count
//                                 (null when only one day was observed)
//   sample_count                  number of daily observations behind mean/stddev
//   observation_window            { start, end, days, tz } the statistics describe
const CORE_TYPES = new Set(['overall_activity', 'application_usage', 'file_access']);

function toStatisticalInputs(baseline) {
  if (!baseline) return [];
  const observation_window = {
    start: baseline.observation_start,
    end: baseline.observation_end,
    days: baseline.window_days,
    tz: baseline.tz,
  };
  const modules = new Map((baseline.modules || []).map((m) => [m.activity_type, m]));
  const rows = [];
  for (const s of baseline.stats || []) {
    const isCore = CORE_TYPES.has(s.activity_type);
    const mod = modules.get(s.activity_type);
    // Core rows need a ready core baseline; specialized rows need their own
    // module to be ready (a module may be ready while the core baseline is not).
    if (isCore ? baseline.status !== STATUS.READY : !mod || mod.status !== 'ready') continue;
    const row = {
      user_id: baseline.user_id,
      activity_type: s.activity_type,
      metric_key: s.metric_key,
      baseline_mean: Number(s.baseline_mean),
      baseline_standard_deviation: s.baseline_stddev === null || s.baseline_stddev === undefined ? null : Number(s.baseline_stddev),
      sample_count: s.sample_count,
      observation_window,
      supporting: {
        event_count: s.event_count,
        active_days: s.active_days,
        max_daily: Number(s.max_daily),
        p95_daily: Number(s.p95_daily),
        share: s.share === null || s.share === undefined ? null : Number(s.share),
      },
    };
    if (mod) {
      // For specialized rows sample_count = OBSERVED days (verified or active);
      // gap days were left out rather than counted as zero.
      row.data_quality = {
        module: mod.module,
        module_status: mod.status,
        telemetry_status: mod.telemetry_status,
        observed_days: mod.observed_days,
        gap_days: mod.gap_days,
      };
    }
    rows.push(row);
  }
  return rows;
}

module.exports = {
  RULES_VERSION, STATUS, REASONS, effectiveThresholds, decideStatus, nextRefreshAt, toStatisticalInputs,
};
