// UEBA-Lite Round 3: rules for the four specialized baseline modules.
// Pure functions (no database, no clock). The database returns FACTS per module
// (ueba_specialized_aggregate); these rules turn facts into a module status and
// decide which statistics rows a module is entitled to store.
//
// Modules (activity_type -> module):
//   clipboard_activity       clipboard_frequency       sensitive-clipboard-event frequency
//   customer_profile_access  customer_profile_access   profile-access frequency (needs an upstream feed)
//   after_hours_activity     after_hours               activity outside configured working hours
//   daily_activity           daily_activity            overall per-day activity
//
// Day semantics (the heart of this round): a missing day is NOT a zero day.
// A day counts toward a module only if it was OBSERVED: it has a relevant event,
// or there is evidence monitoring was operational (agent liveness; for clipboard
// also an effective clipboard policy; for profile access the upstream feed was
// alive). Other days are GAPS: excluded from mean/stddev and reported.
//
// Module status:
//   ready              enough observed days (and events where noted) for a baseline
//   insufficient_data  telemetry exists but not enough yet
//   unavailable        no telemetry/source at all (never "zero activity")
//   unconfigured       needs configuration (working hours)
//
// Nothing here judges behaviour: no z-scores, anomalies or risk.

const { effectiveThresholds } = require('./rules');

const MODULE = Object.freeze({
  CLIPBOARD: 'clipboard_frequency',
  PROFILE: 'customer_profile_access',
  AFTER_HOURS: 'after_hours',
  DAILY: 'daily_activity',
});

const MODULE_STATUS = Object.freeze({
  READY: 'ready',
  INSUFFICIENT: 'insufficient_data',
  UNAVAILABLE: 'unavailable',
  UNCONFIGURED: 'unconfigured',
});

const TELEMETRY = Object.freeze({
  VERIFIED: 'verified',
  PARTIAL: 'partial',
  NONE: 'none',
  NO_SOURCE: 'no_source',
  UNCONFIGURED: 'unconfigured',
});

const MODULE_ACTIVITY_TYPE = Object.freeze({
  [MODULE.CLIPBOARD]: 'clipboard_activity',
  [MODULE.PROFILE]: 'customer_profile_access',
  [MODULE.AFTER_HOURS]: 'after_hours_activity',
  [MODULE.DAILY]: 'daily_activity',
});
const SPECIALIZED_ACTIVITY_TYPES = Object.freeze(Object.values(MODULE_ACTIVITY_TYPE));
const CORE_ACTIVITY_TYPES = Object.freeze(['overall_activity', 'application_usage', 'file_access']);

const REASONS = Object.freeze({
  NO_EVENTS: 'no_events',
  TOO_FEW_EVENTS: 'too_few_events',
  TOO_FEW_OBSERVED_DAYS: 'too_few_observed_days',
  TOO_FEW_ACTIVE_DAYS: 'too_few_active_days',
  NO_CLIPBOARD_TELEMETRY: 'no_clipboard_telemetry',
  NO_UPSTREAM_SOURCE: 'no_upstream_source',
  NO_WORKING_HOURS: 'no_working_hours_configured',
});

const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);

function telemetryFor(observed, gap) {
  if (observed <= 0) return TELEMETRY.NONE;
  return gap > 0 ? TELEMETRY.PARTIAL : TELEMETRY.VERIFIED;
}

function base(m, status, reason, telemetry, details) {
  return {
    module: m.module,
    activity_type: MODULE_ACTIVITY_TYPE[m.module],
    status,
    status_reason: reason || null,
    telemetry_status: telemetry,
    observed_days: num(m.observed_days),
    active_days: num(m.active_days),
    gap_days: num(m.gap_days),
    event_count: num(m.event_count),
    details,
  };
}

// How trustworthy are the per-day numbers? Without liveness evidence a quiet day
// is a gap, so a user's mean is taken over their ACTIVE days only and overstates
// typical activity; consumers should know.
function dataQuality(observed, active, gap) {
  const verifiedZero = Math.max(0, observed - active);
  if (gap === 0) return 'complete';
  return verifiedZero === 0 ? 'active_days_only' : 'partial_coverage';
}

function decideDaily(m, config, th) {
  const x = m.extra || {};
  const observed = num(m.observed_days); const active = num(m.active_days); const gap = num(m.gap_days);
  const reasons = [];
  if (num(m.event_count) === 0) reasons.push(REASONS.NO_EVENTS);
  else if (num(m.event_count) < th.min_events) reasons.push(REASONS.TOO_FEW_EVENTS);
  if (observed < th.min_observed_days) reasons.push(REASONS.TOO_FEW_OBSERVED_DAYS);
  if (active < th.min_active_days) reasons.push(REASONS.TOO_FEW_ACTIVE_DAYS);
  const details = {
    hourly_mean: x.hourly_mean || null,
    verified_zero_days: Math.max(0, observed - active),
    liveness_days: num(x.liveness_days),
    data_quality: dataQuality(observed, active, gap),
  };
  const telemetry = telemetryFor(observed, gap);
  if (reasons.length) return base(m, MODULE_STATUS.INSUFFICIENT, reasons.join(','), telemetry, details);
  return base(m, MODULE_STATUS.READY, null, telemetry, details);
}

function decideClipboard(m, config, th) {
  const x = m.extra || {};
  const observed = num(m.observed_days); const active = num(m.active_days); const gap = num(m.gap_days);
  const details = {
    // Aegis records clipboard events only for SENSITIVE findings while the
    // clipboard policy is on, so this counts sensitive clipboard events.
    scope: 'sensitive_clipboard_events',
    hourly_mean: x.hourly_mean || null,
    monitored_days: num(x.monitored_days),
    verified_zero_days: Math.max(0, observed - active),
    data_quality: dataQuality(observed, active, gap),
  };
  if (observed === 0) {
    return base(m, MODULE_STATUS.UNAVAILABLE, REASONS.NO_CLIPBOARD_TELEMETRY, TELEMETRY.NONE, details);
  }
  const telemetry = telemetryFor(observed, gap);
  if (observed < th.min_observed_days) {
    return base(m, MODULE_STATUS.INSUFFICIENT, REASONS.TOO_FEW_OBSERVED_DAYS, telemetry, details);
  }
  return base(m, MODULE_STATUS.READY, null, telemetry, details);
}

function decideProfile(m, config, th) {
  const x = m.extra || {};
  const observed = num(m.observed_days); const gap = num(m.gap_days);
  const details = {
    hourly_mean: x.hourly_mean || null,
    distinct_profiles: num(x.distinct_profiles),
    events_without_profile_id: num(x.events_without_profile_id),
    successful_events: num(x.successful_events),
    failed_events: num(x.failed_events),
    // How many profiles were opened once / 2-5 times / 6+ times. Counts only:
    // no profile identifier is ever kept in a baseline.
    profile_access_histogram: x.profile_access_histogram || null,
  };
  if (!x.feed_present && num(m.event_count) === 0) {
    return base(m, MODULE_STATUS.UNAVAILABLE, REASONS.NO_UPSTREAM_SOURCE, TELEMETRY.NO_SOURCE, details);
  }
  const telemetry = telemetryFor(observed, gap);
  if (observed < th.min_observed_days) {
    return base(m, MODULE_STATUS.INSUFFICIENT, REASONS.TOO_FEW_OBSERVED_DAYS, telemetry, details);
  }
  return base(m, MODULE_STATUS.READY, null, telemetry, details);
}

function decideAfterHours(m, config, th) {
  const x = m.extra || {};
  const observed = num(m.observed_days); const gap = num(m.gap_days);
  const scheduled = num(x.scheduled_events); const unscheduled = num(x.unscheduled_events);
  const ahDays = num(m.active_days);
  const details = {
    scheduled_events: scheduled,
    unscheduled_events: unscheduled,
    after_hours_events: num(m.event_count),
    non_workday_events: num(x.non_workday_events),
    after_hours_days: ahDays,
    schedule_sources: x.schedule_sources || null,
    schedule_time_zones: num(x.schedule_time_zones),
  };
  if (scheduled === 0) {
    if (unscheduled > 0) {
      return base(m, MODULE_STATUS.UNCONFIGURED, REASONS.NO_WORKING_HOURS, TELEMETRY.UNCONFIGURED, details);
    }
    return base(m, MODULE_STATUS.INSUFFICIENT, REASONS.NO_EVENTS, TELEMETRY.NONE, details);
  }
  const telemetry = telemetryFor(observed, gap);
  const reasons = [];
  if (scheduled < th.min_events) reasons.push(REASONS.TOO_FEW_EVENTS);
  if (observed < th.min_observed_days) reasons.push(REASONS.TOO_FEW_OBSERVED_DAYS);
  if (reasons.length) return base(m, MODULE_STATUS.INSUFFICIENT, reasons.join(','), telemetry, details);

  // Descriptive only: has this user HABITUALLY worked outside configured hours?
  // A single late night is an event, not a pattern.
  const share = observed > 0 ? ahDays / observed : 0;
  details.after_hours_day_share = Math.round(share * 10000) / 10000;
  details.established_pattern = ahDays >= config.afterHoursPatternMinDays && share >= config.afterHoursPatternShare;
  details.partially_configured = unscheduled > 0;
  return base(m, MODULE_STATUS.READY, null, telemetry, details);
}

const DECIDERS = Object.freeze({
  [MODULE.DAILY]: decideDaily,
  [MODULE.CLIPBOARD]: decideClipboard,
  [MODULE.PROFILE]: decideProfile,
  [MODULE.AFTER_HOURS]: decideAfterHours,
});

// facts: the `modules` array of ueba_specialized_aggregate.
// -> module rows in a stable order, one per known module.
function decideModules(facts, config, windowDays) {
  const th = effectiveThresholds(config, windowDays);
  const byName = new Map((facts || []).map((m) => [m.module, m]));
  return Object.values(MODULE).map((name) => {
    const m = byName.get(name) || { module: name, observed_days: 0, active_days: 0, gap_days: 0, event_count: 0, extra: {} };
    return DECIDERS[name](m, config, th);
  });
}

// Which statistics rows may be stored: core rows only for a ready core baseline,
// a specialized row only for a ready module of its activity type.
function entitledStats(coreStatus, stats, modules) {
  const ready = new Set(modules.filter((m) => m.status === MODULE_STATUS.READY).map((m) => m.activity_type));
  return (stats || []).filter((s) => {
    if (CORE_ACTIVITY_TYPES.includes(s.activity_type)) return coreStatus === 'ready';
    return ready.has(s.activity_type) && Number(s.sample_count) >= 1;
  });
}

module.exports = {
  MODULE, MODULE_STATUS, TELEMETRY, MODULE_ACTIVITY_TYPE, SPECIALIZED_ACTIVITY_TYPES, CORE_ACTIVITY_TYPES,
  REASONS, decideModules, entitledStats,
};
