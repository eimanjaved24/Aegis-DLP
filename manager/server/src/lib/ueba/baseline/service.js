// UEBA-Lite Round 2: baseline service. Builds, refreshes and reads a user's
// behavioural baseline from the normalized events of Round 1.
//
//   createBaseline(userId, options)        first-time creation (409 if one exists)
//   recalculateBaseline(userId, options)   replace an existing baseline (404 if none)
//   refreshBaseline(userId, options)       create-or-replace; used by the scheduler
//   getBaseline(userId)                    current baseline, or null
//   getStatisticalInputs(userId, filter)   rows for the anomaly engine
//
// options: { windowDays?, tz?, now?, client?, config? } -- window and time zone
// default to the existing baseline's (on recalculation) or the configuration's.
//
// Describes normal behaviour only: nothing here scores, flags or alerts.

const { loadConfig, LIMITS, isValidTzShape, RULES_VERSION } = require('./config');
const rules = require('./rules');
const specialized = require('./specialized');
const baselineRepo = require('./repository');
const { canonicalUserIdForQuery } = require('../identity');
const { UebaInputError } = require('../repository');

const { BaselineNotFoundError, BaselineConflictError } = baselineRepo;

// Too soon after the previous calculation (API recalculation cooldown).
class BaselineCooldownError extends Error {
  constructor(retryAfterSeconds) {
    super(`baseline was calculated recently; retry in ${retryAfterSeconds}s`);
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

const ACTIVITY_TYPES = Object.freeze([...specialized.CORE_ACTIVITY_TYPES, ...specialized.SPECIALIZED_ACTIVITY_TYPES]);

function canonicalUser(userId) {
  const uid = canonicalUserIdForQuery(userId);
  if (!uid) throw new UebaInputError('userId is not valid');
  return uid;
}

function parseWindowDays(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const n = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
  if (!Number.isInteger(n) || n < LIMITS.windowDays.min || n > LIMITS.windowDays.max) {
    throw new UebaInputError(`window_days must be an integer between ${LIMITS.windowDays.min} and ${LIMITS.windowDays.max}`);
  }
  return n;
}

function parseTz(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  if (!isValidTzShape(value)) throw new UebaInputError('tz must be an IANA time zone name');
  return value;
}

// Shared by create / recalculate / refresh.
async function build(mode, userId, options = {}) {
  const client = options.client; // undefined -> repository default
  const config = options.config || loadConfig();
  const now = options.now || new Date();
  const uid = canonicalUser(userId);
  // Caller-supplied options are validated first: bad input is a 400 whatever
  // state the baseline is in.
  const askedWindowDays = parseWindowDays(options.windowDays, undefined);
  const askedTz = parseTz(options.tz, undefined);

  let existing = null;
  if (mode === 'create' || mode === 'update') {
    existing = await baselineRepo.get(uid, {}, client);
    if (mode === 'create' && existing) throw new BaselineConflictError('a baseline already exists for this user');
    if (mode === 'update' && !existing) throw new BaselineNotFoundError('no baseline exists for this user');
    if (mode === 'update' && !options.force && config.minRecalcSeconds > 0) {
      const ageMs = now.getTime() - new Date(existing.calculated_at).getTime();
      if (ageMs >= 0 && ageMs < config.minRecalcSeconds * 1000) {
        throw new BaselineCooldownError(Math.ceil((config.minRecalcSeconds * 1000 - ageMs) / 1000));
      }
    }
  }

  const windowDays = askedWindowDays || (existing ? existing.window_days : config.windowDays);
  const tz = askedTz || (existing ? existing.tz : config.tz);

  const facts = await baselineRepo.aggregate({
    userId: uid, to: now, windowDays, tz, topN: config.topN,
  }, client);

  const decision = rules.decideStatus(facts, config, windowDays);
  if (decision.status === null) {
    // Never seen in the event stream: nothing to build, nothing persisted
    // (so arbitrary ids cannot create rows).
    throw new BaselineNotFoundError('no events have been recorded for this user');
  }

  // Round 3: the specialized modules, from the same window. Computed after the
  // not-found check (so unknown users still persist nothing) and stored in the
  // SAME atomic call as the core baseline: a failure here leaves the previous
  // baseline untouched and the scheduler simply retries.
  const spec = await baselineRepo.aggregateSpecialized({
    userId: uid, to: now, windowDays, tz, minLiveHours: config.minLiveHours,
  }, client);
  const modules = specialized.decideModules(spec.modules, config, windowDays);
  const coreStats = decision.status === rules.STATUS.READY ? facts.stats : [];
  const stats = specialized.entitledStats(decision.status, [...coreStats, ...(spec.stats || [])], modules);

  await baselineRepo.store(mode, {
    userId: uid,
    status: decision.status,
    reason: decision.reason,
    windowDays,
    tz,
    observationStart: facts.observation_start,
    observationEnd: facts.observation_end,
    firstEventAt: facts.first_event_at,
    lastEventAt: facts.last_event_at,
    sampleCount: facts.event_count,
    activeDays: facts.active_days,
    observedDays: facts.observed_days,
    excludedEventCount: facts.excluded_bad_timestamp,
    thresholds: decision.thresholds,
    rulesVersion: RULES_VERSION,
    nextRefreshAt: rules.nextRefreshAt(decision.status, now, config),
    calculatedAt: now,
    stats,
    modules,
  }, client);

  // Ids and outcome only -- never the user's identity or any behaviour.
  console.log(`[ueba-baseline] ${mode} -> ${decision.status} (${facts.event_count} events, ${facts.observed_days} days)`);
  return toApi(await baselineRepo.get(uid, {}, client));
}

// API shape: the stored header plus compact per-behaviour statistics.
function toApi(baseline) {
  if (!baseline) return null;
  const { stats, modules, ...header } = baseline;
  return {
    ...header,
    modules: modules || [],
    statistics: (stats || []).map((s) => ({
      activity_type: s.activity_type,
      metric_key: s.metric_key,
      baseline_mean: Number(s.baseline_mean),
      baseline_standard_deviation: s.baseline_stddev === null || s.baseline_stddev === undefined ? null : Number(s.baseline_stddev),
      sample_count: s.sample_count,
      event_count: s.event_count,
      active_days: s.active_days,
      max_daily: Number(s.max_daily),
      p95_daily: Number(s.p95_daily),
      share: s.share === null || s.share === undefined ? null : Number(s.share),
    })),
  };
}

const createBaseline = (userId, options) => build('create', userId, options);
const recalculateBaseline = (userId, options) => build('update', userId, options);
const refreshBaseline = (userId, options) => build('upsert', userId, options);

async function getBaseline(userId, options = {}) {
  return toApi(await baselineRepo.get(canonicalUser(userId), {}, options.client));
}

// Rows for the statistical / anomaly engine (see rules.toStatisticalInputs).
// -> null if the user has no baseline; { status, rows: [] } if it is not ready.
// filter: { activityType?, metricKey? }
async function getStatisticalInputs(userId, filter = {}, options = {}) {
  const { activityType, metricKey } = filter;
  if (activityType !== undefined && activityType !== null && !ACTIVITY_TYPES.includes(activityType)) {
    throw new UebaInputError(`activity_type must be one of: ${ACTIVITY_TYPES.join(', ')}`);
  }
  if (metricKey !== undefined && metricKey !== null
      && (typeof metricKey !== 'string' || metricKey.length < 1 || metricKey.length > 300 || !/^[\x20-\x7e]+$/.test(metricKey))) {
    throw new UebaInputError('metric_key is not valid');
  }
  const baseline = await baselineRepo.get(canonicalUser(userId), { activityType, metricKey }, options.client);
  if (!baseline) return null;
  return {
    user_id: baseline.user_id,
    status: baseline.status,
    status_reason: baseline.status_reason,
    calculated_at: baseline.calculated_at,
    modules: (baseline.modules || []).map((m) => ({
      module: m.module, activity_type: m.activity_type, status: m.status,
      status_reason: m.status_reason, telemetry_status: m.telemetry_status,
    })),
    statistics: rules.toStatisticalInputs(baseline),
  };
}

module.exports = {
  createBaseline,
  recalculateBaseline,
  refreshBaseline,
  getBaseline,
  getStatisticalInputs,
  toApi,
  ACTIVITY_TYPES,
  BaselineCooldownError,
  BaselineNotFoundError,
  BaselineConflictError,
  UebaInputError,
};
