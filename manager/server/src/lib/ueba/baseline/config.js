// UEBA-Lite Round 2: baseline configuration.
//
// Aegis has no requirement fixing an observation window or sufficiency
// thresholds, so everything here is configurable, with defaults chosen to be
// conservative (better "insufficient_data" than a baseline built on noise).
// Environment variables (all optional) are validated and clamped; invalid
// values fall back to the default rather than crashing the manager.
//
//   UEBA_BASELINE_WINDOW_DAYS        default 30  (7..90)
//   UEBA_BASELINE_MIN_EVENTS         default 50
//   UEBA_BASELINE_MIN_ACTIVE_DAYS    default 5
//   UEBA_BASELINE_MIN_OBSERVED_DAYS  default 10 (matches the statistical engine's
//                                     minimum sample count; was 7 in Round 2)
//   UEBA_BASELINE_TOP_N              default 20  (1..50)
//   UEBA_BASELINE_REFRESH_HOURS      default 24
//   UEBA_BASELINE_RETRY_HOURS        default 6   (insufficient_data re-check)
//   UEBA_BASELINE_TZ                 default UTC (IANA name; day boundaries)
//   UEBA_BASELINE_MIN_RECALC_SECONDS default 60  (API recalculation cooldown)
//
// Round 3 (specialized baselines):
//   UEBA_BASELINE_MIN_LIVE_HOURS     default 4   (distinct hours with an agent
//                                     heartbeat for a quiet day to count as
//                                     "monitored, zero activity"; 1..24)
//   UEBA_BASELINE_AFTER_HOURS_PATTERN_SHARE     default 0.3 (fraction of observed
//                                     days with after-hours activity that makes it
//                                     an ESTABLISHED pattern; 0.05..1)
//   UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS  default 5   (and at least this many days)
//   UEBA_LIVENESS_RETENTION_DAYS     default 100 (heartbeat ledger retention, 30..365)

// 2: Round 3 adds the specialized modules; min observed days 7 -> 10.
const RULES_VERSION = 2;

const LIMITS = Object.freeze({
  windowDays: { min: 7, max: 90 },
  topN: { min: 1, max: 50 },
});

const DEFAULTS = Object.freeze({
  windowDays: 30,
  minEvents: 50,
  minActiveDays: 5,
  minObservedDays: 10,
  topN: 20,
  refreshHours: 24,
  retryHours: 6,
  tz: 'UTC',
  minRecalcSeconds: 60,
  minLiveHours: 4,
  afterHoursPatternShare: 0.3,
  afterHoursPatternMinDays: 5,
  livenessRetentionDays: 100,
});

const TZ_RE = /^[A-Za-z0-9_+\-/]+$/;

function isValidTzShape(tz) {
  return typeof tz === 'string' && tz.length >= 1 && tz.length <= 64 && TZ_RE.test(tz);
}

function intFromEnv(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) return fallback;
  return n;
}

function floatFromEnv(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) return fallback;
  return n;
}

function loadConfig(env = process.env) {
  const tz = env.UEBA_BASELINE_TZ;
  const cfg = {
    windowDays: intFromEnv(env.UEBA_BASELINE_WINDOW_DAYS, DEFAULTS.windowDays, LIMITS.windowDays.min, LIMITS.windowDays.max),
    minEvents: intFromEnv(env.UEBA_BASELINE_MIN_EVENTS, DEFAULTS.minEvents, 1, 1000000),
    minActiveDays: intFromEnv(env.UEBA_BASELINE_MIN_ACTIVE_DAYS, DEFAULTS.minActiveDays, 1, 90),
    minObservedDays: intFromEnv(env.UEBA_BASELINE_MIN_OBSERVED_DAYS, DEFAULTS.minObservedDays, 1, 90),
    topN: intFromEnv(env.UEBA_BASELINE_TOP_N, DEFAULTS.topN, LIMITS.topN.min, LIMITS.topN.max),
    refreshHours: intFromEnv(env.UEBA_BASELINE_REFRESH_HOURS, DEFAULTS.refreshHours, 1, 24 * 30),
    retryHours: intFromEnv(env.UEBA_BASELINE_RETRY_HOURS, DEFAULTS.retryHours, 1, 24 * 30),
    tz: isValidTzShape(tz) ? tz : DEFAULTS.tz,
    minRecalcSeconds: intFromEnv(env.UEBA_BASELINE_MIN_RECALC_SECONDS, DEFAULTS.minRecalcSeconds, 0, 86400),
    minLiveHours: intFromEnv(env.UEBA_BASELINE_MIN_LIVE_HOURS, DEFAULTS.minLiveHours, 1, 24),
    afterHoursPatternShare: floatFromEnv(env.UEBA_BASELINE_AFTER_HOURS_PATTERN_SHARE, DEFAULTS.afterHoursPatternShare, 0.05, 1),
    afterHoursPatternMinDays: intFromEnv(env.UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS, DEFAULTS.afterHoursPatternMinDays, 1, 90),
    livenessRetentionDays: intFromEnv(env.UEBA_LIVENESS_RETENTION_DAYS, DEFAULTS.livenessRetentionDays, 30, 365),
  };
  return Object.freeze(cfg);
}

module.exports = { RULES_VERSION, LIMITS, DEFAULTS, loadConfig, isValidTzShape };
