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
//   UEBA_BASELINE_MIN_OBSERVED_DAYS  default 7
//   UEBA_BASELINE_TOP_N              default 20  (1..50)
//   UEBA_BASELINE_REFRESH_HOURS      default 24
//   UEBA_BASELINE_RETRY_HOURS        default 6   (insufficient_data re-check)
//   UEBA_BASELINE_TZ                 default UTC (IANA name; day boundaries)
//   UEBA_BASELINE_MIN_RECALC_SECONDS default 60  (API recalculation cooldown)

const RULES_VERSION = 1;

const LIMITS = Object.freeze({
  windowDays: { min: 7, max: 90 },
  topN: { min: 1, max: 50 },
});

const DEFAULTS = Object.freeze({
  windowDays: 30,
  minEvents: 50,
  minActiveDays: 5,
  minObservedDays: 7,
  topN: 20,
  refreshHours: 24,
  retryHours: 6,
  tz: 'UTC',
  minRecalcSeconds: 60,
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
  };
  return Object.freeze(cfg);
}

module.exports = { RULES_VERSION, LIMITS, DEFAULTS, loadConfig, isValidTzShape };
