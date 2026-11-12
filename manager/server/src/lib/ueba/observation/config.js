// UEBA daily pipeline, Round 1: configuration of the daily observation layer.
// Every value is optional, validated and clamped; invalid values fall back to
// the default instead of crashing the manager (same convention as
// baseline/config.js).
//
//   UEBA_OBSERVATION_SETTLE_SECONDS  default 3600   (0..604800)
//       A local day is only observed once it ended at least this long ago,
//       so events still travelling through the sync (and its 2-minute
//       overlap) are in ueba_events before the day is counted.
//   UEBA_OBSERVATION_MAX_DAYS        default 14     (1..90)
//       Most days one call to listEligibleDays returns (oldest first).
//   UEBA_OBSERVATION_LOOKBACK_DAYS   default 30     (1..90)
//       How far back "devices this user was seen on" reaches for heartbeat
//       (liveness) evidence of a quiet day.
//   UEBA_BACKFILL_DAYS               (existing sync setting, default 30)
//       Days before a source was first synced that are NOT covered.

const DEFAULTS = Object.freeze({
  settleSeconds: 3600,
  maxDays: 14,
  lookbackDays: 30,
  backfillDays: 30,
  minLiveHours: 4,
});

function intFromEnv(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) return fallback;
  return n;
}

function loadObservationConfig(env = process.env) {
  return Object.freeze({
    settleSeconds: intFromEnv(env.UEBA_OBSERVATION_SETTLE_SECONDS, DEFAULTS.settleSeconds, 0, 604800),
    maxDays: intFromEnv(env.UEBA_OBSERVATION_MAX_DAYS, DEFAULTS.maxDays, 1, 90),
    lookbackDays: intFromEnv(env.UEBA_OBSERVATION_LOOKBACK_DAYS, DEFAULTS.lookbackDays, 1, 90),
    backfillDays: intFromEnv(env.UEBA_BACKFILL_DAYS, DEFAULTS.backfillDays, 0, 365),
    minLiveHours: intFromEnv(env.UEBA_BASELINE_MIN_LIVE_HOURS, DEFAULTS.minLiveHours, 1, 24),
  });
}

module.exports = { DEFAULTS, loadObservationConfig };
