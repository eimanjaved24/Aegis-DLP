// UEBA daily pipeline, Round 1: daily observation aggregation.
//
//   listEligibleDays(row, now, options)          which days can be observed
//   getDailyObservations(userId, day, options)   one user, one completed day
//
// Produces, for each metric of a user's READY baseline, the observed value of
// one completed local day -- counted by ueba_daily_observation (migration
// 0049) with the same filters, ids, keys and day boundaries as the baseline
// engine -- in exactly the shape detectionAdapter.scoreBaselineObservation
// takes, or a reason why that metric must not be scored. Scoring, scheduling,
// risk and alerting are NOT here.
//
// A metric row is one of
//   { scoreable: true,  observation: { userId, activityType, metricKey,
//                                      observedValue, window: { start, end } } }
//   { scoreable: false, activityType, metricKey, reason }
// reasons: no_evidence (zero without proof the day was observed),
//          not_applicable (no value exists, e.g. after-hours share with no
//          scheduled events), inconsistent_evidence.
// Whole-day outcomes (status): 'ok' | 'no_baseline' | 'baseline_not_ready' |
//   'day_not_complete' | 'day_inside_baseline' | 'sync_incomplete'.

const { supabase: defaultClient } = require('../../supabaseClient');
const { UebaInputError } = require('../repository');
const { canonicalUserIdForQuery } = require('../identity');
const { loadObservationConfig } = require('./config');
const { isValidDay, addDays, localDate } = require('./localDay');
const { getSyncCoverage } = require('./syncCoverage');

function translate(error) {
  if (error.code === '22023') return new UebaInputError(error.message);
  return new Error(error.message);
}

async function callObservation(client, args) {
  const { data, error } = await client.rpc('ueba_daily_observation', args);
  if (error) throw translate(error);
  return data;
}

// Shared baseline window of a user's statistical rows (every row of one
// baseline carries the same window). null when there are no rows.
function baselineWindowOf(rows) {
  const r = rows && rows[0];
  if (!r || !r.observation_window) return null;
  const w = r.observation_window;
  return { start: w.start, end: w.end, tz: w.tz, days: w.days };
}

// Local dates that can be observed now, oldest first, bounded.
//   row: a statistical row (or any object with observation_window { end, tz })
//   -> { days: ['YYYY-MM-DD', ...], truncated: boolean }
// A day is eligible when it starts at or after the baseline window's end and
// ended at least settleSeconds ago. Local date L of (now - settle) is the day
// in progress at that instant, so every date before L has ended by then.
// options: { settleSeconds, maxDays, after: 'YYYY-MM-DD' (exclusive, resume) }
function listEligibleDays(row, now, options = {}) {
  const cfg = { ...loadObservationConfig(), ...options };
  if (!row || !row.observation_window) return { days: [], truncated: false };
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('now must be a valid Date');
  const { end, tz } = row.observation_window;
  const first = localDate(end, tz); // baseline end is a local midnight: start of this day
  const lastExclusive = localDate(new Date(now.getTime() - cfg.settleSeconds * 1000), tz);
  let from = first;
  if (cfg.after !== undefined && cfg.after !== null) {
    if (!isValidDay(cfg.after)) throw new UebaInputError('after must be a YYYY-MM-DD date');
    const next = addDays(cfg.after, 1);
    if (next > from) from = next;
  }
  const days = [];
  for (let d = from; d < lastExclusive && days.length < cfg.maxDays; d = addDays(d, 1)) days.push(d);
  const truncated = days.length === cfg.maxDays && addDays(days[days.length - 1], 1) < lastExclusive;
  return { days, truncated };
}

// One user, one local day.
//   options: { client, now: Date, config, syncCoverage: precomputed result }
// Never throws for data conditions; throws UebaInputError for bad input and
// Error for database failures (the caller retries those).
async function getDailyObservations(userId, day, options = {}) {
  const client = options.client || defaultClient;
  const now = options.now || new Date();
  const cfg = { ...loadObservationConfig(), ...(options.config || {}) };
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) throw new TypeError('options.now must be a valid Date');
  const uid = canonicalUserIdForQuery(userId);
  if (!uid) throw new UebaInputError('userId is not valid');
  if (!isValidDay(day)) throw new UebaInputError('day must be a YYYY-MM-DD date');

  // Loaded here, not at module load: the baseline layer needs the server env.
  const { getStatisticalInputs } = require('../baseline/service');
  const inputs = await getStatisticalInputs(uid, {}, { client });
  if (!inputs) return { status: 'no_baseline', user_id: uid, day, metrics: [] };
  if (!inputs.statistics.length) {
    return { status: 'baseline_not_ready', user_id: uid, day, baseline_status: inputs.status, metrics: [] };
  }
  const rows = inputs.statistics;
  const bw = baselineWindowOf(rows);

  // The baseline's keys, per metric: what folding and zero-filling follow.
  const keys = rows.map((r) => ({ activity_type: r.activity_type, metric_key: r.metric_key }));
  const settleMs = cfg.settleSeconds * 1000;
  const facts = await callObservation(client, {
    p_user_id: uid,
    p_day: day,
    p_tz: bw.tz,
    p_keys: keys,
    p_min_live_hours: cfg.minLiveHours,
    p_lookback_days: cfg.lookbackDays,
    // "complete" means ended at least settle ago.
    p_now: new Date(now.getTime() - settleMs).toISOString(),
    p_settle_seconds: cfg.settleSeconds,
  });

  const meta = {
    user_id: uid,
    day,
    tz: bw.tz,
    window: { start: facts.day_start, end: facts.day_end },
    baseline_window: { start: bw.start, end: bw.end },
    evidence: facts.evidence,
    event_count: facts.event_count,
    excluded_bad_timestamp: facts.excluded_bad_timestamp,
    late_event_count: facts.late_event_count,
    metrics: [],
  };

  if (!facts.day_complete) return { ...meta, status: 'day_not_complete' };
  if (Date.parse(facts.day_start) < Date.parse(bw.end)) return { ...meta, status: 'day_inside_baseline' };

  const coverage = options.syncCoverage || await getSyncCoverage(client, {
    through: new Date(Date.parse(facts.day_end) + settleMs),
    dayStart: new Date(facts.day_start),
    backfillDays: cfg.backfillDays,
  });
  if (!coverage.ok) return { ...meta, status: 'sync_incomplete', sync: coverage };

  const unbaselined = [];
  for (const m of facts.metrics) {
    if (!m.in_baseline) { unbaselined.push(`${m.activity_type}/${m.metric_key}`); continue; }
    const base = { activityType: m.activity_type, metricKey: m.metric_key };
    const value = Number(m.observed_value);
    if (!Number.isFinite(value) || value < 0) {
      meta.metrics.push({ scoreable: false, ...base, reason: 'inconsistent_evidence' });
    } else if (!m.evidence) {
      // value > 0 without evidence cannot happen (events are evidence).
      meta.metrics.push({ scoreable: false, ...base, reason: value === 0 ? 'no_evidence' : 'inconsistent_evidence' });
    } else {
      meta.metrics.push({
        scoreable: true,
        observation: { userId: uid, ...base, observedValue: value, window: { start: facts.day_start, end: facts.day_end } },
      });
    }
  }
  // Baseline keys the day produced no row for: only after-hours daily_share
  // (no scheduled events -> no share exists).
  const seen = new Set(facts.metrics.map((m) => `${m.activity_type}/${m.metric_key}`));
  for (const k of keys) {
    if (!seen.has(`${k.activity_type}/${k.metric_key}`)) {
      meta.metrics.push({ scoreable: false, activityType: k.activity_type, metricKey: k.metric_key, reason: 'not_applicable' });
    }
  }
  meta.unbaselined_metric_count = unbaselined.length;
  return { ...meta, status: 'ok' };
}

module.exports = { listEligibleDays, getDailyObservations, baselineWindowOf };
