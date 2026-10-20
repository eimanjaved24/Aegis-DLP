// Database access for baselines: thin wrappers over the SQL functions of
// migrations 0037 and 0043, called with the service-role client exactly like the
// Round 1 repository. No statistics are computed here or in Node: the
// database aggregates, the rules module decides, this layer only moves data.

const { supabase: defaultClient } = require('../../supabaseClient');
const { UebaInputError } = require('../repository');

class BaselineNotFoundError extends Error {}
class BaselineConflictError extends Error {}

function translate(error) {
  if (error.code === '22023') return new UebaInputError(error.message);
  if (error.code === '23505') return new BaselineConflictError('a baseline already exists for this user');
  if (error.code === 'P0002') return new BaselineNotFoundError('no baseline exists for this user');
  return new Error(error.message);
}

// Facts about one user's window (see ueba_baseline_aggregate).
async function aggregate({ userId, to, windowDays, tz, topN }, client = defaultClient) {
  const { data, error } = await client.rpc('ueba_baseline_aggregate', {
    p_user_id: userId,
    p_to: to.toISOString(),
    p_window_days: windowDays,
    p_tz: tz,
    p_top_n: topN,
  });
  if (error) throw translate(error);
  return data;
}

// Facts + statistics for the four specialized modules (see
// ueba_specialized_aggregate): { stats: [...], modules: [...] }.
async function aggregateSpecialized({ userId, to, windowDays, tz, minLiveHours }, client = defaultClient) {
  const { data, error } = await client.rpc('ueba_specialized_aggregate', {
    p_user_id: userId,
    p_to: to.toISOString(),
    p_window_days: windowDays,
    p_tz: tz,
    p_min_live_hours: minLiveHours,
  });
  if (error) throw translate(error);
  return data || { stats: [], modules: [] };
}

// Persists header + statistics + module rows atomically. mode: 'create' | 'update' | 'upsert'.
async function store(mode, b, client = defaultClient) {
  const { data, error } = await client.rpc('ueba_baseline_store', {
    p_mode: mode,
    p_user_id: b.userId,
    p_status: b.status,
    p_status_reason: b.reason || null,
    p_window_days: b.windowDays,
    p_tz: b.tz,
    p_observation_start: b.observationStart,
    p_observation_end: b.observationEnd,
    p_first_event_at: b.firstEventAt || null,
    p_last_event_at: b.lastEventAt || null,
    p_sample_count: b.sampleCount,
    p_active_days: b.activeDays,
    p_observed_days: b.observedDays,
    p_excluded_event_count: b.excludedEventCount,
    p_thresholds: b.thresholds,
    p_rules_version: b.rulesVersion,
    p_next_refresh_at: b.nextRefreshAt.toISOString(),
    p_calculated_at: b.calculatedAt.toISOString(),
    p_stats: b.stats || [],
    p_modules: b.modules || [],
  });
  if (error) throw translate(error);
  return data;
}

// Current baseline (header + stats) or null.
async function get(userId, { activityType, metricKey } = {}, client = defaultClient) {
  const { data, error } = await client.rpc('ueba_baseline_get', {
    p_user_id: userId,
    p_activity_type: activityType || null,
    p_metric_key: metricKey || null,
  });
  if (error) throw translate(error);
  return data || null;
}

// Users the background refresh should (re)build next.
async function candidates({ limit = 25, now, rulesVersion } = {}, client = defaultClient) {
  const { data, error } = await client.rpc('ueba_baseline_candidates', {
    p_limit: limit,
    p_now: now ? now.toISOString() : null,
    p_rules_version: rulesVersion || null,
  });
  if (error) throw translate(error);
  return data || [];
}

module.exports = { aggregate, aggregateSpecialized, store, get, candidates, BaselineNotFoundError, BaselineConflictError };
