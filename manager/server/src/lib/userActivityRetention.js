const { supabase } = require('./supabaseClient');

// User activity retention (migration 0058): user_activity_events older than
// USER_ACTIVITY_RETENTION_DAYS (default 90, 7..3650), and user_sessions whose
// last event is that old, are deleted hourly in bounded batches by
// prune_user_activity. The UEBA copies in ueba_events are not touched (they
// follow the UEBA tables' own lifecycle).

const DEFAULT_RETENTION_DAYS = 90;

function retentionDays(env = process.env) {
  const raw = env.USER_ACTIVITY_RETENTION_DAYS;
  if (raw === undefined || String(raw).trim() === '') return DEFAULT_RETENTION_DAYS;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 7 || n > 3650) {
    throw new TypeError('USER_ACTIVITY_RETENTION_DAYS must be an integer between 7 and 3650');
  }
  return n;
}

async function pruneUserActivity(client = supabase, env = process.env) {
  try {
    const days = retentionDays(env);
    const { data, error } = await client.rpc('prune_user_activity', { p_days: days, p_limit: 5000 });
    if (error) throw error;
    if (data && (data.events > 0 || data.sessions > 0)) {
      console.log(`[user-activity-retention] deleted ${data.events} event(s) and ${data.sessions} session(s) older than ${days} day(s)`);
    }
    return data;
  } catch (err) {
    // Missing migration 0058, a bad setting or a transient error: next hour.
    console.error('[user-activity-retention] failed:', err.message);
    return null;
  }
}

function startUserActivityRetention(env = process.env) {
  const seconds = Number(env.USER_ACTIVITY_PRUNE_INTERVAL_SECONDS || 3600);
  const handle = setInterval(() => pruneUserActivity(), Math.max(60, seconds) * 1000);
  handle.unref?.();
  return handle;
}

module.exports = { startUserActivityRetention, pruneUserActivity, retentionDays, DEFAULT_RETENTION_DAYS };
