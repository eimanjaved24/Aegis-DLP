const { supabase } = require('./supabaseClient');

// Webcam event retention (migration 0067): webcam_events older than
// WEBCAM_RETENTION_DAYS (default 90, 7..3650) are deleted hourly in bounded
// batches by prune_webcam_events. Incidents and risk scores stay.

const DEFAULT_RETENTION_DAYS = 90;

function retentionDays(env = process.env) {
  const raw = env.WEBCAM_RETENTION_DAYS;
  if (raw === undefined || String(raw).trim() === '') return DEFAULT_RETENTION_DAYS;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 7 || n > 3650) {
    throw new TypeError('WEBCAM_RETENTION_DAYS must be an integer between 7 and 3650');
  }
  return n;
}

async function pruneWebcamEvents(client = supabase, env = process.env) {
  try {
    const days = retentionDays(env);
    const { data, error } = await client.rpc('prune_webcam_events', { p_days: days, p_limit: 5000 });
    if (error) throw error;
    if (data > 0) console.log(`[webcam-retention] deleted ${data} event(s) older than ${days} day(s)`);
    return data;
  } catch (err) {
    // Missing migration 0067, a bad setting or a transient error: next hour.
    console.error('[webcam-retention] failed:', err.message);
    return null;
  }
}

function startWebcamRetention(env = process.env) {
  const seconds = Number(env.WEBCAM_PRUNE_INTERVAL_SECONDS || 3600);
  const handle = setInterval(() => pruneWebcamEvents(), Math.max(60, seconds) * 1000);
  handle.unref?.();
  return handle;
}

module.exports = { startWebcamRetention, pruneWebcamEvents, retentionDays, DEFAULT_RETENTION_DAYS };
