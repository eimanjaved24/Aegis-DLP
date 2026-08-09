const { supabase } = require('./supabaseClient');

const HEARTBEAT_TIMEOUT_SECONDS = Number(process.env.HEARTBEAT_TIMEOUT_SECONDS || 90);
const SWEEP_INTERVAL_SECONDS = Number(process.env.OFFLINE_SWEEP_INTERVAL_SECONDS || 30);

async function sweepOfflineEndpoints() {
  const cutoff = new Date(Date.now() - HEARTBEAT_TIMEOUT_SECONDS * 1000).toISOString();

  const { data, error } = await supabase
    .from('endpoints')
    .update({ status: 'offline' })
    .eq('status', 'online')
    .lt('last_seen_at', cutoff)
    .select('id');

  if (error) {
    console.error('[offline-sweeper] failed:', error.message);
    return;
  }
  if (data && data.length > 0) {
    console.log(`[offline-sweeper] marked ${data.length} endpoint(s) offline`);
  }
}

function startOfflineSweeper() {
  sweepOfflineEndpoints();
  const handle = setInterval(sweepOfflineEndpoints, SWEEP_INTERVAL_SECONDS * 1000);
  handle.unref?.();
  return handle;
}

module.exports = { startOfflineSweeper, sweepOfflineEndpoints };
