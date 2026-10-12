const { supabase } = require('./supabaseClient');

// Network monitoring retention (migration 0043): network_events older than
// the longest retention_days of any monitor_network policy (default 30) are
// deleted hourly, with the closed network_connections rows they leave.

const PRUNE_INTERVAL_SECONDS = Number(process.env.NETWORK_PRUNE_INTERVAL_SECONDS || 3600);
const DEFAULT_RETENTION_DAYS = 30;

async function networkRetentionDays() {
  const { data, error } = await supabase.from('policies').select('network_config').eq('type', 'monitor_network');
  if (error) throw error;
  const days = (data || []).map((p) => p.network_config?.retention_days ?? DEFAULT_RETENTION_DAYS);
  return days.length === 0 ? DEFAULT_RETENTION_DAYS : Math.max(...days);
}

async function pruneNetworkData() {
  try {
    const days = await networkRetentionDays();
    const { data, error } = await supabase.rpc('prune_network_data', { p_days: days });
    if (error) throw error;
    if (data > 0) console.log(`[network-retention] deleted ${data} network event(s) older than ${days} day(s)`);
    return data;
  } catch (err) {
    // Missing migration 0043 or a transient error: try again next hour.
    console.error('[network-retention] failed:', err.message);
    return null;
  }
}

function startNetworkRetention() {
  const handle = setInterval(pruneNetworkData, PRUNE_INTERVAL_SECONDS * 1000);
  handle.unref?.();
  return handle;
}

module.exports = { startNetworkRetention, pruneNetworkData, networkRetentionDays };
