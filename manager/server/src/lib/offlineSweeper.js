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
    .select('id, hostname, display_name');

  if (error) {
    console.error('[offline-sweeper] failed:', error.message);
    return;
  }
  if (!data || data.length === 0) {
    return;
  }

  console.log(`[offline-sweeper] marked ${data.length} endpoint(s) offline`);

  // One alert per endpoint that just transitioned online -> offline. The
  // status='online' filter above means the same endpoint is never
  // re-alerted on every sweep while it stays offline (it no longer
  // matches); an endpoint that comes back and drops again would produce a
  // fresh alert, which is the desired semantics. Written in one batch via
  // the service-role client (alerts has no authenticated write policy --
  // see migration 0013).
  const alerts = data.map((endpoint) => ({
    type: 'agent_offline',
    message: `Endpoint "${endpoint.display_name || endpoint.hostname}" went offline (no heartbeat for ${HEARTBEAT_TIMEOUT_SECONDS}s).`,
    severity: 'warning',
  }));

  const { error: alertError } = await supabase.from('alerts').insert(alerts);
  if (alertError) {
    console.error('[offline-sweeper] failed to create offline alerts:', alertError.message);
  }
}

function startOfflineSweeper() {
  sweepOfflineEndpoints();
  const handle = setInterval(sweepOfflineEndpoints, SWEEP_INTERVAL_SECONDS * 1000);
  handle.unref?.();
  return handle;
}

module.exports = { startOfflineSweeper, sweepOfflineEndpoints };
