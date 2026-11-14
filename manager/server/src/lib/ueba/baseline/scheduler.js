// Background baseline refresh: builds baselines for users that have recent
// events but none yet, and rebuilds those whose next_refresh_at has passed.
//
// Server-side only and bounded: at most `batch` users per tick, one at a
// time, each through the same service the API uses. The endpoint agent is not
// involved. Opt-in (UEBA_BASELINE_REFRESH_ENABLED=true) so a deployment
// without migrations 0045/0046 is unaffected.
//
//   UEBA_BASELINE_REFRESH_ENABLED=true
//   UEBA_BASELINE_REFRESH_INTERVAL_SECONDS  default 3600
//   UEBA_BASELINE_REFRESH_BATCH             default 25 (max 200)

const baselineRepo = require('./repository');
const service = require('./service');
const { loadConfig, RULES_VERSION } = require('./config');
const { pruneLiveness } = require('../liveness');

// One pass. Never throws. -> { considered, ready, insufficient_data, inactive, failed, deferred }
// options.skipUserIds (Set): users whose daily detection still has unscored
// days; rebuilding their baseline now would swallow those days, so they wait
// for the next pass.
async function refreshDueBaselines(options = {}) {
  const config = options.config || loadConfig();
  const summary = {
    considered: 0, ready: 0, insufficient_data: 0, inactive: 0, failed: 0, deferred: 0,
  };
  const skip = options.skipUserIds instanceof Set ? options.skipUserIds : new Set();
  let list;
  try {
    // Skipped users still occupy candidate slots, so ask for that many more.
    const limit = Math.min(200, (options.batch || 25) + skip.size);
    list = await baselineRepo.candidates({ limit, now: options.now, rulesVersion: RULES_VERSION }, options.client);
  } catch (err) {
    console.error('[ueba-baseline] candidate lookup failed:', err.message);
    summary.failed += 1;
    return summary;
  }
  let taken = 0;
  for (const c of list) {
    if (skip.has(c.user_id)) { summary.deferred += 1; continue; }
    if (taken >= (options.batch || 25)) break;
    taken += 1;
    summary.considered += 1;
    try {
      // Sequential on purpose: bounded load, one user's failure doesn't stop the rest.
      // eslint-disable-next-line no-await-in-loop
      const b = await service.refreshBaseline(c.user_id, {
        client: options.client,
        config,
        now: options.now,
        windowDays: c.window_days || undefined,
        tz: c.tz || undefined,
      });
      summary[b.status] += 1;
    } catch (err) {
      summary.failed += 1;
      // The error message never contains a user id (built from fixed strings / SQL messages).
      console.error('[ueba-baseline] refresh failed:', err.message);
    }
  }
  if (summary.considered > 0) {
    console.log(`[ueba-baseline] refreshed ${summary.considered}: ${summary.ready} ready, ${summary.insufficient_data} insufficient, ${summary.inactive} inactive, ${summary.failed} failed`);
  }
  return summary;
}

// options.drivenByDetectionJob: the daily detection job runs refreshDueBaselines
// itself, right after it scored the pending days, so no separate timer starts.
function startUebaBaselineRefresh(options = {}) {
  if (options.drivenByDetectionJob && process.env.UEBA_BASELINE_REFRESH_ENABLED === 'true') {
    console.log('[ueba-baseline] refresh is driven by the daily detection job (it runs after each detection pass)');
    return null;
  }
  if (process.env.UEBA_BASELINE_REFRESH_ENABLED !== 'true') {
    console.log('[ueba-baseline] refresh disabled (set UEBA_BASELINE_REFRESH_ENABLED=true after applying migrations 0045/0046)');
    return null;
  }
  const intervalMs = Math.max(60, Number(process.env.UEBA_BASELINE_REFRESH_INTERVAL_SECONDS || 3600)) * 1000;
  const batch = Math.min(200, Math.max(1, Number(process.env.UEBA_BASELINE_REFRESH_BATCH || 25)));
  let running = false;
  const tick = async () => {
    if (running) return; // never overlap runs
    running = true;
    try {
      await refreshDueBaselines({ batch });
      // Keep the heartbeat ledger bounded (best-effort, never throws).
      await pruneLiveness({ retentionDays: loadConfig().livenessRetentionDays });
    } finally { running = false; }
  };
  const first = setTimeout(tick, 30 * 1000); // let the event sync run first
  first.unref?.();
  const handle = setInterval(tick, intervalMs);
  handle.unref?.();
  return handle;
}

module.exports = { refreshDueBaselines, startUebaBaselineRefresh };