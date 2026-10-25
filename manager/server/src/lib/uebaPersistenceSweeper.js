// Scheduled evaluation of open UEBA persistence episodes (Round 3).
//
// Without this, an episode would stay TRACKING/PERSISTENT forever once the
// user stops producing events: nothing else re-reads the clock. Each run
// re-evaluates open episodes (expiry when the window has no qualifying
// anomaly left, recovery when enough NORMAL observations followed). A run
// that changes nothing writes nothing.
//
// Same shape as lib/offlineSweeper.js (setInterval, unref, console.error on
// failure). It is OPT-IN: UEBA_PERSISTENCE_SWEEPER_ENABLED=true. It stays off
// by default because the tables it reads (migrations 0047/0048) may not be
// applied to every Supabase project yet, and a sweeper hitting a missing
// function would only log errors.
//
// Environment:
//   UEBA_PERSISTENCE_SWEEPER_ENABLED         true|false (default false)
//   UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS  default 300, min 10
//   UEBA_PERSISTENCE_SWEEP_BATCH             episodes per run, default 200
// plus the rule variables read by loadPersistenceConfigFromEnv().

'use strict';

const { evaluateOpenPersistence, loadPersistenceConfigFromEnv } = require('./ueba');
const { DEFAULT_SWEEP_LIMIT } = require('./ueba/persistentAnomaly');

function readSweeperSettings(env = process.env) {
  const enabled = ['true', '1'].includes(String(env.UEBA_PERSISTENCE_SWEEPER_ENABLED || '').trim().toLowerCase());
  const interval = env.UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS === undefined || env.UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS === ''
    ? 300
    : Number(env.UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS);
  if (!Number.isInteger(interval) || interval < 10) {
    throw new TypeError('UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS must be an integer >= 10');
  }
  const batch = env.UEBA_PERSISTENCE_SWEEP_BATCH === undefined || env.UEBA_PERSISTENCE_SWEEP_BATCH === ''
    ? DEFAULT_SWEEP_LIMIT
    : Number(env.UEBA_PERSISTENCE_SWEEP_BATCH);
  if (!Number.isInteger(batch) || batch < 1 || batch > 1000) {
    throw new TypeError('UEBA_PERSISTENCE_SWEEP_BATCH must be an integer between 1 and 1000');
  }
  return { enabled, intervalSeconds: interval, batch };
}

// One run. Never throws: a failure is logged (codes only) and the next run
// tries again.
async function sweepUebaPersistence(supabase, options = {}) {
  try {
    const summary = await evaluateOpenPersistence(supabase, options);
    if (summary.error) console.error('[ueba-persistence-sweeper] listing failed:', summary.error);
    if (summary.failed > 0) {
      console.error(`[ueba-persistence-sweeper] ${summary.failed} episode(s) failed to evaluate`);
    }
    const closed = summary.transitions.recovered + summary.transitions.expired;
    if (closed > 0) console.log(`[ueba-persistence-sweeper] closed ${closed} episode(s)`);
    return summary;
  } catch (err) {
    console.error('[ueba-persistence-sweeper] failed:', err.message);
    return null;
  }
}

// Returns the interval handle, or null when the sweeper is not enabled.
function startUebaPersistenceSweeper(supabase, env = process.env) {
  const settings = readSweeperSettings(env);
  if (!settings.enabled) return null;
  const config = loadPersistenceConfigFromEnv(env);
  let running = false;
  const run = async () => {
    if (running) return; // never overlap runs (a slow database must not pile them up)
    running = true;
    try { await sweepUebaPersistence(supabase, { config, limit: settings.batch }); } finally { running = false; }
  };
  run();
  const handle = setInterval(run, settings.intervalSeconds * 1000);
  handle.unref?.();
  return handle;
}

module.exports = { startUebaPersistenceSweeper, sweepUebaPersistence, readSweeperSettings };
