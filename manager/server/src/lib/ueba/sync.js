// Background sync: existing Aegis event tables -> public.ueba_events.
//
// Pull-based and bounded. Every run reads at most maxBatches x batchSize
// rows per source, in keyset order from a persisted cursor
// (ueba_sync_state), through the SQL functions of migration 0044. The agent
// and the agent ingest routes are not involved, so no work is added to the
// endpoint or to event ingestion.
//
//   * Idempotent: ueba_events is unique on (source, source_event_id), so
//     re-reading rows is a no-op.
//   * Late rows: each run restarts a short overlap window behind the cursor
//     (rows committed slightly out of order). Rows already normalized are
//     filtered out in SQL (p_skip_existing), so the overlap can never eat a
//     run's batch budget and stall progress; the unique key is the backstop.
//     The cursor only ever moves forward (enforced in SQL).
//   * First run for a source starts BACKFILL_DAYS back, not at the start of
//     time; rows that reached the source before the sync was first enabled
//     are flagged 'pre_ueba'.
//   * Opt-in: the timer only starts when UEBA_SYNC_ENABLED=true, so a
//     deployment that has not applied migration 0044 is unaffected.

const { supabase: defaultClient } = require('../supabaseClient');
const { SOURCES } = require('./constants');
const { normalizeBatch } = require('./normalize');

const DEFAULTS = Object.freeze({
  batchSize: 500,
  maxBatches: 20,
  overlapMs: 2 * 60 * 1000,
  backfillDays: 30,
});

function rejectionSummary(rejected) {
  const counts = new Map();
  for (const r of rejected) counts.set(r.reason, (counts.get(r.reason) || 0) + 1);
  return [...counts].map(([reason, n]) => `${reason}x${n}`).join(',');
}

// Syncs one source. Never throws: returns { source, read, inserted, rejected, error? }.
async function syncSource(source, options = {}) {
  const o = { ...DEFAULTS, ...options };
  const client = o.client || defaultClient;
  const now = o.now || new Date();
  const result = { source, read: 0, inserted: 0, rejected: 0 };

  try {
    const cur = await client.rpc('ueba_cursor', { p_source: source });
    if (cur.error) throw new Error(`cursor: ${cur.error.message}`);
    const state = Array.isArray(cur.data) ? cur.data[0] : cur.data;
    if (!state) throw new Error('cursor: no sync state returned');

    const startTs = state.cursor_ts
      ? new Date(new Date(state.cursor_ts).getTime() - o.overlapMs).toISOString()
      : new Date(now.getTime() - o.backfillDays * 86400000).toISOString();
    let afterTs = startTs;
    let afterId = null;

    for (let i = 0; i < o.maxBatches; i += 1) {
      const batch = await client.rpc('ueba_source_batch', {
        p_source: source, p_after_ts: afterTs, p_after_id: afterId, p_limit: o.batchSize,
        p_skip_existing: true,
      });
      if (batch.error) throw new Error(`batch: ${batch.error.message}`);
      const rows = Array.isArray(batch.data) ? batch.data : [];
      if (rows.length === 0) break;

      const { events, rejected } = normalizeBatch(source, rows, { now, enabledAt: state.enabled_at });
      if (rejected.length > 0) {
        // Ids and reasons only -- never row content.
        console.warn(
          `[ueba-sync] ${source}: rejected ${rejected.length} malformed row(s) (${rejectionSummary(rejected)}); ids: ` +
          rejected.slice(0, 5).map((r) => r.sourceEventId || '?').join(','),
        );
      }

      const last = rows[rows.length - 1];
      const ingest = await client.rpc('ueba_ingest_batch', {
        p_source: source,
        p_events: events,
        p_cursor_ts: last.ingest_ts,
        p_cursor_id: last.id,
        p_rejected: rejected.length,
        p_error: null,
      });
      if (ingest.error) throw new Error(`ingest: ${ingest.error.message}`);

      result.read += rows.length;
      result.rejected += rejected.length;
      result.inserted += Number(ingest.data?.inserted || 0);
      afterTs = last.ingest_ts;
      afterId = last.id;
      if (rows.length < o.batchSize) break;
    }
    // A source with nothing to read never reaches ueba_ingest_batch above, so an error recorded
    // earlier (for example a dropped connection) would stay on its state row for ever, and
    // sync coverage would keep every user's detection blocked. A clean pass clears it.
    if (result.read === 0) {
      const clear = await client.rpc('ueba_ingest_batch', {
        p_source: source, p_events: [], p_cursor_ts: null, p_cursor_id: null, p_rejected: 0, p_error: null,
      });
      if (clear.error) throw new Error(`ingest: ${clear.error.message}`);
    }
  } catch (err) {
    result.error = err.message;
    console.error(`[ueba-sync] ${source} failed:`, err.message);
    // Best-effort: record the failure on the state row without moving the cursor.
    try {
      await client.rpc('ueba_ingest_batch', {
        p_source: source, p_events: [], p_cursor_ts: null, p_cursor_id: null, p_rejected: 0, p_error: err.message,
      });
    } catch (_) { /* nothing more to do */ }
  }
  return result;
}

async function syncAll(options = {}) {
  const results = [];
  for (const source of SOURCES) {
    // Sequential on purpose: bounded load, one source's failure doesn't stop the rest.
    // eslint-disable-next-line no-await-in-loop
    results.push(await syncSource(source, options));
  }
  const inserted = results.reduce((n, r) => n + r.inserted, 0);
  if (inserted > 0) console.log(`[ueba-sync] added ${inserted} normalized event(s)`);
  return results;
}

function startUebaSync() {
  if (process.env.UEBA_SYNC_ENABLED !== 'true') {
    console.log('[ueba-sync] disabled (set UEBA_SYNC_ENABLED=true after applying migration 0044)');
    return null;
  }
  const intervalMs = Math.max(10, Number(process.env.UEBA_SYNC_INTERVAL_SECONDS || 60)) * 1000;
  const backfillDays = Math.max(0, Number(process.env.UEBA_BACKFILL_DAYS || DEFAULTS.backfillDays));
  let running = false;
  const tick = async () => {
    if (running) return; // never overlap runs
    running = true;
    try { await syncAll({ backfillDays }); } finally { running = false; }
  };
  tick();
  const handle = setInterval(tick, intervalMs);
  handle.unref?.();
  return handle;
}

module.exports = { syncSource, syncAll, startUebaSync, DEFAULTS };
