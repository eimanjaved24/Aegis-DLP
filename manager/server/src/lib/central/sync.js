// Central engine, Phase 2: existing source tables -> canonical events.
//
// Pull-based and bounded, like lib/ueba/sync.js. The ingest routes are not
// touched: the stored source row is the queue, and ingestSourceRows() is the
// single way into the pipeline.
//
//   * No loss: the cursor moves only after a batch is stored or ledgered. A
//     database outage records the error and the same rows are read next run.
//   * Late commits: every run re-reads a short overlap; every SWEEP_EVERY-th
//     run re-reads 24 hours. Stored rows are filtered out in SQL.
//   * Poison rows: if the database refuses a batch for its data, the rows are
//     retried one by one and only the bad ones go to the rejection ledger.
//   * Opt-in: CENTRAL_SYNC_ENABLED=true, after migrations 0075 and 0076.

const { SOURCE_TABLES, MAX_BATCH } = require('./constants');
const { ingestSourceRows, CanonicalPersistError } = require('./canonicalEventService');
const { enrichPending } = require('./enrichment');
const { classifyPending } = require('./classification');
const { correlatePending } = require('./correlation');
const { decideIncidents } = require('./incidentDecision');
const { linkUebaEvents } = require('./uebaLink');

const DEFAULTS = Object.freeze({
  batchSize: MAX_BATCH,
  maxBatches: 20,
  overlapMs: 2 * 60 * 1000,
  sweepOverlapMs: 24 * 60 * 60 * 1000,
  backfillDays: 30,
});
const SWEEP_EVERY = 60;

async function call(client, fn, args) {
  const { data, error } = await client.rpc(fn, args);
  if (error) throw new CanonicalPersistError(`${fn} failed: ${error.message}`, error);
  return data;
}

// Postgres class 22 (bad data) and 23 (constraint): retrying cannot help.
const isDataError = (err) => /^(22|23)/.test(err?.cause?.code || '');

async function ingestBatch(source, rows, o) {
  const opts = { client: o.client, now: o.now, logger: o.logger };
  try {
    const r = await ingestSourceRows(source, rows, opts);
    return { inserted: r.inserted, rejected: r.rejected.length };
  } catch (err) {
    if (!isDataError(err)) throw err;
  }
  const total = { inserted: 0, rejected: 0 };
  for (const row of rows) {
    try {
      const r = await ingestSourceRows(source, [row], opts);
      total.inserted += r.inserted;
      total.rejected += r.rejected.length;
    } catch (err) {
      if (!isDataError(err)) throw err;
      await call(o.client, 'canonical_record_rejections', {
        p_rejections: [{ source_table: source, source_row_id: row.id, reason: `db_rejected:${err.cause.code.toLowerCase()}` }],
      });
      total.rejected += 1;
    }
  }
  return total;
}

// Syncs one source. Never throws: { source, read, inserted, rejected, error? }.
async function syncSource(source, options = {}) {
  const o = { ...DEFAULTS, logger: console, ...options };
  const result = { source, read: 0, inserted: 0, rejected: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    o.client = o.client || require('../supabaseClient').supabase;
    const now = o.now || new Date();
    const cur = await call(o.client, 'canonical_sync_cursor', { p_source: source });
    const state = Array.isArray(cur) ? cur[0] : cur;
    let afterTs = state?.cursor_ts
      ? new Date(new Date(state.cursor_ts).getTime() - (o.sweep ? o.sweepOverlapMs : o.overlapMs)).toISOString()
      : new Date(now.getTime() - o.backfillDays * 86400000).toISOString();
    let afterId = null;

    for (let i = 0; i < o.maxBatches; i += 1) {
      const batch = await call(o.client, 'canonical_source_batch', {
        p_source: source, p_after_ts: afterTs, p_after_id: afterId, p_limit: o.batchSize,
      });
      if (!Array.isArray(batch) || batch.length === 0) break;
      const done = await ingestBatch(source, batch.map((b) => b.row), o);
      const last = batch[batch.length - 1];
      await call(o.client, 'canonical_sync_advance', {
        p_source: source, p_cursor_ts: last.ts, p_cursor_id: last.id,
        p_read: batch.length, p_inserted: done.inserted, p_rejected: done.rejected, p_error: null,
      });
      result.read += batch.length;
      result.inserted += done.inserted;
      result.rejected += done.rejected;
      afterTs = last.ts;
      afterId = last.id;
      if (batch.length < o.batchSize) break;
    }
    // An idle run is a success too: it clears an earlier error.
    if (result.read === 0) {
      await call(o.client, 'canonical_sync_advance', { p_source: source, p_cursor_ts: null, p_cursor_id: null });
    }
  } catch (err) {
    result.error = err.message;
    o.logger.error(`[central-sync] ${source} failed: ${err.message}`);
    try {
      await o.client.rpc('canonical_sync_advance', { p_source: source, p_cursor_ts: null, p_cursor_id: null, p_error: err.message });
    } catch (_) { /* the database is unreachable; the next run retries */ }
  }
  return result;
}

async function syncAll(options = {}) {
  const results = [];
  for (const source of Object.keys(SOURCE_TABLES)) {
    // Sequential on purpose: bounded load; one source's failure does not stop the rest.
    // eslint-disable-next-line no-await-in-loop
    results.push(await syncSource(source, options));
  }
  return results;
}

function startCentralSync() {
  if (process.env.CENTRAL_SYNC_ENABLED !== 'true') {
    console.log('[central-sync] disabled (set CENTRAL_SYNC_ENABLED=true after applying migrations 0075 and 0076)');
    return null;
  }
  const intervalMs = Math.max(10, Number(process.env.CENTRAL_SYNC_INTERVAL_SECONDS) || 30) * 1000;
  const configured = Number(process.env.CENTRAL_SYNC_BACKFILL_DAYS ?? DEFAULTS.backfillDays);
  const backfillDays = Number.isFinite(configured) && configured >= 0 ? configured : DEFAULTS.backfillDays;
  let running = false;
  let runs = 0;
  const tick = async () => {
    if (running) return; // never overlap runs
    running = true;
    try {
      const results = await syncAll({ backfillDays, sweep: runs % SWEEP_EVERY === 0 });
      runs += 1;
      const inserted = results.reduce((n, r) => n + r.inserted, 0);
      if (inserted > 0) console.log(`[central-sync] stored ${inserted} canonical event(s)`);
      if (process.env.CENTRAL_ENRICHMENT_ENABLED === 'true') {
        const { enriched } = await enrichPending();
        if (enriched > 0) console.log(`[central-enrich] enriched ${enriched} event(s)`);
      }
      if (process.env.CENTRAL_CLASSIFICATION_ENABLED === 'true') {
        const { classified } = await classifyPending({ requireEnrichment: process.env.CENTRAL_ENRICHMENT_ENABLED === 'true' });
        if (classified > 0) console.log(`[central-classify] classified ${classified} event(s)`);
      }
      if (process.env.CENTRAL_CORRELATION_ENABLED === 'true') {
        const { created, updated } = await correlatePending();
        if (created + updated > 0) console.log(`[central-correlate] ${created} group(s) created, ${updated} updated`);
      }
      if (process.env.CENTRAL_UEBA_LINK_ENABLED === 'true') {
        const { linked } = await linkUebaEvents();
        if (linked > 0) console.log(`[central-ueba-link] linked ${linked} event(s)`);
      }
      if (process.env.CENTRAL_INCIDENTS_ENABLED === 'true') {
        const d = await decideIncidents();
        if (d.created + d.escalated + d.reopened > 0) console.log(`[central-incidents] ${d.created} created, ${d.attached} attached, ${d.escalated} escalated, ${d.reopened} reopened, ${d.notified} notified`);
      }
    } finally {
      running = false;
    }
  };
  tick();
  const handle = setInterval(tick, intervalMs);
  handle.unref?.();
  return handle;
}

module.exports = { syncSource, syncAll, startCentralSync, DEFAULTS };
