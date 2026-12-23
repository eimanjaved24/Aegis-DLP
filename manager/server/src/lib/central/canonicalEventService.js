// Central Security Event Processing Engine, Phase 1: persistence + deduplication.
//
//   source rows --normalizeBatch--> canonical events --validate--> canonical_ingest_batch()
//
// Deduplication is the database's: one canonical row per
// (source_table, source_row_id), so re-ingesting a row (a retry, an
// overlapping read, a restart) is a counted no-op and never a second event.
//
// No silent loss:
//   * a row that cannot be normalised or fails validation is recorded in
//     canonical_event_rejections (reason only) AND returned to the caller;
//   * a database failure THROWS CanonicalPersistError: nothing is swallowed,
//     the caller keeps the rows and retries (ingest is idempotent);
//   * a row with no usable id cannot be recorded (there is nothing to key
//     it on): it is counted in `unidentified` and logged.
//
// Phase 1 does not call this from the ingestion routes (Phase 2 wires it);
// it is exercised by tests and by anything that holds source rows.

const { MAX_BATCH } = require('./constants');
const { normalizeBatch } = require('./normalizers');
const { validateCanonicalEvent, rejectionReason } = require('./validation');

class CanonicalPersistError extends Error {
  constructor(message, cause) {
    super(message);
    this.name = 'CanonicalPersistError';
    this.cause = cause;
  }
}

// In-process counters (observability). Reset with resetMetrics().
const metrics = {
  received: 0, normalized: 0, rejected: 0, unidentified: 0, inserted: 0, duplicates: 0, persist_failures: 0,
  batches: 0, last_batch_ms: 0,
};
function getMetrics() { return { ...metrics }; }
function resetMetrics() { for (const k of Object.keys(metrics)) metrics[k] = 0; }

async function rpc(client, fn, args) {
  const { data, error } = await client.rpc(fn, args);
  if (error) {
    metrics.persist_failures += 1;
    throw new CanonicalPersistError(`${fn} failed: ${error.message}`, error);
  }
  return data;
}

// Normalises, validates and stores a list of rows from ONE source table.
// opts: { client?, now?, logger? }  -> {
//   received, normalized, rejected: [{ sourceRowId, reason }], unidentified, inserted, duplicates }
async function ingestSourceRows(sourceTable, rows, opts = {}) {
  // Loaded lazily: requiring the default client throws without Supabase env vars.
  const client = opts.client || require('../supabaseClient').supabase;
  const logger = opts.logger || console;
  const started = Date.now();
  const list = Array.isArray(rows) ? rows : [];
  const result = { received: list.length, normalized: 0, rejected: [], unidentified: 0, inserted: 0, duplicates: 0 };

  for (let i = 0; i < list.length || (i === 0 && list.length === 0); i += MAX_BATCH) {
    const chunk = list.slice(i, i + MAX_BATCH);
    const { events, rejected } = normalizeBatch(sourceTable, chunk, { now: opts.now });

    const valid = [];
    for (const ev of events) {
      const v = validateCanonicalEvent(ev, { now: opts.now });
      if (v.ok) valid.push(ev);
      else rejected.push({ sourceTable, sourceRowId: ev.source_row_id, reason: rejectionReason(v) });
    }

    // Record rejections first: if the insert below throws, the ledger still
    // has them, and a retry re-records them (attempts is incremented).
    const identified = rejected.filter((r) => r.sourceRowId);
    result.unidentified += rejected.length - identified.length;
    if (identified.length) {
      await rpc(client, 'canonical_record_rejections', {
        p_rejections: identified.map((r) => ({ source_table: sourceTable, source_row_id: r.sourceRowId, reason: r.reason })),
      });
    }
    for (const r of rejected) {
      logger.warn(JSON.stringify({ msg: 'canonical_event_rejected', source_table: sourceTable, source_row_id: r.sourceRowId, reason: r.reason }));
    }

    if (valid.length) {
      const out = await rpc(client, 'canonical_ingest_batch', { p_events: valid });
      result.inserted += Number(out && out.inserted) || 0;
      result.duplicates += Number(out && out.duplicates) || 0;
    }
    result.normalized += valid.length;
    result.rejected.push(...identified.map((r) => ({ sourceRowId: r.sourceRowId, reason: r.reason })));
    if (list.length === 0) break;
  }

  metrics.batches += 1;
  metrics.received += result.received;
  metrics.normalized += result.normalized;
  metrics.rejected += result.rejected.length;
  metrics.unidentified += result.unidentified;
  metrics.inserted += result.inserted;
  metrics.duplicates += result.duplicates;
  metrics.last_batch_ms = Date.now() - started;
  return result;
}

module.exports = { ingestSourceRows, CanonicalPersistError, getMetrics, resetMetrics };
