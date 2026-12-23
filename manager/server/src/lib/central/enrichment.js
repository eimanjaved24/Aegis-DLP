// Central engine, Phase 3: context snapshots for stored canonical events.
// The work is one set-based SQL statement (migration 0077); this only drives it.
// Opt-in: CENTRAL_ENRICHMENT_ENABLED=true.

const { drain } = require('./drain');

// Never throws: { enriched, error? }.
async function enrichPending({ client, batchSize = 1000, maxBatches = 20, settleSeconds = 60, logger = console } = {}) {
  const result = { enriched: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    const db = client || require('../supabaseClient').supabase;
    await drain((batch) => db.rpc('canonical_enrich_batch', { p_limit: batch, p_settle_seconds: settleSeconds }), {
      batchSize, maxBatches, onProgress: (n) => { result.enriched += n; },
    });
  } catch (err) {
    result.error = err.message;
    logger.error(`[central-enrich] failed: ${err.message}`);
  }
  return result;
}

module.exports = { enrichPending };
