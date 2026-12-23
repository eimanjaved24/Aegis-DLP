// Central engine, Phase 3: context snapshots for stored canonical events.
// The work is one set-based SQL statement (migration 0071); this only drives it.
// Opt-in: CENTRAL_ENRICHMENT_ENABLED=true.

// Never throws: { enriched, error? }.
async function enrichPending({ client, batchSize = 1000, maxBatches = 10, settleSeconds = 60, logger = console } = {}) {
  const result = { enriched: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    const db = client || require('../supabaseClient').supabase;
    for (let i = 0; i < maxBatches; i += 1) {
      const { data, error } = await db.rpc('canonical_enrich_batch', { p_limit: batchSize, p_settle_seconds: settleSeconds });
      if (error) throw new Error(error.message);
      const n = Number(data) || 0;
      result.enriched += n;
      if (n < batchSize) break;
    }
  } catch (err) {
    result.error = err.message;
    logger.error(`[central-enrich] failed: ${err.message}`);
  }
  return result;
}

module.exports = { enrichPending };
