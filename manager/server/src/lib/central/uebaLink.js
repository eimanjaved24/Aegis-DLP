// Central engine, Phase 7: links canonical events to the UEBA events built from
// the same source rows, so UEBA and the SOC can see each other's references.
//
// This is CONTEXT only. Nothing here writes to a ueba_* table, adds to a risk
// score, or changes UEBA behaviour. UEBA still counts each source event once,
// through its own pipeline; the 1:1 link means the central copy of that event can
// never be counted as a second one. See docs/CENTRAL_UEBA_INTEGRATION.md.
//
// Opt-in: CENTRAL_UEBA_LINK_ENABLED=true (migration 0080; needs the UEBA
// migrations and the UEBA event sync to be on).

// Never throws: { linked, error? }.
async function linkUebaEvents({ client, batchSize = 5000, maxBatches = 5, sinceDays = 30, logger = console } = {}) {
  const result = { linked: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    const db = client || require('../supabaseClient').supabase;
    for (let i = 0; i < maxBatches; i += 1) {
      const { data, error } = await db.rpc('canonical_ueba_link_pending', { p_limit: batchSize, p_since_days: sinceDays });
      if (error) throw new Error(error.message);
      const n = Number(data) || 0;
      result.linked += n;
      if (n < batchSize) break;
    }
  } catch (err) {
    result.error = err.message;
    logger.error(`[central-ueba-link] failed: ${err.message}`);
  }
  return result;
}

module.exports = { linkUebaEvents };
