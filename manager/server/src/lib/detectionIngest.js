const { supabase } = require('./supabaseClient');

// Extracted out of routes/detections.js's POST handler so the phishing
// route (routes/phishingUrls.js) can produce alerts through the exact
// same dedup/occurrence-tracking path instead of re-implementing it --
// see 0016_detection_deduplication.sql for why this exists at all (the
// same value re-appearing on every OCR pass would otherwise insert a
// brand-new row every scan cycle). Both callers are trusted server-side
// code paths (detections.js trusts the agent's own PII scoring, phishing
// scoring happens in this same call chain via the phishing-service), so
// this does no input validation of its own -- each route validates
// its own request body first and only calls this with already-valid
// values.
const DEDUP_WINDOW_MS = 24 * 60 * 60 * 1000; // 24h

async function upsertDetection({
  endpointId,
  detectionType,
  maskedValue,
  confidence,
  riskScore,
  context = null,
  scoreSource = null,
  mlProbability = null,
  hasChecksum = null,
  checksumValid = null,
  positiveKeywordHits = null,
  negativeKeywordHits = null,
}) {
  const dedupCutoff = new Date(Date.now() - DEDUP_WINDOW_MS).toISOString();

  const { data: existing, error: lookupError } = await supabase
    .from('detections')
    .select('id, occurrence_count, risk_score')
    .eq('endpoint_id', endpointId)
    .eq('detection_type', detectionType)
    .eq('masked_value', maskedValue)
    .eq('status', 'open')
    .gte('last_seen_at', dedupCutoff)
    .order('last_seen_at', { ascending: false })
    .limit(1)
    .maybeSingle();

  if (lookupError) {
    // Best-effort optimization -- don't fail the whole ingest over a
    // dedup lookup hiccup, just fall through and insert as a new row.
    console.error('[detectionIngest] dedup lookup failed:', lookupError.message);
  }

  if (existing) {
    const { error: mergeError } = await supabase
      .from('detections')
      .update({
        occurrence_count: (existing.occurrence_count || 1) + 1,
        last_seen_at: new Date().toISOString(),
        // Keep the highest risk score seen across occurrences rather
        // than overwriting with whatever this particular scan/scoring
        // pass produced.
        risk_score: Math.max(existing.risk_score, riskScore),
      })
      .eq('id', existing.id);

    if (mergeError) {
      return { error: mergeError };
    }
    return { detectionId: existing.id, deduplicated: true };
  }

  const { data, error } = await supabase
    .from('detections')
    .insert({
      endpoint_id: endpointId,
      detection_type: detectionType,
      masked_value: maskedValue,
      confidence,
      risk_score: riskScore,
      context: context ?? null,
      score_source: scoreSource ?? null,
      ml_probability: mlProbability ?? null,
      has_checksum: hasChecksum ?? null,
      checksum_valid: checksumValid ?? null,
      positive_keyword_hits: positiveKeywordHits ?? null,
      negative_keyword_hits: negativeKeywordHits ?? null,
      occurrence_count: 1,
      last_seen_at: new Date().toISOString(),
    })
    .select('id')
    .single();

  if (error) {
    return { error };
  }
  return { detectionId: data.id, deduplicated: false };
}

module.exports = { upsertDetection };
