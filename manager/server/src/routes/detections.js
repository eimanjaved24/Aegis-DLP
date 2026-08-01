const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { authenticateAgent } = require('./agents');
const { upsertDetection } = require('../lib/detectionIngest');
const { CONTEXT_SOURCES } = require('../lib/detectionConstants');

const router = express.Router();

// 'sensitive_file' added for clipboard file-copy monitoring (filename/
// extension heuristic hits with no PII content match -- see
// SensitiveFileInspector.cs). Content-based file hits reuse the existing
// PII type names, same detection_type vocabulary either way; only the
// clipboard-specific `context.source` distinguishes where a match came
// from (see 0008_clipboard_detections.sql).
// 'passport_number', 'ip_address', 'cloud_credential' added alongside the
// ML classifier milestone (see PiiDetector.cs / PiiClassifierService.cs
// agent-side, 0010_pii_classifier_detection_types.sql for the matching
// DB constraint).
// 'order_id', 'invoice_number', 'tracking_number', 'discount_code',
// 'gift_card_code' added for the e-commerce-specific detection milestone
// (see PiiDetector.cs's "E-commerce-specific detection types" section,
// 0012_ecommerce_detection_types.sql for the matching DB constraint).
// 'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id',
// 'loyalty_member_id' added in the same milestone's follow-up pass to
// broaden e-commerce coverage further (0013_ecommerce_detection_types_2.sql).
// 'db_connection_string', 'internal_cost_price', 'employee_salary',
// 'bulk_pii_export' added for insider-threat / sensitive-internal-data
// coverage -- the first three are still per-value PiiDetector matches,
// but bulk_pii_export is a synthetic aggregate signal (5+ distinct
// customer-identifying matches in one scan) with its own score_source,
// 'aggregate_heuristic' -- see PiiDetector.cs and
// 0014_insider_threat_signals.sql.
// 'payment_gateway_secret_key', 'admin_credential_pair',
// 'vendor_payout_account', 'refund_override_code' added in the
// insider-threat follow-up batch (see PiiDetector.cs and
// 0015_insider_threat_signals_2.sql) -- all four are regular per-value
// PiiDetector matches, same as the first three insider-threat types.
// 'phishing_url' added when the phishing-service (ml-models/phishing,
// wrapped by phishing-service/app.py) came online -- see
// routes/phishingUrls.js. Unlike every type above, this one is scored
// server-side (the manager backend calls the Python classifier), not by
// the agent -- the agent just forwards a candidate URL it saw on-screen
// or on the clipboard. masked_value holds the URL itself, unmasked --
// a URL isn't sensitive data to hide the way a card number is; the
// whole point is showing the analyst exactly what to investigate/block.
// See 0017_phishing_url_detection_type.sql.
// 'phishing_url' is deliberately NOT in this list. This route trusts the
// agent's own client-side scoring (see the route comment above), but
// phishing_url must only ever be created via the server-side ML path in
// routes/phishingUrls.js (which hardcodes detection_type: 'phishing_url'
// directly in its own upsertDetection call and doesn't consult this array
// at all). Including it here would let an agent submit a self-scored
// phishing_url with a made-up confidence/risk_score, bypassing the
// phishing-service classifier entirely -- see 0017_phishing_url_detection_type.sql
// for the DB-level type, which still allows the value; this array is the
// one place that must keep it out.
//
// 'phishing_email' is excluded for the identical reason -- it must only
// ever be created via routes/phishingEmails.js's server-side ML path.
// Needs its own DB-level type migration alongside 0017's, since the DB
// CHECK constraint (or equivalent) presumably doesn't know about
// 'phishing_email' yet either -- coordinate with whoever owns the
// EmailDLP module before this ships, since they may already be adding
// their own detection type(s) in the same migration.
const DETECTION_TYPES = [
  'card_number', 'iban', 'national_id', 'email', 'phone', 'sensitive_file',
  'passport_number', 'ip_address', 'cloud_credential',
  'order_id', 'invoice_number', 'tracking_number', 'discount_code', 'gift_card_code',
  'product_barcode', 'sku', 'rma_number', 'wallet_transaction_id', 'loyalty_member_id',
  'db_connection_string', 'internal_cost_price', 'employee_salary', 'bulk_pii_export',
  'payment_gateway_secret_key', 'admin_credential_pair', 'vendor_payout_account', 'refund_override_code',
];
const STATUSES = ['open', 'acknowledged', 'resolved', 'false_positive'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// POST /api/agents/detections
// Requires "Authorization: Bearer <token>", same as heartbeat/policy --
// reuses agents.js's authenticateAgent rather than duplicating the token
// lookup. The agent has already masked the value and computed a risk
// score client-side (see PiiDetector.cs); this route trusts that and just
// persists it, the same way policy/ack trusts the agent's own enforcement
// result rather than re-deriving it server-side.
router.post('/agents/detections', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const {
    detection_type: detectionType,
    masked_value: maskedValue,
    confidence,
    risk_score: riskScore,
    context,
    score_source: scoreSource,
    ml_probability: mlProbability,
    has_checksum: hasChecksum,
    checksum_valid: checksumValid,
    positive_keyword_hits: positiveKeywordHits,
    negative_keyword_hits: negativeKeywordHits,
  } = req.body || {};

  if (!DETECTION_TYPES.includes(detectionType)) {
    return res.status(400).json({ error: `detection_type must be one of: ${DETECTION_TYPES.join(', ')}` });
  }
  if (!maskedValue || typeof maskedValue !== 'string') {
    return res.status(400).json({ error: 'masked_value is required' });
  }
  if (typeof confidence !== 'number' || confidence < 0 || confidence > 1) {
    return res.status(400).json({ error: 'confidence must be a number between 0 and 1' });
  }
  if (!Number.isInteger(riskScore) || riskScore < 0 || riskScore > 100) {
    return res.status(400).json({ error: 'risk_score must be an integer between 0 and 100' });
  }
  // context is optional (screen detections predate it and still don't
  // send one) -- only validated when present, same "additive, not
  // required" shape as the agent-side DetectionContext record.
  if (context !== undefined && context !== null) {
    if (typeof context !== 'object' || Array.isArray(context)) {
      return res.status(400).json({ error: 'context must be an object' });
    }
    if (!CONTEXT_SOURCES.includes(context.source)) {
      return res.status(400).json({ error: `context.source must be one of: ${CONTEXT_SOURCES.join(', ')}` });
    }
  }
  // Explainability fields -- all optional/nullable (see
  // 0011_detection_explainability.sql): older agent builds and the
  // clipboard paste-correlation events don't send these, and that's a
  // valid "no explainability data for this row" state, not an error.
  // 'aggregate_heuristic' added alongside bulk_pii_export -- a synthetic
  // match built from a count across the whole scan, not the ML
  // classifier or the per-value fallback (see 0014_insider_threat_signals.sql).
  if (scoreSource !== undefined && scoreSource !== null
      && !['ml', 'heuristic_fallback', 'aggregate_heuristic'].includes(scoreSource)) {
    return res.status(400).json({ error: "score_source must be 'ml', 'heuristic_fallback', or 'aggregate_heuristic'" });
  }
  if (
    mlProbability !== undefined &&
    mlProbability !== null &&
    (typeof mlProbability !== 'number' || mlProbability < 0 || mlProbability > 1)
  ) {
    return res.status(400).json({ error: 'ml_probability must be a number between 0 and 1' });
  }

  // Deduplication -- see lib/detectionIngest.js and
  // 0016_detection_deduplication.sql for the full reasoning (the same
  // value re-appearing on every OCR pass would otherwise insert a
  // brand-new row every scan cycle).
  const { detectionId, deduplicated, error } = await upsertDetection({
    endpointId: endpoint.id,
    detectionType,
    maskedValue,
    confidence,
    riskScore,
    context,
    scoreSource,
    mlProbability,
    hasChecksum,
    checksumValid,
    positiveKeywordHits,
    negativeKeywordHits,
  });

  if (error) {
    console.error('[detections] upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true, detection_id: detectionId, deduplicated });
});

// GET /api/detections
// Console-facing read, same gating pattern as GET /api/policies (any
// authenticated role can read -- the frontend normally reads Supabase
// directly with realtime instead, this exists for parity/debugging).
router.get('/detections', requireAuth, requireRole(null), async (req, res) => {
  const { data, error } = await supabase
    .from('detections')
    .select('*')
    .order('detected_at', { ascending: false })
    .limit(200);

  if (error) {
    console.error('[detections] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json(data);
});

// PATCH /api/detections/:id
// Lets an analyst triage an alert (acknowledge/resolve/mark false
// positive) from the console. admin/super_admin only, same tier as
// policy writes -- an auditor/read_only account can see alerts but not
// change their status.
router.patch('/detections/:id', requireAuth, requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid detection id' });
  }

  const { status } = req.body || {};
  if (!STATUSES.includes(status)) {
    return res.status(400).json({ error: `status must be one of: ${STATUSES.join(', ')}` });
  }

  const { error } = await supabase.from('detections').update({ status }).eq('id', id);

  if (error) {
    console.error('[detections] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true });
});

module.exports = router;