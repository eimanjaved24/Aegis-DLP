const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { BU_DECISIONS, BU_CLASSIFICATIONS, BU_RISK_BANDS, redactBrowserUploadRows } = require('../lib/browserUploadSecurity');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_CONFIDENCE_LEVELS = new Set(['low', 'medium', 'high']);

// Enforcement outcome groups for the console (Phase 2, migration 0042).
// not_covered: file selections seen only by the agent's file-dialog watcher
// (schema 1 / 2) -- no browser extension enforced anything for them.
const OUTCOME_FILTERS = {
  blocked: (q) => q.in('enforcement_status', ['blocked', 'warned_cancelled', 'fallback_blocked']),
  allowed: (q) => q.in('enforcement_status', ['allowed', 'monitor_only', 'not_enforced']),
  warned: (q) => q.in('enforcement_status', ['warned_notified', 'warned_proceeded', 'warned_cancelled']),
  timeout: (q) => q.eq('decision_source', 'fallback'),
  failed: (q) => q.in('enforcement_status', ['enforcement_failed', 'outcome_unverified', 'outcome_not_reported']),
  not_covered: (q) => q.or('schema_version.is.null,schema_version.eq.2'),
};

router.use(requireAuth);

function parseBrowserUploadQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const v = {
    page, pageSize,
    endpointId: pick('endpoint_id'), confidence: pick('confidence'), decision: pick('policy_decision'),
    classification: pick('classification'), band: pick('risk_band'), alert: pick('alert'), from: pick('from'), to: pick('to'),
    outcome: pick('outcome'),
  };
  if (v.outcome && !OUTCOME_FILTERS[v.outcome]) return { error: `outcome must be one of: ${Object.keys(OUTCOME_FILTERS).join(', ')}` };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (v.confidence && !VALID_CONFIDENCE_LEVELS.has(v.confidence)) return { error: `confidence must be one of: ${[...VALID_CONFIDENCE_LEVELS].join(', ')}` };
  if (v.decision && !BU_DECISIONS.includes(v.decision)) return { error: `policy_decision must be one of: ${BU_DECISIONS.join(', ')}` };
  if (v.classification && !BU_CLASSIFICATIONS.includes(v.classification)) return { error: `classification must be one of: ${BU_CLASSIFICATIONS.join(', ')}` };
  if (v.band && !BU_RISK_BANDS.includes(v.band)) return { error: `risk_band must be one of: ${BU_RISK_BANDS.join(', ')}` };
  if (v.alert && !['true', 'false'].includes(v.alert)) return { error: 'alert must be true or false' };
  if (v.from && Number.isNaN(Date.parse(v.from))) return { error: 'from must be a valid date' };
  if (v.to && Number.isNaN(Date.parse(v.to))) return { error: 'to must be a valid date' };
  return { value: v };
}

// GET /api/browser-upload-events?page=1&pageSize=50&endpoint_id=&confidence=&policy_decision=&classification=&risk_band=&alert=&from=&to=
// Readable by every console role (requireRole(null)), like file events. Each
// row is an observed file SELECTION in a browser upload dialog -- never a
// confirmed upload -- and Phase 1 rows record the policy decision next to
// what was actually done (monitor / warn; nothing is ever blocked). The full
// SHA-256, path hash and file path go to admins only (redactBrowserUploadRows).
router.get('/browser-upload-events', requireRole(null), async (req, res) => {
  const parsed = parseBrowserUploadQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;

  let query = supabase
    .from('browser_upload_events')
    .select('*, endpoints(hostname, display_name, logged_in_user)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);

  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.confidence) query = query.eq('confidence', q.confidence);
  if (q.decision) query = query.eq('policy_decision', q.decision);
  if (q.classification) query = query.eq('classification', q.classification);
  if (q.band) query = query.eq('risk_band', q.band);
  if (q.alert) query = query.eq('alert', q.alert === 'true');
  if (q.outcome) query = OUTCOME_FILTERS[q.outcome](query);
  if (q.from) query = query.gte('occurred_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('occurred_at', new Date(q.to).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[browser-upload-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data: redactBrowserUploadRows(data || [], req.user.role), page: q.page, pageSize: q.pageSize, total: count });
});

// GET /api/browser-extension-status -- extension / native host health per
// endpoint and browser (migration 0042). A browser counts as covered only
// while it is reported connected; the console shows stale reports as
// unavailable.
router.get('/browser-extension-status', requireRole(null), async (req, res) => {
  const { data, error } = await supabase
    .from('browser_extension_status')
    .select('*, endpoints(hostname, display_name)')
    .order('last_seen_at', { ascending: false })
    .limit(500);
  if (error) {
    console.error('[browser-extension-status] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: data || [] });
});

module.exports = router;
module.exports.parseBrowserUploadQuery = parseBrowserUploadQuery;
