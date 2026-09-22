const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Same enums migration 0022 constrains pii_scan_events to, and that
// routes/agents.js's validatePiiScanEventItem already validates on write --
// duplicated here (not imported) because these are just the read-side
// filter allow-lists, not the write-side validation this route never does.
const VALID_DETECTION_TYPES = new Set([
  'card_number', 'iban', 'national_id', 'phone', 'passport_number', 'custom_regex', 'custom_keyword',
]);
const VALID_LOCATION_TYPES = new Set(['desktop', 'downloads', 'documents', 'network_drive', 'usb']);
const VALID_BOOL_STRINGS = new Set(['true', 'false']);

// Parses and validates GET /pii-scan-events query params. Returns
// { error } on the first invalid field, or { page, pageSize, filters }
// on success. Pulled out as a standalone, exported function so it can be
// unit-tested without an HTTP layer or a live/mocked Supabase client --
// same reasoning as buildUpdateCheckFilter in routes/agents.js.
function parsePiiScanEventsQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));

  const {
    endpoint_id: endpointId,
    detection_type: detectionType,
    location_type: locationType,
    checksum_valid: checksumValid,
    policy_id: policyId,
    risk_min: riskMinRaw,
    risk_max: riskMaxRaw,
    from: fromDate,
    to: toDate,
  } = query;

  if (endpointId !== undefined && !UUID_RE.test(endpointId)) {
    return { error: 'endpoint_id must be a valid id' };
  }
  if (detectionType !== undefined && !VALID_DETECTION_TYPES.has(detectionType)) {
    return { error: `detection_type must be one of: ${[...VALID_DETECTION_TYPES].join(', ')}` };
  }
  if (locationType !== undefined && !VALID_LOCATION_TYPES.has(locationType)) {
    return { error: `location_type must be one of: ${[...VALID_LOCATION_TYPES].join(', ')}` };
  }
  if (checksumValid !== undefined && !VALID_BOOL_STRINGS.has(checksumValid)) {
    return { error: 'checksum_valid must be "true" or "false"' };
  }
  if (policyId !== undefined && !UUID_RE.test(policyId)) {
    return { error: 'policy_id must be a valid id' };
  }

  let riskMin;
  if (riskMinRaw !== undefined) {
    riskMin = Number(riskMinRaw);
    if (!Number.isInteger(riskMin) || riskMin < 0 || riskMin > 100) {
      return { error: 'risk_min must be an integer between 0 and 100' };
    }
  }
  let riskMax;
  if (riskMaxRaw !== undefined) {
    riskMax = Number(riskMaxRaw);
    if (!Number.isInteger(riskMax) || riskMax < 0 || riskMax > 100) {
      return { error: 'risk_max must be an integer between 0 and 100' };
    }
  }
  if (riskMin !== undefined && riskMax !== undefined && riskMin > riskMax) {
    return { error: 'risk_min must not be greater than risk_max' };
  }

  if (fromDate !== undefined && Number.isNaN(Date.parse(fromDate))) {
    return { error: 'from must be a valid date' };
  }
  if (toDate !== undefined && Number.isNaN(Date.parse(toDate))) {
    return { error: 'to must be a valid date' };
  }

  return {
    page,
    pageSize,
    filters: {
      endpointId,
      detectionType,
      locationType,
      checksumValid: checksumValid === undefined ? undefined : checksumValid === 'true',
      policyId,
      riskMin,
      riskMax,
      fromDate,
      toDate,
    },
  };
}

router.use(requireAuth);

// GET /api/pii-scan-events?page=1&pageSize=50&endpoint_id=...&detection_type=...
//   &location_type=...&checksum_valid=true&policy_id=...&risk_min=...&risk_max=...
//   &from=...&to=...
//
// Console-facing read of the PII / sensitive-data discovery results
// written by POST /api/agents/pii-scan-events (routes/agents.js) --
// same "read_only+ via requireRole(null)" reasoning as GET /api/file-events
// and GET /api/browser-upload-events: visibility, not a privileged action,
// gated the same way (session_meets_role_requirements() at the RLS layer,
// migration 0005/0022). masked_value is the only form of the sensitive
// text this table ever holds (see migration 0022's design notes), so
// nothing extra needs to be redacted on the way out here.
router.get('/pii-scan-events', requireRole(null), async (req, res) => {
  const parsed = parsePiiScanEventsQuery(req.query);
  if (parsed.error) {
    return res.status(400).json({ error: parsed.error });
  }
  const { page, pageSize, filters } = parsed;
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  // endpoints(...) embeds the related row via pii_scan_events.endpoint_id
  // FK (migration 0022), same PostgREST auto-join convention as
  // file-events/browser-upload-events/incidents above.
  let query = supabase
    .from('pii_scan_events')
    .select('*, endpoints(hostname, display_name, logged_in_user)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(from, to);

  if (filters.endpointId) query = query.eq('endpoint_id', filters.endpointId);
  if (filters.detectionType) query = query.eq('detection_type', filters.detectionType);
  if (filters.locationType) query = query.eq('location_type', filters.locationType);
  if (filters.checksumValid !== undefined) query = query.eq('checksum_valid', filters.checksumValid);
  if (filters.policyId) query = query.eq('policy_id', filters.policyId);
  if (filters.riskMin !== undefined) query = query.gte('risk_score', filters.riskMin);
  if (filters.riskMax !== undefined) query = query.lte('risk_score', filters.riskMax);
  if (filters.fromDate) query = query.gte('occurred_at', new Date(filters.fromDate).toISOString());
  if (filters.toDate) query = query.lte('occurred_at', new Date(filters.toDate).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[pii-scan-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data, page, pageSize, total: count });
});

module.exports = { router, parsePiiScanEventsQuery };
