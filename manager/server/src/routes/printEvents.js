const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { PRINT_OUTCOMES, PRINT_VERDICTS, PRINT_DESTINATIONS } = require('../lib/printSecurity');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.use(requireAuth);

// Validates the list query. Returns { error } or { value }.
function parsePrintEventQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));
  const { endpoint_id: endpointId, outcome, verdict, destination_type: destinationType, from, to } = query;
  if (endpointId !== undefined && endpointId !== '' && !UUID_RE.test(endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (outcome !== undefined && outcome !== '' && !PRINT_OUTCOMES.includes(outcome)) {
    return { error: `outcome must be one of: ${PRINT_OUTCOMES.join(', ')}` };
  }
  if (verdict !== undefined && verdict !== '' && !PRINT_VERDICTS.includes(verdict)) {
    return { error: `verdict must be one of: ${PRINT_VERDICTS.join(', ')}` };
  }
  if (destinationType !== undefined && destinationType !== '' && !PRINT_DESTINATIONS.includes(destinationType)) {
    return { error: `destination_type must be one of: ${PRINT_DESTINATIONS.join(', ')}` };
  }
  if (from !== undefined && from !== '' && Number.isNaN(Date.parse(from))) return { error: 'from must be a valid date' };
  if (to !== undefined && to !== '' && Number.isNaN(Date.parse(to))) return { error: 'to must be a valid date' };
  return {
    value: {
      page, pageSize, endpointId: endpointId || null, outcome: outcome || null, verdict: verdict || null,
      destinationType: destinationType || null, from: from || null, to: to || null,
    },
  };
}

// GET /api/print-events?page=1&pageSize=50&endpoint_id=&outcome=&verdict=&destination_type=&from=&to=
// Print jobs the agents logged (migration 0012 + 0038): printer/destination,
// user, document metadata, inspection status, masked findings, risk, policy
// decision and enforcement result. Read-only, any authenticated role (same
// visibility as file / browser activity). Never contains document text --
// findings are masked values only.
router.get('/print-events', requireRole(null), async (req, res) => {
  const parsed = parsePrintEventQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;

  let query = supabase
    .from('print_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.outcome) query = query.eq('outcome', q.outcome);
  if (q.verdict) query = query.eq('verdict', q.verdict);
  if (q.destinationType) query = query.eq('destination_type', q.destinationType);
  if (q.from) query = query.gte('occurred_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('occurred_at', new Date(q.to).toISOString());

  const { data, error, count } = await query;
  if (error) {
    console.error('[print-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data, page: q.page, pageSize: q.pageSize, total: count });
});

module.exports = router;
module.exports.parsePrintEventQuery = parsePrintEventQuery;
