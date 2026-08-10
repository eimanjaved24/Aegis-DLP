const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_CONFIDENCE_LEVELS = new Set(['low', 'medium', 'high']);

router.use(requireAuth);

// GET /api/browser-upload-events?page=1&pageSize=50&endpoint_id=...&confidence=...&from=...&to=...
// Same shape and same "read_only+ via requireRole(null)" reasoning as
// GET /api/file-events -- this is a visibility feature, not a privileged
// one, and this is HEURISTIC detection data (see root README's
// "8. Browser upload detection" section): the frontend is expected to
// label it as such, this route doesn't upgrade it to anything more certain
// on the way out. No realtime here either, same reasoning as file-events.
router.get('/browser-upload-events', requireRole(null), async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  const { endpoint_id: endpointId, confidence, from: fromDate, to: toDate } = req.query;

  if (endpointId !== undefined && !UUID_RE.test(endpointId)) {
    return res.status(400).json({ error: 'endpoint_id must be a valid id' });
  }
  if (confidence !== undefined && !VALID_CONFIDENCE_LEVELS.has(confidence)) {
    return res.status(400).json({ error: `confidence must be one of: ${[...VALID_CONFIDENCE_LEVELS].join(', ')}` });
  }
  if (fromDate !== undefined && Number.isNaN(Date.parse(fromDate))) {
    return res.status(400).json({ error: 'from must be a valid date' });
  }
  if (toDate !== undefined && Number.isNaN(Date.parse(toDate))) {
    return res.status(400).json({ error: 'to must be a valid date' });
  }

  // endpoints(...) embeds the related row via the browser_upload_events.
  // endpoint_id FK (migration 0009), same PostgREST auto-join idea as
  // file-events above.
  let query = supabase
    .from('browser_upload_events')
    .select('*, endpoints(hostname, display_name, logged_in_user)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(from, to);

  if (endpointId) query = query.eq('endpoint_id', endpointId);
  if (confidence) query = query.eq('confidence', confidence);
  if (fromDate) query = query.gte('occurred_at', new Date(fromDate).toISOString());
  if (toDate) query = query.lte('occurred_at', new Date(toDate).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[browser-upload-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data, page, pageSize, total: count });
});

module.exports = router;
