const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// 'copy' rows are classified by the database (migration 0027).
const VALID_EVENT_TYPES = new Set(['create', 'delete', 'rename', 'modify', 'move', 'copy']);
const VALID_LOCATION_TYPES = new Set(['desktop', 'downloads', 'documents', 'network_drive', 'usb']);

router.use(requireAuth);

// GET /api/file-events?page=1&pageSize=50&endpoint_id=...&event_type=...&location_type=...&from=...&to=...
// Any authenticated role can read (read_only+, same "requireRole(null)"
// pattern as GET /api/policies) -- this is a visibility feature, not a
// privileged one. No realtime here on purpose (unlike endpoints/policies):
// file event volume can be high, so this is a plain fetch, refreshed on
// demand, not a live subscription.
router.get('/file-events', requireRole(null), async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  const { endpoint_id: endpointId, event_type: eventType, location_type: locationType, from: fromDate, to: toDate } =
    req.query;

  if (endpointId !== undefined && !UUID_RE.test(endpointId)) {
    return res.status(400).json({ error: 'endpoint_id must be a valid id' });
  }
  if (eventType !== undefined && !VALID_EVENT_TYPES.has(eventType)) {
    return res.status(400).json({ error: `event_type must be one of: ${[...VALID_EVENT_TYPES].join(', ')}` });
  }
  if (locationType !== undefined && !VALID_LOCATION_TYPES.has(locationType)) {
    return res.status(400).json({ error: `location_type must be one of: ${[...VALID_LOCATION_TYPES].join(', ')}` });
  }
  if (fromDate !== undefined && Number.isNaN(Date.parse(fromDate))) {
    return res.status(400).json({ error: 'from must be a valid date' });
  }
  if (toDate !== undefined && Number.isNaN(Date.parse(toDate))) {
    return res.status(400).json({ error: 'to must be a valid date' });
  }

  // endpoints(...) embeds the related row via the file_events.endpoint_id
  // FK -- PostgREST resolves this automatically from the foreign key
  // (migration 0007), same idea as the endpoint join the frontend already
  // does client-side for the Policies page, just done here server-side
  // since this route (unlike policies) isn't read directly from Supabase
  // by the frontend.
  let query = supabase
    .from('file_events')
    .select('*, endpoints(hostname, display_name, logged_in_user)', { count: 'exact' })
    // A delete that's the origin half of a correlated move (migration
    // 0028) is represented by the move row itself -- shown once, not twice.
    .is('superseded_by', null)
    .order('occurred_at', { ascending: false })
    .range(from, to);

  if (endpointId) query = query.eq('endpoint_id', endpointId);
  if (eventType) query = query.eq('event_type', eventType);
  if (locationType) query = query.eq('location_type', locationType);
  if (fromDate) query = query.gte('occurred_at', new Date(fromDate).toISOString());
  if (toDate) query = query.lte('occurred_at', new Date(toDate).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[file-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data, page, pageSize, total: count });
});

module.exports = router;
// For tests (test/fileEventsQuery.test.js); the router is still the default export.
module.exports.VALID_EVENT_TYPES = VALID_EVENT_TYPES;
