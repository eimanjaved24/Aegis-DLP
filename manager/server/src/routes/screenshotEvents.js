const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { parseScreenshotQuery } = require('../lib/screenshotSecurity');

const router = express.Router();

router.use(requireAuth);

// GET /api/screenshot-events -- screenshot security events (migration 0056),
// newest first. Readable by every dashboard role (super_admin, admin,
// auditor, read_only), like the other event lists. Rows are metadata only.
// Filters: endpoint_id, user_name (case-insensitive, matches DOMAIN\user and
// user), from, to, event_type, detection_source, decision, enforcement_status,
// app_key, correlation_id.
router.get('/screenshot-events', requireRole(null), async (req, res) => {
  const parsed = parseScreenshotQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('screenshot_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.userName) {
    // Escape LIKE wildcards: the filter is an exact (case-insensitive) user,
    // with or without its domain prefix.
    const u = q.userName.replace(/[\\%_]/g, (c) => `\\${c}`);
    query = query.or(`user_name.ilike.${u},user_name.ilike.%\\\\${u}`);
  }
  if (q.from) query = query.gte('occurred_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('occurred_at', new Date(q.to).toISOString());
  if (q.eventType) query = query.eq('event_type', q.eventType);
  if (q.detectionSource) query = query.eq('detection_source', q.detectionSource);
  if (q.decision) query = query.eq('decision', q.decision);
  if (q.enforcementStatus) query = query.eq('enforcement_status', q.enforcementStatus);
  if (q.appKey) query = query.eq('app_key', q.appKey);
  if (q.correlationId) query = query.eq('correlation_id', q.correlationId);
  const { data, error, count } = await query;
  if (error) {
    console.error('[screenshot-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: data || [], total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

module.exports = router;
