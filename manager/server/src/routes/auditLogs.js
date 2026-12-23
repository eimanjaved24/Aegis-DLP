const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

// Mirrors audit_logs.action's check constraint (migration 0015) so a
// bad filter value gets a 400 instead of a confusing empty result.
const VALID_ACTIONS = new Set([
  'endpoint.rename',
  'endpoint.context_update',
  'endpoint.remove',
  'group.create',
  'group.rename',
  'group.remove',
  'policy.create',
  'policy.update',
  'policy.delete',
  'user.role_change',
  'enrollment_code.generate',
  'incident.update',
  'alert.acknowledge',
]);

router.use(requireAuth);

// GET /api/audit-logs?page=1&pageSize=50&actor=...&action=...&from=...&to=...
// Admin/auditor/super_admin only -- the same role gate as the login
// history page (migration 0005's read policy already restricts the table
// itself; this route's requireRole is the API-layer double-check, same
// pattern as every other read in this repo). Paginated newest-first, like
// login-history/incidents. Filters: `actor` is a case-insensitive partial
// match on the denormalized actor_email; `action` is exact (validated
// against the check constraint above); `from`/`to` bound created_at.
// old_value/new_value are returned as stored (jsonb) so the frontend can
// render the old/new diff view.
router.get('/audit-logs', requireRole(['admin', 'auditor', 'super_admin']), async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  const { actor, action, from: fromDate, to: toDate } = req.query;

  if (action !== undefined && !VALID_ACTIONS.has(action)) {
    return res.status(400).json({ error: `action must be one of: ${[...VALID_ACTIONS].join(', ')}` });
  }
  if (fromDate !== undefined && Number.isNaN(Date.parse(fromDate))) {
    return res.status(400).json({ error: 'from must be a valid date' });
  }
  if (toDate !== undefined && Number.isNaN(Date.parse(toDate))) {
    return res.status(400).json({ error: 'to must be a valid date' });
  }

  let query = supabase
    .from('audit_logs')
    .select('*', { count: 'exact' })
    .order('created_at', { ascending: false })
    .range(from, to);

  if (actor !== undefined && actor.trim()) {
    query = query.ilike('actor_email', `%${actor.trim()}%`);
  }
  if (action) query = query.eq('action', action);
  if (fromDate) query = query.gte('created_at', new Date(fromDate).toISOString());
  if (toDate) query = query.lte('created_at', new Date(toDate).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[audit-logs] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data, page, pageSize, total: count });
});

// GET /api/audit-logs/integrity
// Walks the hash chain (migration 0073) and says whether every row is as it
// was written. ok=false names the first row that was changed, removed or
// reordered outside the append-only trigger.
router.get('/audit-logs/integrity', requireRole(['admin', 'auditor', 'super_admin']), async (req, res) => {
  const { data, error } = await supabase.rpc('verify_audit_log_chain');
  if (error) {
    console.error('[audit-logs] integrity check failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  const row = Array.isArray(data) ? data[0] : data;
  if (!row) return res.status(500).json({ error: 'internal error' });
  return res.json({
    ok: row.ok === true,
    checked: Number(row.checked),
    total: Number(row.total),
    firstBadSeq: row.first_bad_seq === null ? null : Number(row.first_bad_seq),
    firstBadId: row.first_bad_id,
    reason: row.reason,
    checkedAt: new Date().toISOString(),
  });
});

module.exports = router;
