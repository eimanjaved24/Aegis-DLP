const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.use(requireAuth);

// GET /api/alerts?limit=50
// Any authenticated role can read (read_only+, same requireRole(null)
// pattern as GET /api/policies) -- the Alert Center is a visibility
// feature, not a privileged one. Returns the most recent alerts
// newest-first; the frontend also subscribes to realtime (alerts is in
// the supabase_realtime publication, migration 0013) for live inserts, so
// this route is just the initial fetch / page-load backstop.
router.get('/alerts', requireRole(null), async (req, res) => {
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));

  const { data, error } = await supabase
    .from('alerts')
    .select('*, incidents(summary, status)')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('[alerts] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// POST /api/alerts/:id/ack
// Admin+ only -- acknowledging is a write, and this repo's pattern is
// "read_only+ read, admin+ write" (see migration 0013's RLS notes; the
// alerts table itself has no authenticated write policy, so this goes
// through the service-role client like every other write). Marks the alert
// acknowledged and stamps acknowledged_by with the acting user. Calling it
// on an already-acknowledged alert is a harmless no-op overwrite.
router.post('/alerts/:id/ack', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid alert id' });
  }

  // Snapshot the pre-ack row so the audit trail records when an
  // already-acknowledged alert was re-acked too.
  const { data: before } = await supabase.from('alerts').select('*').eq('id', id).maybeSingle();

  const { data, error } = await supabase
    .from('alerts')
    .update({ acknowledged_at: new Date().toISOString(), acknowledged_by: req.user.id })
    .eq('id', id)
    .select()
    .maybeSingle();

  if (error) {
    console.error('[alerts] acknowledge failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'alert not found' });
  }

  await logAuditAction(req, {
    action: 'alert.acknowledge',
    targetType: 'alert',
    targetId: id,
    oldValue: before || null,
    newValue: data,
  });

  return res.json(data);
});

module.exports = router;
