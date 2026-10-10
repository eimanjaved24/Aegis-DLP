const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_ROLES = new Set(['super_admin', 'admin', 'auditor', 'read_only']);

// Scoped to this file's paths: this router is mounted at /api, so a
// pathless router.use would gate every later /api route by this role too.
router.use('/users', requireAuth, requireRole(['super_admin']));

// GET /api/users
router.get('/users', async (req, res) => {
  const { data, error } = await supabase
    .from('profiles')
    .select('id, email, role, created_at')
    .order('email', { ascending: true });

  if (error) {
    console.error('[users] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// PATCH /api/users/:id/role
router.patch('/users/:id/role', async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid user id' });
  }

  const { role } = req.body || {};
  if (!role || !VALID_ROLES.has(role)) {
    return res.status(400).json({ error: `role must be one of: ${[...VALID_ROLES].join(', ')}` });
  }

  // A lone super_admin changing their own role could lock themselves out
  // with no one left to fix it -- require a different super_admin to do it.
  if (id === req.user.id) {
    return res.status(400).json({ error: "you can't change your own role" });
  }

  // Snapshot the target's pre-change role so the audit trail shows the
  // old -> new role pair.
  const { data: before } = await supabase
    .from('profiles')
    .select('id, email, role, created_at')
    .eq('id', id)
    .maybeSingle();

  const { data, error } = await supabase
    .from('profiles')
    .update({ role })
    .eq('id', id)
    .select('id, email, role, created_at')
    .maybeSingle();

  if (error) {
    console.error('[users] role update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'user not found' });
  }

  await logAuditAction(req, {
    action: 'user.role_change',
    targetType: 'user',
    targetId: id,
    oldValue: before || null,
    newValue: data,
  });

  return res.json(data);
});

module.exports = router;
