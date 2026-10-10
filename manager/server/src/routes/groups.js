const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Every route in this file is a write -- group CRUD is admin/super_admin only.
// Scoped to this file's paths: this router is mounted at /api, so a
// pathless router.use would gate every later /api route by this role too.
router.use('/groups', requireAuth, requireRole(['admin', 'super_admin']));

// POST /api/groups
router.post('/groups', async (req, res) => {
  const { name } = req.body || {};
  if (!name || typeof name !== 'string' || !name.trim()) {
    return res.status(400).json({ error: 'name is required' });
  }

  const { data, error } = await supabase
    .from('endpoint_groups')
    .insert({ name: name.trim() })
    .select()
    .single();

  if (error) {
    if (error.code === '23505') {
      return res.status(409).json({ error: 'a group with that name already exists' });
    }
    console.error('[groups] create failed:', error.message);
    return res.status(500).json({ error: 'failed to create group' });
  }

  await logAuditAction(req, {
    action: 'group.create',
    targetType: 'group',
    targetId: data.id,
    newValue: data,
  });

  return res.status(201).json(data);
});

// PATCH /api/groups/:id
router.patch('/groups/:id', async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid group id' });
  }

  const { name } = req.body || {};
  if (!name || typeof name !== 'string' || !name.trim()) {
    return res.status(400).json({ error: 'name is required' });
  }

  // Snapshot the pre-rename row so the audit trail can show the old name.
  const { data: before } = await supabase.from('endpoint_groups').select('id, name').eq('id', id).maybeSingle();

  const { data, error } = await supabase
    .from('endpoint_groups')
    .update({ name: name.trim() })
    .eq('id', id)
    .select()
    .maybeSingle();

  if (error) {
    if (error.code === '23505') {
      return res.status(409).json({ error: 'a group with that name already exists' });
    }
    console.error('[groups] rename failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'group not found' });
  }

  await logAuditAction(req, {
    action: 'group.rename',
    targetType: 'group',
    targetId: id,
    oldValue: before || null,
    newValue: data,
  });

  return res.json(data);
});

// DELETE /api/groups/:id
// Endpoints in the group are un-grouped (group_id -> null via the FK's
// ON DELETE SET NULL), not deleted.
router.delete('/groups/:id', async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid group id' });
  }

  // Snapshot the row being removed so the audit trail shows the group's
  // name (newValue is null for deletes).
  const { data: before } = await supabase.from('endpoint_groups').select('id, name').eq('id', id).maybeSingle();

  const { data, error } = await supabase
    .from('endpoint_groups')
    .delete()
    .eq('id', id)
    .select('id')
    .maybeSingle();

  if (error) {
    console.error('[groups] delete failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'group not found' });
  }

  await logAuditAction(req, {
    action: 'group.remove',
    targetType: 'group',
    targetId: id,
    oldValue: before || null,
  });

  return res.status(204).end();
});

module.exports = router;
