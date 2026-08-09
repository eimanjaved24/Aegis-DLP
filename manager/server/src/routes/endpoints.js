const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.use(requireAuth);

// GET /api/endpoints
// Debugging/passthrough only -- the admin console normally reads directly
// from Supabase with the anon key + realtime subscription instead of
// polling this route. Never returns api_token_hash (it lives in a
// separate table the service role client doesn't select here). Any
// authenticated role can read; only admin/super_admin can write below.
router.get('/endpoints', requireRole(null), async (req, res) => {
  const { data, error } = await supabase
    .from('endpoints')
    .select('id, hostname, display_name, group_id, os_version, agent_version, device_guid, ip_address, logged_in_user, status, first_registered_at, last_seen_at')
    .order('hostname', { ascending: true });

  if (error) {
    console.error('[endpoints] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// PATCH /api/endpoints/:id
// Admin rename (display_name, a manager-only label distinct from the
// agent-reported hostname) and/or regroup (group_id). Both fields
// optional, but at least one is required.
router.patch('/endpoints/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid endpoint id' });
  }

  const { display_name, group_id } = req.body || {};
  const update = {};

  if (display_name !== undefined) {
    update.display_name =
      display_name && String(display_name).trim() ? String(display_name).trim() : null;
  }
  if (group_id !== undefined) {
    if (group_id !== null && !UUID_RE.test(group_id)) {
      return res.status(400).json({ error: 'group_id must be a valid UUID or null' });
    }
    update.group_id = group_id;
  }
  if (Object.keys(update).length === 0) {
    return res.status(400).json({ error: 'display_name and/or group_id required' });
  }

  const { data, error } = await supabase
    .from('endpoints')
    .update(update)
    .eq('id', id)
    .select()
    .maybeSingle();

  if (error) {
    console.error('[endpoints] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'endpoint not found' });
  }

  return res.json(data);
});

// DELETE /api/endpoints/:id
// Removes the endpoint (and its secret, via ON DELETE CASCADE). The next
// heartbeat from that device's token hits the "no matching secret row"
// path in POST /api/agents/heartbeat and gets a 401 -- the delete itself
// is what revokes the token, there's nothing else to invalidate.
router.delete('/endpoints/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid endpoint id' });
  }

  const { data, error } = await supabase
    .from('endpoints')
    .delete()
    .eq('id', id)
    .select('id')
    .maybeSingle();

  if (error) {
    console.error('[endpoints] delete failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'endpoint not found' });
  }

  return res.status(204).end();
});

module.exports = router;
