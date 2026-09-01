const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Columns worth snapshotting for the audit trail -- the mutable,
// admin-facing fields plus enough identifying context (hostname etc.) to
// make an old/new diff readable without joining other tables. Never
// includes api_token_hash (it lives in a separate table anyway).
const AUDIT_SELECT = 'id, hostname, display_name, group_id, os_version, agent_version, device_guid, ip_address, logged_in_user, status, first_registered_at, last_seen_at';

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

  // Snapshot the pre-update row so the audit trail can show what changed.
  const { data: before } = await supabase.from('endpoints').select(AUDIT_SELECT).eq('id', id).maybeSingle();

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

  await logAuditAction(req, {
    action: 'endpoint.rename',
    targetType: 'endpoint',
    targetId: id,
    oldValue: before || null,
    newValue: data,
  });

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

  // Snapshot the row being removed so the audit trail shows what was
  // deleted (newValue is null for deletes).
  const { data: before } = await supabase.from('endpoints').select(AUDIT_SELECT).eq('id', id).maybeSingle();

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

  await logAuditAction(req, {
    action: 'endpoint.remove',
    targetType: 'endpoint',
    targetId: id,
    oldValue: before || null,
  });

  return res.status(204).end();
});

const VALID_COMMAND_TYPES = new Set([
  'restart_agent', 'refresh_policy', 'collect_logs',
  'force_scan', 'lock_workstation', 'restart_endpoint', 'shutdown_endpoint',
]);

// POST /api/endpoints/:id/commands
// admin/super_admin only. Creates a pending remote_commands row. Single-
// endpoint only for v1. Confirmation for restart_endpoint/
// shutdown_endpoint is a frontend concern (a modal before this call is
// even made) -- this route accepts any valid command_type from an
// admin+ caller regardless.
router.post('/endpoints/:id/commands', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid endpoint id' });
  }

  const { command_type: commandType } = req.body || {};
  if (!commandType || !VALID_COMMAND_TYPES.has(commandType)) {
    return res.status(400).json({ error: `command_type must be one of: ${[...VALID_COMMAND_TYPES].join(', ')}` });
  }

  const { data: endpoint, error: endpointError } = await supabase
    .from('endpoints')
    .select('id')
    .eq('id', id)
    .maybeSingle();

  if (endpointError) {
    console.error('[endpoints] command target lookup failed:', endpointError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!endpoint) {
    return res.status(404).json({ error: 'endpoint not found' });
  }

  const { data, error } = await supabase
    .from('remote_commands')
    .insert({
      endpoint_id: id,
      command_type: commandType,
      requested_by: req.user.id,
    })
    .select()
    .single();

  if (error) {
    console.error('[endpoints] command create failed:', error.message);
    return res.status(500).json({ error: 'failed to create command' });
  }

  return res.status(201).json(data);
});
const crypto = require('crypto');
const { hashApiToken } = require('../lib/token'); // reuse the existing sha256 helper, same hashing as agent API tokens

// POST /api/endpoints/:id/uninstall-token
// admin/super_admin only. Generates a single-use, 1-hour token an admin
// hands to whoever is running uninstall.ps1 on that specific endpoint --
// modeled on CrowdStrike Falcon's maintenance-token pattern (cloud-
// verified, single-use, per-host, generated on demand rather than a
// static shared password). The plaintext token is returned exactly once,
// here, and never again -- only its hash is stored, same discipline as
// endpoint API tokens (see routes/agents.js register).
//
// Writes an alert immediately on generation (not just when the token is
// used) -- so every other admin sees "an uninstall was authorized for
// <endpoint>" in near real time, before the uninstall even happens. This
// is deliberately stronger than the reference implementation this is
// modeled on: CrowdStrike's own token flow is silent until someone
// checks the console, which means a single compromised or careless admin
// account could quietly generate and use a token with no one else aware
// until after the fact. Surfacing generation itself closes that gap.
router.post('/endpoints/:id/uninstall-token', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid endpoint id' });
  }

  const { data: endpoint, error: endpointError } = await supabase
    .from('endpoints')
    .select('id, hostname, display_name')
    .eq('id', id)
    .maybeSingle();

  if (endpointError) {
    console.error('[endpoints] uninstall-token target lookup failed:', endpointError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!endpoint) {
    return res.status(404).json({ error: 'endpoint not found' });
  }

  const token = crypto.randomBytes(24).toString('base64url');
  const tokenHash = hashApiToken(token);

  const { data, error } = await supabase
    .from('uninstall_tokens')
    .insert({
      endpoint_id: id,
      token_hash: tokenHash,
      requested_by: req.user.id,
    })
    .select('id, expires_at')
    .single();

  if (error) {
    console.error('[endpoints] uninstall-token create failed:', error.message);
    return res.status(500).json({ error: 'failed to create uninstall token' });
  }

  // Best-effort, same reasoning as endpoint_health upsert failures
  // elsewhere in this codebase -- the token itself is the thing that
  // must succeed; a failed alert write shouldn't block issuing it, just
  // get logged so it's not silently missed.
  const label = endpoint.display_name || endpoint.hostname;
  const { error: alertError } = await supabase.from('alerts').insert({
    type: 'uninstall_token_generated',
    message: `Uninstall token generated for ${label} by ${req.user.email || req.user.id}. Expires ${data.expires_at}.`,
    severity: 'warning',
  });
  if (alertError) {
    console.error('[endpoints] uninstall-token alert write failed:', alertError.message);
  }

  return res.status(201).json({
    token, // plaintext -- shown once, never retrievable again
    expires_at: data.expires_at,
  });
});

module.exports = router;
