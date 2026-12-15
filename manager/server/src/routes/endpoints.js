const crypto = require('crypto');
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

const {
  ENFORCEMENT_COMMANDS, ADMIN_COMMANDS, validateEnforcementCommand, commandMac,
} = require('../lib/enforcement');

const VALID_COMMAND_TYPES = new Set([...ADMIN_COMMANDS, ...ENFORCEMENT_COMMANDS]);
const ENFORCEMENT_COMMAND_SET = new Set(ENFORCEMENT_COMMANDS);

// POST /api/endpoints/:id/commands
// admin/super_admin only (requireRole: MFA (aal2) for both). Creates a
// pending remote_commands row for ONE endpoint -- no bulk or scheduled
// commands. The original admin commands (restart_agent ... shutdown_endpoint)
// are unchanged: their confirmation is a console concern.
//
// Enforcement commands (quarantine_file, restore_quarantined_file,
// kill_process, disable_device, enable_device, notify_user) additionally get
// (lib/enforcement.js, docs/REMOTE_ENFORCEMENT_COMMANDS.md):
//   * exact, validated parameters; destructive ones (quarantine, kill,
//     disable) require confirm_target to repeat the target;
//   * an expiry (default 15 min, max 24 h) the agent and manager enforce;
//   * an optional idempotency key (same key = the same command back);
//   * an integrity code (HMAC keyed by the endpoint's token hash) the agent
//     verifies before acting.
// Every command's creation and status change is recorded in
// remote_command_events by a database trigger.
router.post('/endpoints/:id/commands', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid endpoint id' });
  }

  const body = req.body || {};
  const { command_type: commandType } = body;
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

  if (!ENFORCEMENT_COMMAND_SET.has(commandType)) {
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
  }

  const checked = validateEnforcementCommand(commandType, body);
  if (checked.error) {
    return res.status(checked.code === 'confirmation_required' ? 428 : 400).json({ error: checked.error, code: checked.code });
  }

  if (checked.idempotencyKey) {
    const { data: existing, error: existingError } = await supabase
      .from('remote_commands')
      .select('*')
      .eq('endpoint_id', id)
      .eq('idempotency_key', checked.idempotencyKey)
      .maybeSingle();
    if (existingError) {
      console.error('[endpoints] idempotency lookup failed:', existingError.message);
      return res.status(500).json({ error: 'internal error' });
    }
    if (existing) {
      const same = existing.command_type === commandType
        && JSON.stringify(Object.entries(existing.parameters || {}).sort()) === JSON.stringify(Object.entries(checked.parameters).sort());
      return same
        ? res.status(200).json(existing)
        : res.status(409).json({ error: 'idempotency_key was already used for a different command' });
    }
  }

  // The integrity key is the endpoint's token hash (service-role only).
  const { data: secret, error: secretError } = await supabase
    .from('endpoint_secrets')
    .select('api_token_hash')
    .eq('endpoint_id', id)
    .maybeSingle();
  if (secretError) {
    console.error('[endpoints] command key lookup failed:', secretError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!secret?.api_token_hash) {
    return res.status(409).json({ error: 'the endpoint has no enrolled agent credentials; enforcement commands cannot be sent' });
  }

  const row = {
    id: crypto.randomUUID(),
    endpoint_id: endpoint.id, // as stored (lowercase): the integrity code covers it
    command_type: commandType,
    requested_by: req.user.id,
    requested_role: req.user.role || null,
    parameters: checked.parameters,
    expires_at: checked.expiresAt.toISOString(),
    idempotency_key: checked.idempotencyKey,
    reason: checked.reason,
  };
  row.integrity_mac = commandMac(row, secret.api_token_hash);

  const { data, error } = await supabase
    .from('remote_commands')
    .insert(row)
    .select()
    .single();

  if (error) {
    if (error.code === '23505') {
      return res.status(409).json({ error: 'idempotency_key was already used' });
    }
    console.error('[endpoints] enforcement command create failed:', error.message);
    return res.status(500).json({ error: 'failed to create command' });
  }

  return res.status(201).json(data);
});

// POST /api/endpoints/:id/commands/:commandId/cancel
// admin/super_admin. Only a command the agent has not picked up yet
// (pending) can be cancelled; once acknowledged it may already be running.
router.post('/endpoints/:id/commands/:commandId/cancel', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id, commandId } = req.params;
  if (!UUID_RE.test(id) || !UUID_RE.test(commandId)) {
    return res.status(400).json({ error: 'invalid id' });
  }
  const { data, error } = await supabase
    .from('remote_commands')
    .update({ status: 'cancelled', cancelled_by: req.user.id, cancelled_at: new Date().toISOString(), result_code: 'cancelled' })
    .eq('id', commandId)
    .eq('endpoint_id', id)
    .eq('status', 'pending')
    .select()
    .maybeSingle();
  if (error) {
    console.error('[endpoints] command cancel failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(409).json({ error: 'only a pending command of this endpoint can be cancelled' });
  }
  return res.status(200).json(data);
});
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
