// Enforcement Center API (console): structured enforcement results and the
// remote enforcement command history. Read-only; admin, auditor and
// super_admin (requireRole: MFA for those roles). Target identifiers can be
// file paths and process paths, so other roles never see them.
const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { ACTIONS, STATUSES, ORIGINS } = require('../lib/enforcement');

const router = express.Router();
router.use(requireAuth);

const READ_ROLES = ['admin', 'auditor', 'super_admin'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MODULE_RE = /^[a-z][a-z0-9_]{0,63}$/;

function parseQuery(q = {}) {
  const pick = (k) => (q[k] === undefined || q[k] === '' ? null : String(q[k]));
  const v = {
    page: Math.max(1, Number(q.page) || 1),
    pageSize: Math.min(200, Math.max(1, Number(q.pageSize) || 50)),
    endpointId: pick('endpoint_id'), status: pick('status'), action: pick('action'), origin: pick('origin'),
    module: pick('source_module'), commandId: pick('remote_command_id'), decisionId: pick('decision_id'),
    verified: pick('verified'), from: pick('from'), to: pick('to'),
  };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (v.commandId && !UUID_RE.test(v.commandId)) return { error: 'remote_command_id must be a valid id' };
  if (v.status && !STATUSES.includes(v.status)) return { error: `status must be one of: ${STATUSES.join(', ')}` };
  if (v.action && !ACTIONS.includes(v.action)) return { error: `action must be one of: ${ACTIONS.join(', ')}` };
  if (v.origin && !ORIGINS.includes(v.origin)) return { error: `origin must be one of: ${ORIGINS.join(', ')}` };
  if (v.module && !MODULE_RE.test(v.module)) return { error: 'source_module is not valid' };
  if (v.decisionId && v.decisionId.length > 128) return { error: 'decision_id is too long' };
  if (v.verified && !['true', 'false'].includes(v.verified)) return { error: 'verified must be true or false' };
  if (v.from && Number.isNaN(Date.parse(v.from))) return { error: 'from must be a valid date' };
  if (v.to && Number.isNaN(Date.parse(v.to))) return { error: 'to must be a valid date' };
  return { value: v };
}

// GET /api/enforcement/results
router.get('/enforcement/results', requireRole(READ_ROLES), async (req, res) => {
  const parsed = parseQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const v = parsed.value;
  let query = supabase
    .from('enforcement_results')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('completed_at', { ascending: false })
    .range((v.page - 1) * v.pageSize, v.page * v.pageSize - 1);
  if (v.endpointId) query = query.eq('endpoint_id', v.endpointId);
  if (v.status) query = query.eq('status', v.status);
  if (v.action) query = query.eq('action', v.action);
  if (v.origin) query = query.eq('origin', v.origin);
  if (v.module) query = query.eq('source_module', v.module);
  if (v.commandId) query = query.eq('remote_command_id', v.commandId);
  if (v.decisionId) query = query.eq('decision_id', v.decisionId);
  if (v.verified) query = query.eq('verified', v.verified === 'true');
  if (v.from) query = query.gte('completed_at', new Date(v.from).toISOString());
  if (v.to) query = query.lte('completed_at', new Date(v.to).toISOString());
  const { data, error, count } = await query;
  if (error) {
    console.error('[enforcement] results query failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ results: data || [], total: count ?? (data || []).length, page: v.page, pageSize: v.pageSize });
});

// GET /api/enforcement/summary?days=7
// Counts by status for the overview (succeeded, failed, unsupported,
// pending commands, ...). "Pending" counts commands not yet finished.
router.get('/enforcement/summary', requireRole(READ_ROLES), async (req, res) => {
  const days = Math.min(90, Math.max(1, Number(req.query.days) || 7));
  const since = new Date(Date.now() - days * 86400000).toISOString();
  const { data, error } = await supabase
    .from('enforcement_results')
    .select('status, verified, action')
    .gte('completed_at', since)
    .limit(50000);
  if (error) {
    console.error('[enforcement] summary failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  const { data: open, error: openError } = await supabase
    .from('remote_commands')
    .select('id, command_type, status')
    .in('status', ['pending', 'acknowledged', 'accepted', 'executing'])
    .limit(5000);
  if (openError) {
    console.error('[enforcement] open commands failed:', openError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  const byStatus = Object.fromEntries(STATUSES.map((s) => [s, 0]));
  let verified = 0;
  for (const r of data || []) {
    byStatus[r.status] = (byStatus[r.status] || 0) + 1;
    if (r.verified) verified += 1;
  }
  return res.status(200).json({
    days,
    total: (data || []).length,
    by_status: byStatus,
    verified,
    open_commands: (open || []).length,
  });
});

// GET /api/enforcement/results/:id -- one result with its command and the
// command's history.
router.get('/enforcement/results/:id', requireRole(READ_ROLES), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ error: 'invalid id' });
  const { data: result, error } = await supabase
    .from('enforcement_results')
    .select('*, endpoints(hostname, display_name)')
    .eq('id', id)
    .maybeSingle();
  if (error) {
    console.error('[enforcement] result lookup failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!result) return res.status(404).json({ error: 'result not found' });
  let command = null;
  let history = [];
  if (result.remote_command_id) {
    const [c, h] = await Promise.all([
      supabase.from('remote_commands').select('*').eq('id', result.remote_command_id).maybeSingle(),
      supabase.from('remote_command_events').select('*').eq('command_id', result.remote_command_id).order('id', { ascending: true }),
    ]);
    if (c.error || h.error) {
      console.error('[enforcement] command lookup failed:', (c.error || h.error).message);
      return res.status(500).json({ error: 'internal error' });
    }
    command = c.data ? { ...c.data, integrity_mac: undefined } : null;
    history = h.data || [];
  }
  return res.status(200).json({ result, command, history });
});

// GET /api/enforcement/commands?endpoint_id= -- enforcement commands with
// their latest status (and result link).
router.get('/enforcement/commands', requireRole(READ_ROLES), async (req, res) => {
  const endpointId = req.query.endpoint_id ? String(req.query.endpoint_id) : null;
  if (endpointId && !UUID_RE.test(endpointId)) return res.status(400).json({ error: 'endpoint_id must be a valid id' });
  let query = supabase
    .from('remote_commands')
    .select('id, endpoint_id, command_type, status, parameters, reason, requested_by, requested_role, requested_at, expires_at, completed_at, result, result_code, enforcement_result_id, cancelled_by, cancelled_at, endpoints(hostname, display_name)')
    .in('command_type', ['quarantine_file', 'restore_quarantined_file', 'kill_process', 'disable_device', 'enable_device', 'notify_user'])
    .order('requested_at', { ascending: false })
    .limit(200);
  if (endpointId) query = query.eq('endpoint_id', endpointId);
  const { data, error } = await query;
  if (error) {
    console.error('[enforcement] commands query failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ commands: data || [] });
});

// GET /api/enforcement/commands/:id/history
router.get('/enforcement/commands/:id/history', requireRole(READ_ROLES), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) return res.status(400).json({ error: 'invalid id' });
  const { data, error } = await supabase
    .from('remote_command_events')
    .select('*')
    .eq('command_id', id)
    .order('id', { ascending: true });
  if (error) {
    console.error('[enforcement] history query failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ history: data || [] });
});

module.exports = router;
