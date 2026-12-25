const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// incidents_source_check (latest restatement: migration 0080).
const VALID_SOURCES = new Set([
  'usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery', 'screen_text', 'phishing_email', 'bluetooth',
  'network', 'screenshot', 'webcam', 'email_dlp', 'correlation',
]);
const VALID_STATUSES = new Set(['open', 'investigating', 'resolved', 'false_positive']);
// Statuses that close an incident out. Moving to one of these stamps
// resolved_by with the acting user; moving back to open/investigating
// clears it (see PATCH below).
const TERMINAL_STATUSES = new Set(['resolved', 'false_positive']);

router.use(requireAuth);

// GET /api/incidents?page=1&pageSize=50&status=...&source=...&endpoint_id=...&from=...&to=...
// Admin+ only, per the milestone brief (incident triage is a privileged
// view -- read_only/auditor get the Alert Center and dashboard counts,
// which are RLS-gated at the table level, but not the full incident list).
// Same pagination/filtering shape as GET /api/file-events. No realtime
// here either: the Incidents page is a plain fetch, refreshed on demand
// (same reasoning as file-events -- and incident volume is low enough that
// polling/refetch is cheap).
router.get('/incidents', requireRole(['admin', 'super_admin']), async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  const { status, source, endpoint_id: endpointId, from: fromDate, to: toDate } = req.query;

  if (status !== undefined && !VALID_STATUSES.has(status)) {
    return res.status(400).json({ error: `status must be one of: ${[...VALID_STATUSES].join(', ')}` });
  }
  if (source !== undefined && !VALID_SOURCES.has(source)) {
    return res.status(400).json({ error: `source must be one of: ${[...VALID_SOURCES].join(', ')}` });
  }
  if (endpointId !== undefined && !UUID_RE.test(endpointId)) {
    return res.status(400).json({ error: 'endpoint_id must be a valid id' });
  }
  if (fromDate !== undefined && Number.isNaN(Date.parse(fromDate))) {
    return res.status(400).json({ error: 'from must be a valid date' });
  }
  if (toDate !== undefined && Number.isNaN(Date.parse(toDate))) {
    return res.status(400).json({ error: 'to must be a valid date' });
  }

  // endpoints(...) embeds the related row via the incidents.endpoint_id FK;
  // resolver:profiles(...) embeds the resolving user's email via the
  // incidents.resolved_by FK (aliased so it doesn't collide with the
  // resolved_by uuid column) -- same PostgREST auto-join idea as the
  // endpoint embeds in file-events/browser-upload-events.
  let query = supabase
    .from('incidents')
    .select('*, endpoints(hostname, display_name, logged_in_user), resolver:profiles(email)', { count: 'exact' })
    .order('created_at', { ascending: false })
    .range(from, to);

  if (status) query = query.eq('status', status);
  if (source) query = query.eq('source', source);
  if (endpointId) query = query.eq('endpoint_id', endpointId);
  if (fromDate) query = query.gte('created_at', new Date(fromDate).toISOString());
  if (toDate) query = query.lte('created_at', new Date(toDate).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[incidents] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data, page, pageSize, total: count });
});

// PATCH /api/incidents/:id
// Admin+ only. Updates status and/or resolution_note:
//   - status moved to 'resolved'/'false_positive' -> resolved_by is
//     stamped with the acting user (from the verified bearer token, never
//     client-supplied) and resolution_note (if provided) is stored.
//   - status moved back to 'open'/'investigating' -> resolved_by is
//     cleared (the incident is back in the working queue).
//   - only resolution_note provided -> stored as-is (a note can be added
//     while the incident is still open, e.g. investigation findings).
// An empty/whitespace-only resolution_note clears the stored note.
router.patch('/incidents/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid incident id' });
  }

  const { status, resolution_note: resolutionNote } = req.body || {};

  if (status !== undefined && !VALID_STATUSES.has(status)) {
    return res.status(400).json({ error: `status must be one of: ${[...VALID_STATUSES].join(', ')}` });
  }
  if (status === undefined && resolutionNote === undefined) {
    return res.status(400).json({ error: 'status or resolution_note is required' });
  }
  if (resolutionNote !== undefined && typeof resolutionNote !== 'string') {
    return res.status(400).json({ error: 'resolution_note must be a string' });
  }

  const update = { updated_at: new Date().toISOString() };
  if (status !== undefined) {
    update.status = status;
    update.resolved_by = TERMINAL_STATUSES.has(status) ? req.user.id : null;
  }
  if (resolutionNote !== undefined) {
    update.resolution_note = resolutionNote.trim() || null;
  }

  // Snapshot the pre-update row so the audit trail shows status/note
  // changes (resolved_by is stamped by this route, so the diff shows who
  // resolved it too).
  const { data: before } = await supabase.from('incidents').select('*').eq('id', id).maybeSingle();

  const { data, error } = await supabase.from('incidents').update(update).eq('id', id).select().maybeSingle();

  if (error) {
    console.error('[incidents] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'incident not found' });
  }

  await logAuditAction(req, {
    action: 'incident.update',
    targetType: 'incident',
    targetId: id,
    oldValue: before || null,
    newValue: data,
  });

  return res.json(data);
});

module.exports = router;
