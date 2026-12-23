// Outbound email DLP (migrations 0074, 0075), console read side.
//
//   GET /api/email-dlp-events   list; filters endpoint_id, decision, channel,
//                               detection_type, domain (any recipient domain),
//                               from, to; page, pageSize. Newest first.
//
// Auth: admin / auditor / super_admin with the MFA rule, the same rule as the
// table's RLS; read_only gets 403. Metadata only: no message content exists
// on the manager to serve.
const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { parseEmailDlpQuery } = require('../lib/emailDlp');

const router = express.Router();
const guard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];

router.get('/email-dlp-events', guard, async (req, res) => {
  const parsed = parseEmailDlpQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const first = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('email_dlp_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .order('id', { ascending: true }) // equal timestamps must not move between pages
    .range(first, first + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.decision) query = query.eq('decision', q.decision);
  if (q.channel) query = query.eq('channel', q.channel);
  if (q.detectionType) query = query.contains('detection_types', [q.detectionType]);
  if (q.domain) query = query.contains('recipient_domains', [q.domain]);
  if (q.from) query = query.gte('occurred_at', q.from);
  if (q.to) query = query.lte('occurred_at', q.to);
  const { data, error, count } = await query;
  if (error) {
    console.error('[email-dlp-events] failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: data || [], total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

module.exports = router;
