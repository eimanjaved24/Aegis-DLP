// Webcam security (migration 0067), console read side.
//
//   GET /api/webcam-events          list; filters endpoint_id, user_name, event_type,
//                                   from, to, min_confidence, max_confidence;
//                                   sort, order, page, pageSize
//   GET /api/webcam-events/:id      one event with its incident, alerts and risk score
//   GET /api/webcam-security/status counts in a window (from, to; default the last 7
//                                   days) and, per endpoint, the effective policy and
//                                   the last monitoring state the agent reported
//
// Auth: admin / auditor / super_admin with the MFA rule, the same rule as the
// table's RLS; read_only gets 403. Metadata only: there are no images to serve.
const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { resolveEffectivePolicies } = require('../lib/policyResolver');
const { parseWebcamQuery, CONFIG_DEFAULTS } = require('../lib/webcamSecurity');

const router = express.Router();
const guard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// A numeric column may arrive as a string, depending on the client.
const shape = (r) => ({ ...r, confidence: r.confidence === null ? null : Number(r.confidence) });

function fail(res, where, error) {
  console.error(`[${where}] failed:`, error.message);
  return res.status(500).json({ error: 'internal error' });
}

router.get('/webcam-events', guard, async (req, res) => {
  const parsed = parseWebcamQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const first = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('webcam_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order(q.sort, { ascending: q.order === 'asc', nullsFirst: false })
    .order('id', { ascending: true }) // equal values must not move between pages
    .range(first, first + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.userName) {
    // An exact (case-insensitive) user, with or without the domain prefix.
    const u = q.userName.replace(/[\\%_]/g, (c) => `\\${c}`);
    query = query.or(`user_name.ilike.${u},user_name.ilike.%\\\\${u}`);
  }
  if (q.eventType) query = query.eq('event_type', q.eventType);
  if (q.from) query = query.gte('occurred_at', q.from);
  if (q.to) query = query.lte('occurred_at', q.to);
  if (q.minConfidence !== null) query = query.gte('confidence', q.minConfidence);
  if (q.maxConfidence !== null) query = query.lte('confidence', q.maxConfidence);
  const { data, error, count } = await query;
  if (error) return fail(res, 'webcam-events', error);
  return res.json({ data: (data || []).map(shape), total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

router.get('/webcam-events/:id', guard, async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'id must be a valid id' });
  const { data: event, error } = await supabase
    .from('webcam_events').select('*, endpoints(hostname, display_name)').eq('id', req.params.id).maybeSingle();
  if (error) return fail(res, 'webcam-events', error);
  if (!event) return res.status(404).json({ error: 'webcam event not found' });

  let incident = null;
  let alerts = [];
  if (event.incident_id) {
    const i = await supabase.from('incidents').select('id, status, summary, action_taken, created_at').eq('id', event.incident_id).maybeSingle();
    const a = await supabase.from('alerts').select('id, severity, message, created_at').eq('incident_id', event.incident_id).order('created_at', { ascending: true });
    if (i.error || a.error) return fail(res, 'webcam-events', i.error || a.error);
    incident = i.data;
    alerts = a.data || [];
  }
  // One row per risk settings version; the newest applies.
  const risk = await supabase.from('event_risk_scores').select('status, score, level, factors, formula_version, calculated_at')
    .eq('source', 'webcam').eq('source_event_id', event.event_id).order('calculated_at', { ascending: false }).limit(1);
  if (risk.error) return fail(res, 'webcam-events', risk.error);
  return res.json({ event: shape(event), incident, alerts, risk: risk.data[0] || null });
});

const STATES = {
  webcam_monitoring_started: 'monitoring',
  webcam_monitoring_stopped: 'stopped',
  webcam_unavailable: 'unavailable',
  webcam_detection_error: 'error',
};

router.get('/webcam-security/status', guard, async (req, res) => {
  const parsed = parseWebcamQuery({ from: req.query.from, to: req.query.to });
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const to = parsed.value.to || new Date().toISOString();
  const from = parsed.value.from || new Date(Date.parse(to) - 7 * 86400000).toISOString();
  if (Date.parse(from) > Date.parse(to)) return res.status(400).json({ error: 'from must not be after to' });

  const [overview, endpoints, policies, acks] = await Promise.all([
    supabase.rpc('webcam_security_overview', { p_from: from, p_to: to }),
    supabase.from('endpoints').select('id, hostname, display_name, status, last_seen_at, group_id').order('hostname', { ascending: true }),
    supabase.from('policies').select('*').eq('type', 'monitor_webcam'),
    supabase.from('policy_acknowledgments').select('endpoint_id, policy_id, acknowledged_at'),
  ]);
  const error = overview.error || endpoints.error || policies.error || acks.error;
  if (error) return fail(res, 'webcam-security', error);

  const { status, ...totals } = overview.data;
  const reports = new Map(status.map((s) => [s.endpoint_id, s]));
  const acked = new Map(acks.data.map((a) => [`${a.endpoint_id}:${a.policy_id}`, a.acknowledged_at]));
  const rows = endpoints.data.map((e) => {
    const [winner] = resolveEffectivePolicies(policies.data, e);
    const last = reports.get(e.id) || null;
    return {
      endpoint_id: e.id,
      hostname: e.hostname,
      display_name: e.display_name,
      endpoint_status: e.status,
      last_seen_at: e.last_seen_at,
      policy: winner ? {
        id: winner.id,
        name: winner.name,
        enabled: winner.enabled,
        version: winner.version,
        content_hash: winner.content_hash,
        settings: { ...CONFIG_DEFAULTS, ...winner.webcam_config },
        acknowledged_at: acked.get(`${e.id}:${winner.id}`) || null,
      } : null,
      // What the agent last SAID; an offline endpoint may have changed since.
      state: last ? STATES[last.event_type] : 'not_reported',
      last_report: last,
    };
  });
  return res.json({ from, to, ...totals, endpoints: rows.filter((r) => r.policy || r.last_report) });
});

module.exports = router;
