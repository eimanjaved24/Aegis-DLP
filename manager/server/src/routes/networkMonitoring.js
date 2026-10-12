const express = require('express');
const net = require('net');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { NET_EVENT_TYPES, NET_RULES, BANDS, DIRECTIONS, TCP_STATES } = require('../lib/networkMonitoring');

// Network monitoring, Phase 1 (migration 0043): read routes for the console.
// Any signed-in role may read (same as the other event pages); RLS applies
// the same rule to direct database reads. process_path is only ever present
// when a policy turned process_paths on.

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

router.use(requireAuth);

function parseNetworkQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const v = {
    page, pageSize,
    endpointId: pick('endpoint_id'), eventType: pick('event_type'), protocol: pick('protocol'), remoteIp: pick('remote_ip'),
    localIp: pick('local_ip'), remotePort: pick('remote_port'), localPort: pick('local_port'), process: pick('process'), domain: pick('domain'),
    band: pick('risk_band'), rule: pick('rule_id'), direction: pick('direction'), state: pick('tcp_state'), status: pick('status'),
    alertsOnly: pick('alerts_only') === 'true', minRisk: pick('min_risk'), from: pick('from'), to: pick('to'),
  };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (v.eventType && !NET_EVENT_TYPES.includes(v.eventType)) return { error: `event_type must be one of: ${NET_EVENT_TYPES.join(', ')}` };
  if (v.protocol && !['tcp', 'udp'].includes(v.protocol)) return { error: 'protocol must be tcp or udp' };
  if (v.remoteIp && !net.isIP(v.remoteIp)) return { error: 'remote_ip must be an IP address' };
  if (v.localIp && !net.isIP(v.localIp)) return { error: 'local_ip must be an IP address' };
  for (const k of ['remotePort', 'localPort']) {
    if (v[k] !== null) {
      const n = Number(v[k]);
      if (!Number.isInteger(n) || n < 0 || n > 65535) return { error: 'ports must be 0-65535' };
      v[k] = n;
    }
  }
  if (v.process && (v.process.length > 128 || /[%,()*\\]/.test(v.process))) return { error: 'process must be a process name' };
  if (v.domain && (v.domain.length > 253 || !/^[a-z0-9_.-]+$/i.test(v.domain))) return { error: 'domain must be a host name' };
  if (v.band && !BANDS.includes(v.band)) return { error: `risk_band must be one of: ${BANDS.join(', ')}` };
  if (v.rule && !NET_RULES.includes(v.rule)) return { error: `rule_id must be one of: ${NET_RULES.join(', ')}` };
  if (v.direction && !DIRECTIONS.includes(v.direction)) return { error: `direction must be one of: ${DIRECTIONS.join(', ')}` };
  if (v.state && !TCP_STATES.includes(v.state)) return { error: 'tcp_state is not known' };
  if (v.status && !['open', 'closed'].includes(v.status)) return { error: 'status must be open or closed' };
  if (v.minRisk !== null) {
    const n = Number(v.minRisk);
    if (!Number.isInteger(n) || n < 0 || n > 100) return { error: 'min_risk must be 0-100' };
    v.minRisk = n;
  }
  if (v.from && Number.isNaN(Date.parse(v.from))) return { error: 'from must be a valid date' };
  if (v.to && Number.isNaN(Date.parse(v.to))) return { error: 'to must be a valid date' };
  return { value: v };
}

// GET /api/network-events -- connection and DNS events, newest first.
router.get('/network-events', requireRole(null), async (req, res) => {
  const parsed = parseNetworkQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('network_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('observed_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.eventType) query = query.eq('event_type', q.eventType);
  if (q.protocol) query = query.eq('protocol', q.protocol);
  if (q.remoteIp) query = query.eq('remote_ip', q.remoteIp);
  if (q.localIp) query = query.eq('local_ip', q.localIp);
  if (q.remotePort !== null) query = query.eq('remote_port', q.remotePort);
  if (q.localPort !== null) query = query.eq('local_port', q.localPort);
  if (q.process) query = query.ilike('process_name', `${q.process}%`);
  if (q.domain) query = query.or(`dns_query_name.ilike.%${q.domain}%,remote_domain.ilike.%${q.domain}%`);
  if (q.band) query = query.eq('risk_band', q.band);
  if (q.rule) query = query.contains('detections', [{ rule_id: q.rule }]);
  if (q.direction) query = query.eq('direction', q.direction);
  if (q.state) query = query.eq('tcp_state', q.state);
  if (q.alertsOnly) query = query.eq('alert', true);
  if (q.minRisk !== null) query = query.gte('risk_score', q.minRisk);
  if (q.from) query = query.gte('observed_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('observed_at', new Date(q.to).toISOString());
  const { data, error, count } = await query;
  if (error) {
    console.error('[network-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: data || [], total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

// GET /api/network-connections -- latest state per connection.
router.get('/network-connections', requireRole(null), async (req, res) => {
  const parsed = parseNetworkQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('network_connections')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('last_seen_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.protocol) query = query.eq('protocol', q.protocol);
  if (q.remoteIp) query = query.eq('remote_ip', q.remoteIp);
  if (q.localIp) query = query.eq('local_ip', q.localIp);
  if (q.remotePort !== null) query = query.eq('remote_port', q.remotePort);
  if (q.localPort !== null) query = query.eq('local_port', q.localPort);
  if (q.process) query = query.ilike('process_name', `${q.process}%`);
  if (q.domain) query = query.ilike('remote_domain', `%${q.domain}%`);
  if (q.band) query = query.eq('risk_band', q.band);
  if (q.direction) query = query.eq('direction', q.direction);
  if (q.state) query = query.eq('tcp_state', q.state);
  if (q.status) query = query.eq('status', q.status);
  if (q.minRisk !== null) query = query.gte('max_risk_score', q.minRisk);
  if (q.from) query = query.gte('last_seen_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('first_seen_at', new Date(q.to).toISOString());
  const { data, error, count } = await query;
  if (error) {
    console.error('[network-connections] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: data || [], total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

// GET /api/network-health -- the latest collector health per endpoint.
router.get('/network-health', requireRole(null), async (req, res) => {
  const { data, error } = await supabase
    .from('network_health')
    .select('*, endpoints(hostname, display_name, status, last_seen_at)')
    .order('reported_at', { ascending: false })
    .limit(500);
  if (error) {
    console.error('[network-health] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: data || [] });
});

// GET /api/network-summary -- counts for the overview cards (last 24 h).
router.get('/network-summary', requireRole(null), async (req, res) => {
  const since = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
  const count = (q) => q.then(({ count: c, error }) => {
    if (error) throw error;
    return c ?? 0;
  });
  try {
    const [events, alerts, dns, open, highRisk] = await Promise.all([
      count(supabase.from('network_events').select('id', { count: 'exact', head: true }).gte('observed_at', since)),
      count(supabase.from('network_events').select('id', { count: 'exact', head: true }).gte('observed_at', since).eq('alert', true)),
      count(supabase.from('network_events').select('id', { count: 'exact', head: true }).gte('observed_at', since).eq('event_type', 'dns_query')),
      count(supabase.from('network_connections').select('connection_key', { count: 'exact', head: true }).eq('status', 'open')),
      count(supabase.from('network_events').select('id', { count: 'exact', head: true }).gte('observed_at', since).gte('risk_score', 50)),
    ]);
    return res.json({ since, events, alerts, dns_queries: dns, open_connections: open, high_risk_events: highRisk });
  } catch (err) {
    console.error('[network-summary] failed:', err.message);
    return res.status(500).json({ error: 'internal error' });
  }
});

module.exports = router;
module.exports.parseNetworkQuery = parseNetworkQuery;
