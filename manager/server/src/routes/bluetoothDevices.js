const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { BT_CATEGORIES, BT_ACTIONS, BT_EVENT_TYPES, BT_ENFORCEMENT_STATUSES } = require('../lib/bluetoothSecurity');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_KEY_RE = /^bt-[0-9a-f]{24}$/;
const BANDS = ['low', 'medium', 'high', 'critical'];
// A device key is a hash of a 48-bit Bluetooth address and could be reversed
// by brute force, so the full key -- needed only to write device rules -- is
// returned to the roles that write policy. Others see a short form.
const FULL_KEY_ROLES = new Set(['admin', 'super_admin']);

router.use(requireAuth);

function parseBluetoothQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const v = {
    page, pageSize,
    endpointId: pick('endpoint_id'), deviceKey: pick('device_key'), category: pick('category'), transport: pick('transport'),
    decision: pick('decision'), enforcement: pick('enforcement_status'), eventType: pick('event_type'), band: pick('risk_band'),
    paired: pick('paired'), from: pick('from'), to: pick('to'),
  };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (v.deviceKey && !DEVICE_KEY_RE.test(v.deviceKey)) return { error: 'device_key must be a device key' };
  if (v.category && !BT_CATEGORIES.includes(v.category)) return { error: `category must be one of: ${BT_CATEGORIES.join(', ')}` };
  if (v.transport && !['classic', 'le', 'unknown'].includes(v.transport)) return { error: 'transport must be classic, le or unknown' };
  if (v.decision && !BT_ACTIONS.includes(v.decision)) return { error: `decision must be one of: ${BT_ACTIONS.join(', ')}` };
  if (v.enforcement && !BT_ENFORCEMENT_STATUSES.includes(v.enforcement)) return { error: 'enforcement_status is not known' };
  if (v.eventType && !BT_EVENT_TYPES.includes(v.eventType)) return { error: `event_type must be one of: ${BT_EVENT_TYPES.join(', ')}` };
  if (v.band && !BANDS.includes(v.band)) return { error: `risk_band must be one of: ${BANDS.join(', ')}` };
  if (v.paired && !['yes', 'no', 'unknown'].includes(v.paired)) return { error: 'paired must be yes, no or unknown' };
  if (v.from && Number.isNaN(Date.parse(v.from))) return { error: 'from must be a valid date' };
  if (v.to && Number.isNaN(Date.parse(v.to))) return { error: 'to must be a valid date' };
  return { value: v };
}

function redact(rows, role) {
  if (FULL_KEY_ROLES.has(role)) return rows;
  return rows.map((r) => ({ ...r, device_key: `${r.device_key.slice(0, 11)}…` }));
}

// GET /api/bluetooth-devices -- the paired-device inventory (latest state).
router.get('/bluetooth-devices', requireRole(null), async (req, res) => {
  const parsed = parseBluetoothQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('bluetooth_devices')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('last_seen_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.deviceKey) query = query.eq('device_key', q.deviceKey);
  if (q.category) query = query.contains('categories', [q.category]);
  if (q.transport) query = query.eq('transport', q.transport);
  if (q.decision) query = query.eq('last_decision', q.decision);
  if (q.enforcement) query = query.eq('last_enforcement_status', q.enforcement);
  if (q.band) query = query.eq('risk_band', q.band);
  if (q.paired) query = query.eq('paired', q.paired);
  const { data, error, count } = await query;
  if (error) {
    console.error('[bluetooth-devices] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: redact(data || [], req.user.role), total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

// GET /api/bluetooth-device-events -- device events, newest first.
router.get('/bluetooth-device-events', requireRole(null), async (req, res) => {
  const parsed = parseBluetoothQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('bluetooth_device_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.deviceKey) query = query.eq('device_key', q.deviceKey);
  if (q.category) query = query.contains('categories', [q.category]);
  if (q.transport) query = query.eq('transport', q.transport);
  if (q.decision) query = query.eq('decision', q.decision);
  if (q.enforcement) query = query.eq('enforcement_status', q.enforcement);
  if (q.eventType) query = query.eq('event_type', q.eventType);
  if (q.band) query = query.eq('risk_band', q.band);
  if (q.from) query = query.gte('occurred_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('occurred_at', new Date(q.to).toISOString());
  const { data, error, count } = await query;
  if (error) {
    console.error('[bluetooth-device-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: redact(data || [], req.user.role), total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

module.exports = router;
module.exports.parseBluetoothQuery = parseBluetoothQuery;
module.exports.redact = redact;
