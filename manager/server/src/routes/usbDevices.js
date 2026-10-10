const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { USB_CLASSES, USB_ACTIONS, USB_EVENT_TYPES, USB_ENFORCEMENT_STATUSES } = require('../lib/usbSecurity');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_KEY_RE = /^dev-[0-9a-f]{24}$/;
// Serial hashes identify one physical device; only the roles that can write
// policy (and so need them for rules) see them. Everyone sees the suffix.
const SERIAL_HASH_ROLES = new Set(['admin', 'super_admin']);

router.use(requireAuth);

// Validates the list query shared by both routes. Returns { error } or { value }.
function parseUsbQuery(query = {}) {
  const page = Math.max(1, Number(query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(query.pageSize) || 50));
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const v = {
    page, pageSize,
    endpointId: pick('endpoint_id'), deviceKey: pick('device_key'), deviceClass: pick('class'), decision: pick('decision'),
    enforcement: pick('enforcement_status'), eventType: pick('event_type'), present: pick('present'), from: pick('from'), to: pick('to'),
  };
  if (v.endpointId && !UUID_RE.test(v.endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (v.deviceKey && !DEVICE_KEY_RE.test(v.deviceKey)) return { error: 'device_key must be a device key' };
  if (v.deviceClass && !USB_CLASSES.includes(v.deviceClass)) return { error: `class must be one of: ${USB_CLASSES.join(', ')}` };
  if (v.decision && !USB_ACTIONS.includes(v.decision)) return { error: `decision must be one of: ${USB_ACTIONS.join(', ')}` };
  if (v.enforcement && !USB_ENFORCEMENT_STATUSES.includes(v.enforcement)) return { error: 'enforcement_status is not known' };
  if (v.eventType && !USB_EVENT_TYPES.includes(v.eventType)) return { error: `event_type must be one of: ${USB_EVENT_TYPES.join(', ')}` };
  if (v.present && !['true', 'false'].includes(v.present)) return { error: 'present must be true or false' };
  if (v.from && Number.isNaN(Date.parse(v.from))) return { error: 'from must be a valid date' };
  if (v.to && Number.isNaN(Date.parse(v.to))) return { error: 'to must be a valid date' };
  return { value: v };
}

function redact(rows, role) {
  if (SERIAL_HASH_ROLES.has(role)) return rows;
  return rows.map(({ serial_hash: _hidden, ...rest }) => rest);
}

// GET /api/usb-devices -- the device inventory: latest state per endpoint
// and device (present now or seen before), any authenticated role.
router.get('/usb-devices', requireRole(null), async (req, res) => {
  const parsed = parseUsbQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('usb_devices')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('last_seen_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.deviceKey) query = query.eq('device_key', q.deviceKey);
  if (q.deviceClass) query = query.contains('classes', [q.deviceClass]);
  if (q.decision) query = query.eq('last_decision', q.decision);
  if (q.enforcement) query = query.eq('last_enforcement_status', q.enforcement);
  if (q.present) query = query.eq('present', q.present === 'true');
  const { data, error, count } = await query;
  if (error) {
    console.error('[usb-devices] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: redact(data || [], req.user.role), total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

// GET /api/usb-device-events -- device lifecycle events, newest first.
router.get('/usb-device-events', requireRole(null), async (req, res) => {
  const parsed = parseUsbQuery(req.query);
  if (parsed.error) return res.status(400).json({ error: parsed.error });
  const q = parsed.value;
  const fromRow = (q.page - 1) * q.pageSize;
  let query = supabase
    .from('usb_device_events')
    .select('*, endpoints(hostname, display_name)', { count: 'exact' })
    .order('occurred_at', { ascending: false })
    .range(fromRow, fromRow + q.pageSize - 1);
  if (q.endpointId) query = query.eq('endpoint_id', q.endpointId);
  if (q.deviceKey) query = query.eq('device_key', q.deviceKey);
  if (q.deviceClass) query = query.contains('classes', [q.deviceClass]);
  if (q.decision) query = query.eq('decision', q.decision);
  if (q.enforcement) query = query.eq('enforcement_status', q.enforcement);
  if (q.eventType) query = query.eq('event_type', q.eventType);
  if (q.from) query = query.gte('occurred_at', new Date(q.from).toISOString());
  if (q.to) query = query.lte('occurred_at', new Date(q.to).toISOString());
  const { data, error, count } = await query;
  if (error) {
    console.error('[usb-device-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.json({ data: redact(data || [], req.user.role), total: count ?? 0, page: q.page, pageSize: q.pageSize });
});

module.exports = router;
module.exports.parseUsbQuery = parseUsbQuery;
module.exports.redact = redact;
