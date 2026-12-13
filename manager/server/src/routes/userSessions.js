// User activity monitoring (migration 0058), read side for the UEBA screen.
//
//   GET /api/ueba/sessions   -- Windows logon sessions in a window
//     user_id      canonical UEBA user id (DOMAIN\user, any case)
//     device_id    endpoint id
//     from, to     ISO-8601; default last 7 days, at most 90 days
//     limit        1..200 (default 50); cursor = previous next_cursor
//
// Auth: admin / auditor / super_admin with the MFA rule (requireRole), the
// same rule as every UEBA route and as the table's RLS; read_only gets 403.
// Rows carry metadata only: times, state, counters, durations. A session the
// agent found already open has started_at = null (start_confidence
// 'inferred'); a session that ended unobserved has ended_at = null. Neither is
// ever filled in with a guess.

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { supabase } = require('../lib/supabaseClient');
const { canonicalUserIdForQuery, UUID_RE } = require('../lib/ueba/identity');

const router = express.Router();
const guard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];

const COLUMNS = [
  'endpoint_id', 'session_key', 'windows_session_id', 'user_sid', 'user_name', 'session_kind',
  'started_at', 'start_confidence', 'first_seen_at', 'ended_at', 'end_status', 'end_reason',
  'state', 'state_at', 'last_event_at', 'lock_count', 'unlock_count', 'disconnect_count', 'reconnect_count',
  'idle_seconds', 'app_foreground_seconds', 'duration_seconds',
];

class InputError extends Error {}

function parseQuery(q, now = new Date()) {
  const to = q.to !== undefined ? new Date(q.to) : now;
  const from = q.from !== undefined ? new Date(q.from) : new Date(to.getTime() - 7 * 86400000);
  if (Number.isNaN(to.getTime()) || Number.isNaN(from.getTime())) throw new InputError('from and to must be ISO-8601 instants');
  if (to <= from) throw new InputError('to must be after from');
  if (to - from > 90 * 86400000) throw new InputError('time range may not exceed 90 days');
  let userId = null;
  if (q.user_id !== undefined && q.user_id !== '') {
    userId = canonicalUserIdForQuery(String(q.user_id));
    if (!userId) throw new InputError('user_id is not valid');
  }
  let deviceId = null;
  if (q.device_id !== undefined && q.device_id !== '') {
    if (!UUID_RE.test(String(q.device_id))) throw new InputError('device_id must be a valid id');
    deviceId = String(q.device_id).toLowerCase();
  }
  let limit = 50;
  if (q.limit !== undefined && q.limit !== '') {
    limit = Number(q.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 200) throw new InputError('limit must be an integer from 1 to 200');
  }
  let cursor = null;
  if (q.cursor) {
    try {
      cursor = JSON.parse(Buffer.from(String(q.cursor), 'base64url').toString('utf8'));
    } catch {
      throw new InputError('cursor is not valid');
    }
    if (!cursor || typeof cursor.t !== 'string' || Number.isNaN(Date.parse(cursor.t)) || !UUID_RE.test(String(cursor.k))) {
      throw new InputError('cursor is not valid');
    }
  }
  return { from: from.toISOString(), to: to.toISOString(), userId, deviceId, limit, cursor };
}

async function listSessions(client, query, now) {
  const p = parseQuery(query, now);
  const { data, error } = await client.rpc('user_sessions_list', {
    p_from: p.from, p_to: p.to, p_user_id: p.userId, p_endpoint_id: p.deviceId, p_limit: p.limit,
    p_before_ts: p.cursor ? p.cursor.t : null, p_before_key: p.cursor ? p.cursor.k : null,
  });
  if (error) throw new Error(error.message);
  const rows = (data || []).map((r) => Object.fromEntries(COLUMNS.map((c) => [c, r[c] === undefined ? null : r[c]])));
  const last = rows[rows.length - 1];
  return {
    data: rows,
    limit: p.limit,
    from: p.from,
    to: p.to,
    next_cursor: rows.length === p.limit && last
      ? Buffer.from(JSON.stringify({ t: last.first_seen_at, k: last.session_key })).toString('base64url') : null,
  };
}

router.get('/ueba/sessions', ...guard, async (req, res) => {
  try {
    return res.json(await listSessions(supabase, req.query));
  } catch (err) {
    if (err instanceof InputError) return res.status(400).json({ error: err.message });
    console.error('[ueba] sessions failed:', err.message);
    return res.status(500).json({ error: 'internal error' });
  }
});

module.exports = router;
module.exports.listSessions = listSessions;
module.exports.parseQuery = parseQuery;
module.exports.InputError = InputError;
