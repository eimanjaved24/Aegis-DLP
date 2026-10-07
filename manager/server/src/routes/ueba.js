// UEBA-Lite foundation API (read-only). See docs/ueba-foundation.md.
//
//   GET /api/ueba/events                -- events for all users in a window
//   GET /api/ueba/events/:userId        -- one user's events
//   GET /api/ueba/activity/:userId      -- one user's event counts per hour/day
//
// Auth: Supabase bearer token (requireAuth) + admin / auditor / super_admin
// (requireRole, which also enforces the MFA mandate for admin roles). This is
// stricter than the detection-log pages (any authenticated role) because
// these rows describe named people's behaviour. The `read_only` role gets 403.
//
// Time: `from`/`to` are ISO-8601 instants (UTC unless an offset is given),
// default the last 7 days, window capped at 90 days. All timestamps in
// responses are UTC ISO-8601.
//
// Pagination: keyset, not page numbers -- `limit` (default 100, max 500) and
// the opaque `next_cursor` from the previous response (null on the last
// page). Stable under concurrent inserts, and no deep-offset scans.

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const repo = require('../lib/ueba/repository');
const { DEFAULT_QUERY_RANGE_DAYS } = require('../lib/ueba/constants');

const router = express.Router();

const guard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];

function window(req) {
  const to = req.query.to !== undefined ? req.query.to : new Date().toISOString();
  const from = req.query.from !== undefined
    ? req.query.from
    : new Date(new Date(to).getTime() - DEFAULT_QUERY_RANGE_DAYS * 86400000).toISOString();
  return { from, to };
}

function fail(res, err, tag) {
  if (err instanceof repo.UebaInputError) return res.status(400).json({ error: err.message });
  console.error(`[ueba] ${tag} failed:`, err.message);
  return res.status(500).json({ error: 'internal error' });
}

async function eventsHandler(req, res, userId, tag) {
  try {
    const q = req.query;
    const result = await repo.listEvents({
      ...window(req),
      userId,
      category: q.category,
      eventType: q.event_type,
      deviceId: q.device_id,
      application: q.application,
      limit: q.limit,
      cursor: q.cursor,
    });
    return res.json(result);
  } catch (err) {
    return fail(res, err, tag);
  }
}

router.get('/ueba/events', ...guard, (req, res) =>
  eventsHandler(req, res, req.query.user_id, 'events'));

router.get('/ueba/events/:userId', ...guard, (req, res) =>
  eventsHandler(req, res, req.params.userId, 'events/:userId'));

router.get('/ueba/activity/:userId', ...guard, async (req, res) => {
  try {
    const result = await repo.activityBuckets({
      userId: req.params.userId,
      ...window(req),
      bucket: req.query.bucket,
      category: req.query.category,
      tz: req.query.tz,
    });
    return res.json(result);
  } catch (err) {
    return fail(res, err, 'activity/:userId');
  }
});

module.exports = router;
