// Security Intelligence API (central engine, Phase 8). Read-only.
//
//   GET /api/central/overview            processing health: backlog, failures, latency, attribution, correlation, incidents
//   GET /api/central/timeline            unified event timeline (keyset paginated)
//   GET /api/central/events/:id          one event: classification reasons, enrichment, groups, incident, UEBA reference
//   GET /api/central/incidents           correlated incidents (keyset paginated)
//   GET /api/central/incidents/:id       one correlated incident with its evidence and explanation
//   GET /api/central/failures            rejected rows and stages that last reported an error
//
// Auth: Supabase bearer token (requireAuth) + admin / auditor / super_admin (requireRole, which also
// enforces the MFA mandate for admin roles). read_only gets 403: these rows name people.
// The data comes from the canonical_soc_* functions (migration 0082), which only the service role can run.

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { supabase } = require('../lib/supabaseClient');
const { SOURCE_MODULES, SEVERITIES } = require('../lib/central/constants');
const { canonicalUserIdForQuery } = require('../lib/ueba/identity');

const router = express.Router();
const guard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MODULES = new Set(SOURCE_MODULES);
const ATTRIBUTIONS = new Set(['confirmed', 'inferred', 'device_level', 'unresolved']);
const STATUSES = new Set(['open', 'investigating', 'resolved', 'false_positive']);
// What to_jsonb() writes for a timestamptz (and ISO-8601 with Z).
const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}:\d{2})$/;
const MAX_WINDOW_MS = 30 * 86400000;

class InputError extends Error {}

function oneOf(value, allowed, name) {
  if (value === undefined || value === '') return null;
  if (typeof value !== 'string' || !allowed.has(value)) throw new InputError(`${name} is not one of: ${[...allowed].join(', ')}`);
  return value;
}
function uuid(value, name) {
  if (value === undefined || value === '') return null;
  if (typeof value !== 'string' || !UUID_RE.test(value)) throw new InputError(`${name} must be a UUID`);
  return value;
}
// User ids are stored in canonical form (lower case), so "CORP\Alice" must find "corp\alice".
function userId(value) {
  if (value === undefined || value === '') return null;
  const id = typeof value === 'string' ? canonicalUserIdForQuery(value) : null;
  if (!id) throw new InputError('user_id is not valid');
  return id;
}
function instant(value, name) {
  const t = Date.parse(value);
  if (typeof value !== 'string' || Number.isNaN(t)) throw new InputError(`${name} must be an ISO-8601 time`);
  return new Date(t);
}
function limitOf(value, def, max) {
  if (value === undefined) return def;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > max) throw new InputError(`limit must be an integer from 1 to ${max}`);
  return n;
}
function decodeCursor(value) {
  if (value === undefined || value === '') return { ts: null, id: null };
  try {
    const o = JSON.parse(Buffer.from(String(value), 'base64url').toString('utf8'));
    if (typeof o.t !== 'string' || !TIMESTAMP_RE.test(o.t) || Number.isNaN(Date.parse(o.t)) || !UUID_RE.test(o.i)) throw new Error('bad');
    // As the database wrote it: a JavaScript Date keeps milliseconds only, and cutting the
    // microseconds off skips the other rows of that millisecond on the next page.
    return { ts: o.t, id: o.i };
  } catch (_) {
    throw new InputError('cursor is not valid');
  }
}
const encodeCursor = (ts, id) => Buffer.from(JSON.stringify({ t: ts, i: id }), 'utf8').toString('base64url');

async function call(res, tag, fn, args, shape) {
  const { data, error } = await supabase.rpc(fn, args);
  if (error) {
    console.error(`[central] ${tag} failed:`, error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return shape(data);
}
function fail(res, err) {
  if (err instanceof InputError) return res.status(400).json({ error: err.message });
  console.error('[central] request failed:', err.message);
  return res.status(500).json({ error: 'internal error' });
}

// The overview reads a whole day of events, so its result is kept for a minute and
// shared by everybody who asks meanwhile. Its two heavier tables are loaded on their
// own: when one is too slow it is named in "unavailable" and the rest is still shown.
const OVERVIEW_TTL_MS = 60 * 1000;
let overview = null; // { at, promise }

async function loadOverview() {
  const rpc = async (fn, args = {}) => {
    const { data, error } = await supabase.rpc(fn, args);
    if (error) throw Object.assign(new Error(error.message), { code: error.code });
    return data;
  };
  let core;
  try {
    core = await rpc('canonical_soc_overview_core');
  } catch (err) {
    // Migration 0086 is not applied yet: the function does not exist.
    if (err.code === 'PGRST202' || err.code === '42883') return rpc('canonical_soc_overview');
    throw err;
  }
  const result = { ...core, sources: [], ueba_link: [], unavailable: [] };
  const since = { p_since: new Date(Date.now() - 86400000).toISOString() };
  for (const [part, fn] of [['sources', 'canonical_sync_status'], ['ueba_link', 'canonical_ueba_link_status']]) {
    try {
      result[part] = (await rpc(fn, since)) || []; // one after the other, to go easy on the database
    } catch (err) {
      console.error(`[central] overview ${part} failed:`, err.message);
      result.unavailable.push(part);
    }
  }
  return result;
}

router.get('/central/overview', ...guard, async (req, res) => {
  try {
    if (!overview || Date.now() - overview.at > OVERVIEW_TTL_MS) {
      const entry = { at: Date.now(), promise: loadOverview() };
      overview = entry;
      // A failure or an incomplete result is not kept, so "Try again" really tries again.
      const forget = () => { if (overview === entry) overview = null; };
      entry.promise.then((r) => { if (r.unavailable?.length) forget(); }, forget);
    }
    return res.json(await overview.promise);
  } catch (err) {
    console.error('[central] overview failed:', err.message);
    return res.status(500).json({ error: 'The overview could not be loaded. The database may be busy; try again in a minute.' });
  }
});
router.clearOverviewCache = () => { overview = null; }; // for tests

router.get('/central/timeline', ...guard, async (req, res) => {
  try {
    const q = req.query;
    const to = q.to !== undefined ? instant(q.to, 'to') : new Date();
    const from = q.from !== undefined ? instant(q.from, 'from') : new Date(to.getTime() - 86400000);
    if (from > to) throw new InputError('from must not be after to');
    if (to - from > MAX_WINDOW_MS) throw new InputError('the window is limited to 30 days');
    const limit = limitOf(q.limit, 100, 200);
    const cursor = decodeCursor(q.cursor);
    const args = {
      p_from: from.toISOString(), p_to: to.toISOString(), p_endpoint: uuid(q.endpoint_id, 'endpoint_id'),
      p_user_id: userId(q.user_id),
      p_source_module: oneOf(q.source_module, MODULES, 'source_module'), p_min_severity: oneOf(q.min_severity, new Set(SEVERITIES), 'min_severity'),
      p_attribution: oneOf(q.attribution, ATTRIBUTIONS, 'attribution'), p_after_ts: cursor.ts, p_after_id: cursor.id, p_limit: limit + 1,
    };
    return await call(res, 'timeline', 'canonical_soc_timeline', args, (rows) => {
      const list = Array.isArray(rows) ? rows : [];
      const page = list.slice(0, limit);
      const last = page[page.length - 1];
      return res.json({ data: page, next_cursor: list.length > limit && last ? encodeCursor(last.event_timestamp, last.event_id) : null });
    });
  } catch (err) { return fail(res, err); }
});

router.get('/central/events/:id', ...guard, async (req, res) => {
  try {
    const id = uuid(req.params.id, 'id');
    return await call(res, 'event', 'canonical_soc_event', { p_event_id: id }, (data) => (data ? res.json(data) : res.status(404).json({ error: 'event not found' })));
  } catch (err) { return fail(res, err); }
});

router.get('/central/incidents', ...guard, async (req, res) => {
  try {
    const q = req.query;
    const limit = limitOf(q.limit, 50, 100);
    const cursor = decodeCursor(q.cursor);
    const args = {
      p_status: oneOf(q.status, STATUSES, 'status'), p_min_severity: oneOf(q.min_severity, new Set(SEVERITIES), 'min_severity'),
      p_after_ts: cursor.ts, p_after_id: cursor.id, p_limit: limit + 1,
    };
    return await call(res, 'incidents', 'canonical_soc_incidents', args, (rows) => {
      const list = Array.isArray(rows) ? rows : [];
      const page = list.slice(0, limit);
      const last = page[page.length - 1];
      return res.json({ data: page, next_cursor: list.length > limit && last ? encodeCursor(last.created_at, last.incident_id) : null });
    });
  } catch (err) { return fail(res, err); }
});

router.get('/central/incidents/:id', ...guard, async (req, res) => {
  try {
    const id = uuid(req.params.id, 'id');
    return await call(res, 'incident', 'canonical_soc_incident', { p_incident_id: id }, (data) => (data ? res.json(data) : res.status(404).json({ error: 'correlated incident not found' })));
  } catch (err) { return fail(res, err); }
});

router.get('/central/failures', ...guard, async (req, res) => {
  try {
    const limit = limitOf(req.query.limit, 50, 200);
    return await call(res, 'failures', 'canonical_soc_failures', { p_limit: limit }, (data) => res.json(data));
  } catch (err) { return fail(res, err); }
});

module.exports = router;
