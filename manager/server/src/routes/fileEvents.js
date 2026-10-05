const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
// The ingest route's own validation sets -- the single source of these
// values (each mirrors a DB check constraint), so filters and the console's
// dropdowns can't drift from what's actually stored.
const { VALID_DETECTED_FILE_TYPES, VALID_CLASSIFICATIONS } = require('./agents');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
// 'copy' rows are classified by the database (migration 0027).
const VALID_EVENT_TYPES = new Set(['create', 'delete', 'rename', 'modify', 'move', 'copy']);
const VALID_LOCATION_TYPES = new Set(['desktop', 'downloads', 'documents', 'network_drive', 'usb']);

router.use(requireAuth);

// GET /api/file-events?page=1&pageSize=50&endpoint_id=...&event_type=...&location_type=...&from=...&to=...
// Any authenticated role can read (read_only+, same "requireRole(null)"
// pattern as GET /api/policies) -- this is a visibility feature, not a
// privileged one. No realtime here on purpose (unlike endpoints/policies):
// file event volume can be high, so this is a plain fetch, refreshed on
// demand, not a live subscription.
router.get('/file-events', requireRole(null), async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  const {
    endpoint_id: endpointId, event_type: eventType, location_type: locationType,
    detected_file_type: detectedFileType, from: fromDate, to: toDate,
  } = req.query;

  if (endpointId !== undefined && !UUID_RE.test(endpointId)) {
    return res.status(400).json({ error: 'endpoint_id must be a valid id' });
  }
  if (eventType !== undefined && !VALID_EVENT_TYPES.has(eventType)) {
    return res.status(400).json({ error: `event_type must be one of: ${[...VALID_EVENT_TYPES].join(', ')}` });
  }
  if (locationType !== undefined && !VALID_LOCATION_TYPES.has(locationType)) {
    return res.status(400).json({ error: `location_type must be one of: ${[...VALID_LOCATION_TYPES].join(', ')}` });
  }
  if (detectedFileType !== undefined && !VALID_DETECTED_FILE_TYPES.has(detectedFileType)) {
    return res.status(400).json({
      error: `detected_file_type must be one of: ${[...VALID_DETECTED_FILE_TYPES].join(', ')}`,
    });
  }
  if (fromDate !== undefined && Number.isNaN(Date.parse(fromDate))) {
    return res.status(400).json({ error: 'from must be a valid date' });
  }
  if (toDate !== undefined && Number.isNaN(Date.parse(toDate))) {
    return res.status(400).json({ error: 'to must be a valid date' });
  }

  // endpoints(...) embeds the related row via the file_events.endpoint_id
  // FK -- PostgREST resolves this automatically from the foreign key
  // (migration 0007), same idea as the endpoint join the frontend already
  // does client-side for the Policies page, just done here server-side
  // since this route (unlike policies) isn't read directly from Supabase
  // by the frontend.
  let query = supabase
    .from('file_events')
    .select('*, endpoints(hostname, display_name, logged_in_user)', { count: 'exact' })
    // A delete that's the origin half of a correlated move (migration
    // 0028) is represented by the move row itself -- shown once, not twice.
    .is('superseded_by', null)
    .order('occurred_at', { ascending: false })
    .range(from, to);

  if (endpointId) query = query.eq('endpoint_id', endpointId);
  if (eventType) query = query.eq('event_type', eventType);
  if (locationType) query = query.eq('location_type', locationType);
  if (detectedFileType) query = query.eq('detected_file_type', detectedFileType);
  if (fromDate) query = query.gte('occurred_at', new Date(fromDate).toISOString());
  if (toDate) query = query.lte('occurred_at', new Date(toDate).toISOString());

  const { data, error, count } = await query;

  if (error) {
    console.error('[file-events] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  // Each row's current sensitivity (migration 0033). A failed lookup never
  // fails the list -- the rows are still returned, flagged so the console
  // can say "unavailable" rather than "not scanned".
  let classificationsUnavailable = false;
  let latest = [];
  try {
    latest = await fetchLatestClassifications(data || []);
  } catch (err) {
    console.error('[file-events] classification lookup failed:', err.message);
    classificationsUnavailable = true;
  }
  return res.json({
    data: attachClassifications(data || [], latest),
    page,
    pageSize,
    total: count,
    ...(classificationsUnavailable && { classifications_unavailable: true }),
  });
});

// GET /api/file-events/filters -- the values the console's filter dropdowns
// offer, served from the backend's own validation sets (no second list in
// the frontend).
router.get('/file-events/filters', requireRole(null), (req, res) => {
  res.json({
    event_types: [...VALID_EVENT_TYPES],
    location_types: [...VALID_LOCATION_TYPES],
    detected_file_types: [...VALID_DETECTED_FILE_TYPES],
    classifications: [...VALID_CLASSIFICATIONS],
  });
});

// Paths a page of events needs a classification for: each row's own path,
// plus a rename/move's old path (the same content -- see attachClassifications).
function classificationLookupKeys(events) {
  const byEndpoint = new Map();
  for (const e of events) {
    if (!e.endpoint_id || e.event_type === 'delete') continue;
    const paths = byEndpoint.get(e.endpoint_id) || new Set();
    paths.add(e.file_path);
    if (e.old_path && (e.event_type === 'move' || e.event_type === 'rename')) paths.add(e.old_path);
    byEndpoint.set(e.endpoint_id, paths);
  }
  return byEndpoint;
}

// Windows paths can be long; keep each PostgREST `in.(...)` list (a query
// string) to a bounded size.
const CLASSIFICATION_PATH_CHUNK = 40;

async function fetchLatestClassifications(events) {
  const rows = [];
  for (const [endpointId, pathSet] of classificationLookupKeys(events)) {
    const paths = [...pathSet];
    for (let i = 0; i < paths.length; i += CLASSIFICATION_PATH_CHUNK) {
      const { data, error } = await supabase
        .from('file_classifications_latest')
        .select('endpoint_id, file_path, classification, finding_count, max_risk_score, bulk, scan_trigger, classified_at')
        .eq('endpoint_id', endpointId)
        .in('file_path', paths.slice(i, i + CLASSIFICATION_PATH_CHUNK));
      if (error) throw new Error(error.message);
      rows.push(...(data || []));
    }
  }
  return rows;
}

// Adds `classification` to each event: the latest scan of its path on its
// endpoint, or -- for a rename/move with none at the new path -- the latest
// scan of its old path, marked inherited_from (moving a file doesn't change
// its content, and the agent doesn't re-scan a move that keeps a scanned
// extension). null = never scanned. Deletes get none: the file is gone.
// Matching is by endpoint AND path -- never across endpoints.
function attachClassifications(events, latestRows) {
  // "|" cannot appear in a Windows path, so the key is unambiguous.
  const index = new Map(latestRows.map((r) => [`${r.endpoint_id}|${r.file_path}`, r]));
  const find = (endpointId, path) => (path ? index.get(`${endpointId}|${path}`) : undefined);
  return events.map((e) => {
    if (e.event_type === 'delete') return { ...e, classification: null };
    const own = find(e.endpoint_id, e.file_path);
    const inherited = !own && (e.event_type === 'move' || e.event_type === 'rename') ? find(e.endpoint_id, e.old_path) : undefined;
    const hit = own || inherited;
    return {
      ...e,
      classification: hit
        ? {
          level: hit.classification,
          finding_count: hit.finding_count,
          max_risk_score: hit.max_risk_score,
          bulk: hit.bulk,
          scan_trigger: hit.scan_trigger,
          classified_at: hit.classified_at,
          ...(inherited && { inherited_from: e.old_path }),
        }
        : null,
    };
  });
}

module.exports = router;
// For tests (test/fileEventsQuery.test.js); the router is still the default export.
module.exports.VALID_EVENT_TYPES = VALID_EVENT_TYPES;
module.exports.attachClassifications = attachClassifications;
module.exports.classificationLookupKeys = classificationLookupKeys;
