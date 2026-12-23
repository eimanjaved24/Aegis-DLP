// Read side of the UEBA foundation: bounded queries over ueba_events,
// through the SQL functions of migration 0044 (the service-role client is
// the only caller). Retrieval and counting only -- baseline statistics
// belong to later rounds.
//
// Every query needs a time window of at most MAX_QUERY_RANGE_DAYS and a
// page size of at most MAX_PAGE_SIZE, so no call is unbounded.

const { supabase: defaultClient } = require('../supabaseClient');
const {
  ACTIVITY_CATEGORIES, MAX_QUERY_RANGE_DAYS, MAX_PAGE_SIZE, DEFAULT_PAGE_SIZE,
} = require('./constants');
const { canonicalUserIdForQuery, UUID_RE } = require('./identity');

// Thrown for caller mistakes; the routes turn these into HTTP 400.
class UebaInputError extends Error {}

function parseRange(from, to) {
  const f = new Date(from);
  const t = new Date(to);
  if (from === undefined || from === null || Number.isNaN(f.getTime())) throw new UebaInputError('from must be a valid date');
  if (to === undefined || to === null || Number.isNaN(t.getTime())) throw new UebaInputError('to must be a valid date');
  if (t <= f) throw new UebaInputError('to must be after from');
  if (t - f > MAX_QUERY_RANGE_DAYS * 86400000) {
    throw new UebaInputError(`time range may not exceed ${MAX_QUERY_RANGE_DAYS} days`);
  }
  return { from: f.toISOString(), to: t.toISOString() };
}

function checkCategory(category) {
  if (category !== undefined && category !== null && !ACTIVITY_CATEGORIES.includes(category)) {
    throw new UebaInputError(`category must be one of: ${ACTIVITY_CATEGORIES.join(', ')}`);
  }
}

function checkLimit(limit) {
  if (limit === undefined || limit === null) return DEFAULT_PAGE_SIZE;
  const n = Number(limit);
  if (!Number.isInteger(n) || n < 1) throw new UebaInputError('limit must be a positive integer');
  return Math.min(n, MAX_PAGE_SIZE);
}

const TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d{1,6})?(Z|[+-]\d{2}(:?\d{2})?)$/;

// Opaque keyset cursor: where the previous page ended (occurred_at, event_id).
function encodeCursor(row) {
  return Buffer.from(JSON.stringify({ t: row.occurred_at, i: row.event_id })).toString('base64url');
}
function decodeCursor(cursor) {
  try {
    const { t, i } = JSON.parse(Buffer.from(String(cursor), 'base64url').toString('utf8'));
    // Kept verbatim: cutting the microseconds off would skip rows on the next page
    // (same rule as decodeTimeCursor in api/readModel.js).
    if (typeof t !== 'string' || !TIMESTAMP_RE.test(t) || Number.isNaN(Date.parse(t)) || !UUID_RE.test(i)) throw new Error('bad');
    return { ts: t, id: i };
  } catch (_) {
    throw new UebaInputError('cursor is not valid');
  }
}

// Lists events, newest first.
// opts: { from, to, userId?, category?, eventType?, deviceId?, application?, limit?, cursor? }
// userId undefined = all users; a value is canonicalised like stored ids.
async function listEvents(opts, client = defaultClient) {
  const { from, to } = parseRange(opts.from, opts.to);
  checkCategory(opts.category);
  const limit = checkLimit(opts.limit);

  let userId = null;
  if (opts.userId !== undefined && opts.userId !== null) {
    userId = canonicalUserIdForQuery(opts.userId);
    if (!userId) throw new UebaInputError('userId is not valid');
  }
  if (opts.deviceId !== undefined && opts.deviceId !== null && !UUID_RE.test(opts.deviceId)) {
    throw new UebaInputError('device_id must be a valid id');
  }
  if (opts.eventType !== undefined && opts.eventType !== null && !/^[a-z0-9_]+\.[a-z0-9_]+$/.test(opts.eventType)) {
    throw new UebaInputError('event_type is not valid');
  }
  const cursor = opts.cursor ? decodeCursor(opts.cursor) : null;

  const { data, error } = await client.rpc('ueba_list_events', {
    p_from: from,
    p_to: to,
    p_user_id: userId,
    p_category: opts.category || null,
    p_event_type: opts.eventType || null,
    p_device_id: opts.deviceId || null,
    p_application: opts.application ? String(opts.application).slice(0, 260) : null,
    p_limit: limit,
    p_before_ts: cursor ? cursor.ts : null,
    p_before_id: cursor ? cursor.id : null,
  });
  if (error) throw new Error(error.message);

  const rows = data || [];
  return {
    data: rows,
    limit,
    from,
    to,
    next_cursor: rows.length === limit ? encodeCursor(rows[rows.length - 1]) : null,
  };
}

// Convenience views over one category, for later baseline code.
const forCategory = (category) => (userId, range, opts = {}, client = defaultClient) =>
  listEvents({ ...opts, ...range, userId, category }, client);

const applicationActivity = forCategory('application_usage');
const fileActivity = forCategory('file_access');
const clipboardActivity = forCategory('clipboard_activity');
const customerProfileAccess = forCategory('customer_profile_access');

// Event counts per hour or day per category for one user. tz is an IANA zone
// (default UTC); buckets are aligned to that zone's local hour/day.
async function activityBuckets({
  userId, from, to, bucket = 'hour', category, tz = 'UTC',
}, client = defaultClient) {
  const range = parseRange(from, to);
  checkCategory(category);
  if (bucket !== 'hour' && bucket !== 'day') throw new UebaInputError('bucket must be hour or day');
  const uid = canonicalUserIdForQuery(userId);
  if (!uid) throw new UebaInputError('userId is not valid');
  const maxDays = bucket === 'hour' ? 31 : 366;
  if (new Date(range.to) - new Date(range.from) > maxDays * 86400000) {
    throw new UebaInputError(`time range may not exceed ${maxDays} days for ${bucket} buckets`);
  }
  if (typeof tz !== 'string' || tz.length > 64 || !/^[A-Za-z0-9_+\-/]+$/.test(tz)) {
    throw new UebaInputError('tz must be an IANA time zone name');
  }

  const { data, error } = await client.rpc('ueba_activity_buckets', {
    p_user_id: uid, p_from: range.from, p_to: range.to, p_bucket: bucket, p_category: category || null, p_tz: tz,
  });
  if (error) {
    if (error.code === '22023') throw new UebaInputError(error.message);
    throw new Error(error.message);
  }
  return {
    data: (data || []).map((r) => ({
      bucket_start: r.bucket_start, activity_category: r.activity_category, event_count: Number(r.event_count),
    })),
    user_id: uid, bucket, tz, from: range.from, to: range.to,
  };
}

module.exports = {
  UebaInputError,
  listEvents,
  applicationActivity,
  fileActivity,
  clipboardActivity,
  customerProfileAccess,
  activityBuckets,
  parseRange,
  encodeCursor,
  decodeCursor,
};
