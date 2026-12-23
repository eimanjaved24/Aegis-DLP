// Canonical user/device identity for UEBA events.
//
// user_id: the event's own Windows account name ("DOMAIN\user", as resolved
// by the agent's LoggedInUserResolver), trimmed and lower-cased so
// "ACME\Alice" and "acme\alice " are one person. Never derived from
// endpoints.logged_in_user -- that is who is logged in NOW, and attributing
// past events to it would misattribute (see migration 0023). Print events are
// the exception in form only: the spooler gives no domain, so ingestion completes
// the event's own name with it (lib/printIdentity.js).

const { QUALITY_FLAGS } = require('./constants');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_USER_ID_LEN = 256;

// Built-in Windows service identities. Activity attributed to them is the
// machine, not a person, so it must not feed a person's behaviour.
const SERVICE_ACCOUNTS = new Set([
  'system', 'local service', 'network service',
  'nt authority\\system', 'nt authority\\local service', 'nt authority\\network service',
]);

// -> { userId, identitySource, flags }
function normalizeUserId(raw) {
  if (typeof raw !== 'string') {
    return { userId: null, identitySource: 'unresolved', flags: [QUALITY_FLAGS.USER_UNRESOLVED] };
  }
  const cleaned = raw.replace(/\s+/g, ' ').trim().toLowerCase();
  if (!cleaned || cleaned.length > MAX_USER_ID_LEN) {
    return { userId: null, identitySource: 'unresolved', flags: [QUALITY_FLAGS.USER_UNRESOLVED] };
  }
  if (SERVICE_ACCOUNTS.has(cleaned)) {
    return {
      userId: null,
      identitySource: 'unresolved',
      flags: [QUALITY_FLAGS.USER_UNRESOLVED, QUALITY_FLAGS.SERVICE_ACCOUNT],
    };
  }
  return { userId: cleaned, identitySource: 'event', flags: [] };
}

// Windows account SID, as reported by the agent from a token. Service and
// window-manager / font-driver accounts are never a person.
const SID_RE = /^S-1-[0-9]{1,14}(-[0-9]{1,10}){1,15}$/;
const SERVICE_SID_RE = /^S-1-5-(18|19|20)$|^S-1-5-(90|96)-/;

// -> { sid, service }. sid null when absent or malformed.
function normalizeSid(raw) {
  if (typeof raw !== 'string' || !SID_RE.test(raw.trim())) return { sid: null, service: false };
  const sid = raw.trim().toUpperCase();
  return { sid, service: SERVICE_SID_RE.test(sid) };
}

// -> { deviceId, flags }. The endpoint id is kept as recorded; whether that
// endpoint still exists is not checked here (history outlives the device).
function normalizeDeviceId(raw) {
  if (typeof raw === 'string' && UUID_RE.test(raw)) {
    return { deviceId: raw.toLowerCase(), flags: [] };
  }
  return { deviceId: null, flags: [QUALITY_FLAGS.DEVICE_UNKNOWN] };
}

// Canonicalises a user id supplied to an API (path or query) the same way
// stored ids were canonicalised, so lookups match. null if unusable.
function canonicalUserIdForQuery(raw) {
  const r = normalizeUserId(raw);
  return r.userId;
}

module.exports = { normalizeUserId, normalizeDeviceId, normalizeSid, canonicalUserIdForQuery, UUID_RE };
