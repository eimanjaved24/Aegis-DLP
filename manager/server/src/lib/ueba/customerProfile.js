// UEBA-Lite Round 3: customer profile access -- the generic event contract.
//
// Aegis does NOT currently produce customer/profile access telemetry: no source
// table, no agent collector, no customer-management module records it. So
// there is nothing to read here, and nothing in this file fabricates events.
// What exists is the CONTRACT an upstream module must satisfy, plus the
// validated, privacy-preserving entry point that module calls:
//
//   ingestCustomerProfileAccess(events, options)
//
// Until something calls it, the customer_profile_access baseline reports
// status 'unavailable' / telemetry 'no_source' -- never "zero accesses".
//
// Input event (one per profile access):
//   event_id     string 1..64, unique per upstream event (idempotency key)
//   occurred_at  ISO-8601 instant of the access
//   user         account that accessed the profile (same form as other UEBA
//                sources: DOMAIN\user); omitted/blank -> 'unresolved'
//   outcome      'success' | 'failed' (optional; omitted -> unknown)
//   profile_ref  opaque customer/profile identifier (optional). It is hashed
//                with a server-side key IMMEDIATELY; the raw value is never
//                stored or logged, and baselines keep only distinct counts and
//                an access-frequency histogram.
//   operation    'view' | 'search' | 'export' | 'edit' | 'other' (optional)
//   device_id    endpoint UUID the access came from (optional)
//
// Requires UEBA_PROFILE_HASH_KEY (>= 16 chars). Without it ingestion refuses:
// an unkeyed hash of a low-entropy identifier would be reversible.

const crypto = require('crypto');
const { supabase: defaultClient } = require('../supabaseClient');
const { NORMALIZER_VERSION } = require('./constants');
const { normalizeUserId, normalizeDeviceId } = require('./identity');
const { resolveOccurredAt, parseInstant } = require('./timestamps');

const OUTCOMES = new Set(['success', 'failed']);
const OPERATIONS = new Set(['view', 'search', 'export', 'edit', 'other']);
const MAX_BATCH = 1000;

class ProfileHashKeyError extends Error {}

function getKey(env = process.env) {
  const key = env.UEBA_PROFILE_HASH_KEY;
  if (typeof key !== 'string' || key.length < 16) {
    throw new ProfileHashKeyError('UEBA_PROFILE_HASH_KEY must be set (>= 16 characters) to ingest customer profile events');
  }
  return key;
}

// Keyed, truncated (128-bit) pseudonym of a profile reference.
function hashProfileRef(raw, key) {
  return crypto.createHmac('sha256', key).update(String(raw)).digest('hex').slice(0, 32);
}

// Pure. -> { ok: true, event } | { ok: false, reason, sourceEventId }
function normalizeCustomerProfileAccess(input, { key, now = new Date() } = {}) {
  const e = input && typeof input === 'object' ? input : {};
  const sourceEventId = typeof e.event_id === 'string' ? e.event_id.trim().slice(0, 64) : '';
  if (!sourceEventId) return { ok: false, reason: 'missing_event_id', sourceEventId: null };
  if (!parseInstant(e.occurred_at)) return { ok: false, reason: 'invalid_occurred_at', sourceEventId };

  const flags = new Set();
  // The upstream clock is the only clock: no ingest fallback, so a bad time is
  // flagged by resolveOccurredAt and the event is rejected if unusable.
  const time = resolveOccurredAt(e.occurred_at, null, now);
  time.flags.forEach((f) => flags.add(f));
  if (!time.occurredAt) return { ok: false, reason: 'no_usable_timestamp', sourceEventId };

  const identity = normalizeUserId(typeof e.user === 'string' ? e.user : null);
  identity.flags.forEach((f) => flags.add(f));
  const device = normalizeDeviceId(e.device_id);
  device.flags.forEach((f) => flags.add(f));

  let outcome = null;
  if (e.outcome !== undefined && e.outcome !== null) {
    if (!OUTCOMES.has(e.outcome)) return { ok: false, reason: 'invalid_outcome', sourceEventId };
    outcome = e.outcome === 'success';
  }
  const operation = e.operation === undefined || e.operation === null ? null : String(e.operation);
  if (operation !== null && !OPERATIONS.has(operation)) return { ok: false, reason: 'invalid_operation', sourceEventId };

  let profileId = null;
  if (typeof e.profile_ref === 'string' && e.profile_ref.trim() !== '') {
    profileId = hashProfileRef(e.profile_ref.trim(), key);
  } else {
    flags.add('profile_id_missing');
  }

  return {
    ok: true,
    event: {
      user_id: identity.userId,
      identity_source: identity.identitySource,
      device_id: device.deviceId,
      occurred_at: time.occurredAt,
      source_event_id: sourceEventId,
      customer_profile_id: profileId,
      success: outcome,
      metadata: operation ? { operation } : {},
      quality_flags: [...flags].sort(),
      normalizer_version: NORMALIZER_VERSION,
    },
  };
}

// -> { received, inserted, rejected, rejected_reasons: {reason: count} }
// Idempotent: re-sending the same event_id inserts nothing. Logs counts only.
async function ingestCustomerProfileAccess(events, options = {}) {
  const client = options.client || defaultClient;
  if (!Array.isArray(events)) throw new TypeError('events must be an array');
  if (events.length > MAX_BATCH) throw new RangeError(`at most ${MAX_BATCH} events per call`);
  const key = options.key === undefined ? getKey() : getKey({ UEBA_PROFILE_HASH_KEY: options.key });
  const rows = [];
  const reasons = {};
  for (const raw of events) {
    const r = normalizeCustomerProfileAccess(raw, { key, now: options.now });
    if (r.ok) rows.push(r.event);
    else reasons[r.reason] = (reasons[r.reason] || 0) + 1;
  }
  let inserted = 0;
  if (rows.length > 0) {
    const { data, error } = await client.rpc('ueba_ingest_profile_events', { p_events: rows });
    if (error) throw new Error(`profile ingest failed: ${error.message}`);
    inserted = Number(data?.inserted || 0);
  }
  const rejected = events.length - rows.length;
  if (rejected > 0) console.warn(`[ueba-profile] rejected ${rejected} malformed event(s): ${JSON.stringify(reasons)}`);
  return { received: events.length, inserted, rejected, rejected_reasons: reasons };
}

module.exports = {
  normalizeCustomerProfileAccess, ingestCustomerProfileAccess, hashProfileRef, ProfileHashKeyError, OUTCOMES, OPERATIONS,
};
