// UEBA-Lite Round 3: agent liveness ledger.
//
// endpoints.last_seen_at / endpoint_health only ever hold the LATEST heartbeat,
// so after the fact nothing proves the agent was running on a given day. This
// writes one row per endpoint per UTC hour (ueba_endpoint_liveness, 0046) from
// the heartbeat route. Baselines use it to tell a verified quiet day from a
// telemetry gap. Evidence accumulates from deployment on; it is never backfilled.
//
// clipboard_monitored records whether the clipboard policy
// (monitor_clipboard / block_sensitive_clipboard) was effective for the
// endpoint when the ledger row was written, reusing the same resolver the
// agent's policy endpoint uses.
//
// Cost: at most one policy lookup + one tiny upsert per endpoint per hour per
// manager process (an in-memory per-hour guard skips the other ~hundreds of
// heartbeats). Best-effort: it never throws and never fails a heartbeat.

const { supabase: defaultClient } = require('../supabaseClient');
const { resolveEffectivePolicies } = require('../policyResolver');

const CLIPBOARD_POLICY_TYPES = new Set(['monitor_clipboard', 'block_sensitive_clipboard']);
const HOUR_MS = 3600 * 1000;
const MAX_CACHE = 50000;
// After a failed write (migration not applied, database down) an endpoint is
// not retried for this long: otherwise every heartbeat (30 s) would repeat the
// policy lookup and log the same error.
const RETRY_MS = 5 * 60 * 1000;

const defaultCache = new Map();
const retryKey = (endpointId) => `${endpointId}#retry`;

function remember(cache, key, value) {
  if (cache.size >= MAX_CACHE) cache.clear();
  cache.set(key, value);
}

async function clipboardPolicyActive(endpointId, client) {
  const { data: endpoint, error: endpointError } = await client
    .from('endpoints').select('id, group_id').eq('id', endpointId).maybeSingle();
  if (endpointError || !endpoint) return false;
  const { data: policies, error } = await client.from('policies').select('*');
  if (error) return false;
  return resolveEffectivePolicies(policies || [], endpoint)
    .some((p) => CLIPBOARD_POLICY_TYPES.has(p.type) && p.enabled === true);
}

// -> true if a ledger row was written, false if skipped or failed.
async function recordHeartbeat(endpointId, options = {}) {
  const client = options.client || defaultClient;
  const cache = options.cache || defaultCache;
  const now = options.now || new Date();
  try {
    const hour = Math.floor(now.getTime() / HOUR_MS);
    if (cache.get(endpointId) === hour) return false;
    if (now.getTime() < (cache.get(retryKey(endpointId)) || 0)) return false;
    const clipboard = await clipboardPolicyActive(endpointId, client);
    const { error } = await client.rpc('ueba_liveness_record', {
      p_endpoint_id: endpointId,
      p_at: now.toISOString(),
      p_clipboard: clipboard,
    });
    if (error) {
      console.error('[ueba-liveness] record failed:', error.message);
      remember(cache, retryKey(endpointId), now.getTime() + RETRY_MS);
      return false;
    }
    cache.delete(retryKey(endpointId));
    remember(cache, endpointId, hour);
    return true;
  } catch (err) {
    console.error('[ueba-liveness] record failed:', err.message);
    remember(cache, retryKey(endpointId), now.getTime() + RETRY_MS);
    return false;
  }
}

// Removes ledger rows past retention. Best-effort; returns rows deleted.
async function pruneLiveness({ retentionDays = 100, now = new Date(), client = defaultClient } = {}) {
  try {
    const before = new Date(now.getTime() - retentionDays * 24 * HOUR_MS);
    const { data, error } = await client.rpc('ueba_liveness_prune', { p_before: before.toISOString() });
    if (error) { console.error('[ueba-liveness] prune failed:', error.message); return 0; }
    return Number(data) || 0;
  } catch (err) {
    console.error('[ueba-liveness] prune failed:', err.message);
    return 0;
  }
}

module.exports = { recordHeartbeat, pruneLiveness, CLIPBOARD_POLICY_TYPES, RETRY_MS };
