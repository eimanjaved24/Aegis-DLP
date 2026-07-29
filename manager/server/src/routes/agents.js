const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { generateApiToken, hashApiToken } = require('../lib/token');
const { getClientIp } = require('../lib/ip');
const { resolveEffectivePolicies, computeResolvedHash } = require('../lib/policyResolver');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEARTBEAT_INTERVAL_SECONDS = Number(process.env.HEARTBEAT_INTERVAL_SECONDS || 30);
const POLICY_POLL_INTERVAL_SECONDS = Number(process.env.POLICY_POLL_INTERVAL_SECONDS || 60);

// Shared by every agent-facing route below the register call: resolves
// "Authorization: Bearer <token>" to an endpoint row via endpoint_secrets.
// Returns null (and has already written the error response) on failure, so
// callers can `if (!endpoint) return;`.
async function authenticateAgent(req, res) {
  const authHeader = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match) {
    res.status(401).json({ error: 'missing bearer token' });
    return null;
  }
  const tokenHash = hashApiToken(match[1].trim());

  const { data: secret, error: secretError } = await supabase
    .from('endpoint_secrets')
    .select('endpoint_id')
    .eq('api_token_hash', tokenHash)
    .maybeSingle();

  if (secretError) {
    console.error('[agents] token lookup failed:', secretError.message);
    res.status(500).json({ error: 'internal error' });
    return null;
  }
  if (!secret) {
    res.status(401).json({ error: 'invalid token' });
    return null;
  }

  const { data: endpoint, error: endpointError } = await supabase
    .from('endpoints')
    .select('id, group_id')
    .eq('id', secret.endpoint_id)
    .maybeSingle();

  if (endpointError || !endpoint) {
    console.error('[agents] endpoint lookup failed:', endpointError?.message || 'not found');
    res.status(500).json({ error: 'internal error' });
    return null;
  }

  return endpoint;
}

// POST /api/agents/register
// Called once by an agent on first startup (or if it lost its local
// config/token). Upserts the endpoint by device_guid and issues a fresh
// API token -- the only time the plaintext token is ever returned.
router.post('/register', async (req, res) => {
  const { hostname, os_version, agent_version, device_guid, logged_in_user, enrollment_code } =
    req.body || {};

  if (!hostname || typeof hostname !== 'string') {
    return res.status(400).json({ error: 'hostname is required' });
  }
  if (!device_guid || typeof device_guid !== 'string' || !UUID_RE.test(device_guid)) {
    return res.status(400).json({ error: 'device_guid must be a valid UUID' });
  }
  if (!enrollment_code || typeof enrollment_code !== 'string') {
    return res.status(400).json({ error: 'enrollment_code is required' });
  }

  const token = generateApiToken();
  const tokenHash = hashApiToken(token);
  const ip = getClientIp(req);

  const { data, error } = await supabase.rpc('register_agent', {
    p_hostname: hostname,
    p_os_version: os_version || null,
    p_agent_version: agent_version || null,
    p_device_guid: device_guid,
    p_ip_address: ip,
    p_logged_in_user: logged_in_user || null,
    p_enrollment_code: enrollment_code,
    p_api_token_hash: tokenHash,
  });

  if (error) {
    // register_agent() raises a plain-text exception for the enrollment
    // code failure modes; anything else is an unexpected server error.
    const msg = error.message || '';
    if (
      msg.includes('enrollment code is required') ||
      msg.includes('invalid enrollment code') ||
      msg.includes('enrollment code has already been used') ||
      msg.includes('enrollment code has expired')
    ) {
      return res.status(401).json({ error: msg });
    }
    console.error('[register] register_agent rpc failed:', error.message);
    return res.status(500).json({ error: 'failed to register endpoint' });
  }

  const endpoint = Array.isArray(data) ? data[0] : data;

  return res.status(200).json({
    token,
    endpoint_id: endpoint.id,
    heartbeat_interval_seconds: HEARTBEAT_INTERVAL_SECONDS,
  });
});

// POST /api/agents/heartbeat
// Requires "Authorization: Bearer <token>". Verifies the token hash
// against endpoint_secrets, then updates last_seen_at/ip_address/status.
router.post('/heartbeat', async (req, res) => {
  const authHeader = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match) {
    return res.status(401).json({ error: 'missing bearer token' });
  }
  const token = match[1].trim();
  const tokenHash = hashApiToken(token);

  const { data: secret, error: secretError } = await supabase
    .from('endpoint_secrets')
    .select('endpoint_id')
    .eq('api_token_hash', tokenHash)
    .maybeSingle();

  if (secretError) {
    console.error('[heartbeat] token lookup failed:', secretError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!secret) {
    return res.status(401).json({ error: 'invalid token' });
  }

  const { hostname, os_version, agent_version, logged_in_user } = req.body || {};
  const update = {
    status: 'online',
    last_seen_at: new Date().toISOString(),
    ip_address: getClientIp(req),
  };
  if (hostname) update.hostname = hostname;
  if (os_version) update.os_version = os_version;
  if (agent_version) update.agent_version = agent_version;
  // Explicitly allow clearing to null (no one logged in at the console),
  // so only an absent key -- not an empty/null value -- skips the update.
  if (logged_in_user !== undefined) update.logged_in_user = logged_in_user || null;

  const { error: updateError } = await supabase
    .from('endpoints')
    .update(update)
    .eq('id', secret.endpoint_id);

  if (updateError) {
    console.error('[heartbeat] update failed:', updateError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true, heartbeat_interval_seconds: HEARTBEAT_INTERVAL_SECONDS });
});

// GET /api/agents/policy
// Requires "Authorization: Bearer <token>". Resolves the effective (one
// per type, most-specific-wins) policy set for the calling endpoint --
// see policyResolver.js. resolved_hash is what the agent echoes back in
// POST /api/agents/policy/ack, and what sync-status compares against.
router.get('/policy', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { data: allPolicies, error } = await supabase.from('policies').select('*');
  if (error) {
    console.error('[policy] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const winners = resolveEffectivePolicies(allPolicies || [], endpoint);
  const resolvedHash = computeResolvedHash(winners);

  return res.status(200).json({
    policies: winners.map((p) => ({
      id: p.id,
      type: p.type,
      enabled: p.enabled,
      updated_at: p.updated_at,
    })),
    resolved_hash: resolvedHash,
    poll_interval_seconds: POLICY_POLL_INTERVAL_SECONDS,
  });
});

// POST /api/agents/policy/ack
// Requires "Authorization: Bearer <token>". Records that the calling
// endpoint has applied the given resolved policy set. `policy_ids` must be
// the effective policy ids the agent actually applied (i.e. exactly what
// the most recent GET /api/agents/policy returned) -- an id that isn't
// currently a resolution winner for this endpoint is rejected, since
// acking a policy that lost to a more specific override would make
// sync-status lie about what's actually in effect. An empty `policy_ids`
// array (nothing currently targets this endpoint) is a valid no-op.
router.post('/policy/ack', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { policy_ids: policyIds, resolved_hash: resolvedHash } = req.body || {};
  if (!Array.isArray(policyIds) || policyIds.some((id) => typeof id !== 'string' || !UUID_RE.test(id))) {
    return res.status(400).json({ error: 'policy_ids must be an array of policy id strings' });
  }
  if (!resolvedHash || typeof resolvedHash !== 'string') {
    return res.status(400).json({ error: 'resolved_hash is required' });
  }
  if (policyIds.length === 0) {
    return res.status(200).json({ ok: true, acknowledged: 0 });
  }

  const { data: allPolicies, error: policyError } = await supabase.from('policies').select('*');
  if (policyError) {
    console.error('[policy/ack] list failed:', policyError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const winners = resolveEffectivePolicies(allPolicies || [], endpoint);
  const winnerIds = new Set(winners.map((p) => p.id));
  const bogusId = policyIds.find((id) => !winnerIds.has(id));
  if (bogusId) {
    return res.status(409).json({
      error: `policy ${bogusId} is not currently effective for this endpoint -- fetch GET /api/agents/policy again`,
    });
  }

  const rows = policyIds.map((policyId) => ({
    endpoint_id: endpoint.id,
    policy_id: policyId,
    acknowledged_at: new Date().toISOString(),
    applied_hash: resolvedHash,
  }));

  const { error: upsertError } = await supabase
    .from('policy_acknowledgments')
    .upsert(rows, { onConflict: 'endpoint_id,policy_id' });

  if (upsertError) {
    console.error('[policy/ack] upsert failed:', upsertError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true, acknowledged: rows.length });
});

module.exports = router;
module.exports.authenticateAgent = authenticateAgent;
