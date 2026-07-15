const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { generateApiToken, hashApiToken } = require('../lib/token');
const { getClientIp } = require('../lib/ip');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEARTBEAT_INTERVAL_SECONDS = Number(process.env.HEARTBEAT_INTERVAL_SECONDS || 30);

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

module.exports = router;
