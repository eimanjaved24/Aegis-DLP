const express = require('express');
const {
  validateEnforcementResult, toEnforcementResultRow, isValidAckStatus, COMMAND_STATUSES, FINAL_COMMAND_STATUSES,
} = require('../lib/enforcement');
const { supabase } = require('../lib/supabaseClient');
const { generateApiToken, hashApiToken } = require('../lib/token');
const { getClientIp } = require('../lib/ip');
const { resolveEffectivePolicies, computeResolvedHash } = require('../lib/policyResolver');
const { contentHashOf, RESOLVED_HASH_VERSION } = require('../lib/policyHash');
const { PROVENANCE_KEYS, validatePolicyProvenance, provenanceColumns } = require('../lib/policyProvenance');
const { recordPlatform, recordUnsupportedPolicies } = require('../lib/endpointPlatform');
const { recordHeartbeat: recordUebaLiveness } = require('../lib/ueba/liveness');
const { PII_DETECTION_TYPES, CUSTOM_RULE_DETECTION_TYPES } = require('../lib/piiDetectionTypes');
const { registerLimiter, uninstallVerifyLimiter, tamperAlertLimiter } = require('../middleware/rateLimit');
const { validatePrintEventItem, toPrintRow } = require('../lib/printSecurity');
const { validateUsbEventItem, toUsbRow } = require('../lib/usbSecurity');
const {
  validateUserActivityEventItem, toUserActivityRow, MAX_EVENTS_PER_BATCH: MAX_USER_ACTIVITY_EVENTS_PER_BATCH,
  PROCESS_ATTRIBUTION_KEYS, USB_ATTRIBUTION_KEYS,
  validateProcessAttribution, processAttributionColumns, validateUsbAttribution, usbAttributionColumns,
} = require('../lib/userActivity');
const { validateBluetoothEventItem, toBluetoothRow } = require('../lib/bluetoothSecurity');
const { recordBluetoothRisk, recordRisk } = require('../lib/ueba/risk/eventRiskStore');
const { completePrintUsers } = require('../lib/printIdentity');
const { validateScreenshotEventItem, toScreenshotRow } = require('../lib/screenshotSecurity');
const { validateWebcamEventItem, toWebcamRow, MAX_EVENTS_PER_BATCH: MAX_WEBCAM_EVENTS_PER_BATCH } = require('../lib/webcamSecurity');
const { validateEmailDlpEventItem, toEmailDlpRow, MAX_EVENTS_PER_BATCH: MAX_EMAIL_DLP_EVENTS_PER_BATCH } = require('../lib/emailDlp');
const { validateNetworkEventItem, toNetworkRow, validateNetworkHealth, toNetworkHealthRow } = require('../lib/networkMonitoring');
const {
  isPhase1Event, validateBrowserUploadEventItem: validatePhase1BrowserUploadEvent, toBrowserUploadRow, toLegacyBrowserUploadRow,
  validateExtensionStatus,
} = require('../lib/browserUploadSecurity');
const {
  MAX_EVENTS_PER_BATCH: MAX_TEXT_FINDING_EVENTS_PER_BATCH,
  validateClipboardEventItem,
  validateScreenTextEventItem,
  toClipboardRow,
  toScreenTextRow,
} = require('../lib/textFindingEvents');

const router = express.Router();

// Splits the user-attribution fields (migration 0058) off an agent event so
// a module validator that refuses unknown fields still sees the shape it
// knows. Returns [rest, picked].
function splitKeys(item, keys) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return [item, {}];
  const rest = {};
  const picked = {};
  for (const [k, v] of Object.entries(item)) (keys.includes(k) ? picked : rest)[k] = v;
  return [rest, picked];
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEARTBEAT_INTERVAL_SECONDS = Number(process.env.HEARTBEAT_INTERVAL_SECONDS || 30);
const POLICY_POLL_INTERVAL_SECONDS = Number(process.env.POLICY_POLL_INTERVAL_SECONDS || 60);

// What an agent may report. 'copy' is deliberately absent: it's derived by
// the database from file_hash + history (migration 0027), never claimed by
// an agent.
const VALID_FILE_EVENT_TYPES = new Set(['create', 'delete', 'rename', 'modify', 'move']);
const VALID_LOCATION_TYPES = new Set(['desktop', 'downloads', 'documents', 'network_drive', 'usb']);
// Hard cap on events accepted per call -- the agent is expected to flush
// well under this (see FileActivityWatcher's batch size default), this is
// just a backstop against one oversized/malformed request.
const MAX_FILE_EVENTS_PER_BATCH = 1000;

const VALID_BROWSER_UPLOAD_CONFIDENCE_LEVELS = new Set(['low', 'medium', 'high']);
// Same backstop reasoning as MAX_FILE_EVENTS_PER_BATCH -- the agent is
// expected to flush well under this (see BrowserUploadDetector's batch
// size default).
const MAX_BROWSER_UPLOAD_EVENTS_PER_BATCH = 1000;

// PII / sensitive-data discovery -- mirrors the browser-upload constants
// above, same batch-ingest reasoning. See migration 0022 for the
// pii_scan_events check constraints this validates against.
// The detection types themselves come from lib/piiDetectionTypes.js (the
// one list shared with the policy validator, the console filter and the
// clipboard/screen-text ingest; migration 0034 restates it in SQL).
const VALID_PII_DETECTION_TYPES = new Set(PII_DETECTION_TYPES);
const MAX_PII_SCAN_EVENTS_PER_BATCH = 1000;

const VALID_PHISHING_URL_MATCH_TYPES = new Set(['blocklist', 'typosquat', 'ml', 'email_model', 'ml_suspicious']);
const VALID_PHISHING_SOURCES = new Set(['browser', 'email']);
const EMAIL_HASH_RE = /^[0-9a-f]{64}$/;
const VALID_PHISHING_RISK_BANDS = ['low', 'medium', 'high', 'critical'];
// Mirrors phishing_url_events_scores (migration 0035).
function phishingRiskBand(risk) {
  if (risk >= 75) return 'critical';
  if (risk >= 50) return 'high';
  if (risk >= 25) return 'medium';
  return 'low';
}
const MAX_PHISHING_EVIDENCE_ITEMS = 16;
const MAX_PHISHING_EVIDENCE_BYTES = 8192;
const EVIDENCE_CODE_RE = /^[a-z_]+(?::[a-z0-9_]+)?$/;
// Same backstop reasoning as the other per-batch caps above -- the agent
// is expected to flush well under this (see PhishingUrlDetector's batch
// size default).
const MAX_PHISHING_URL_EVENTS_PER_BATCH = 1000;

// Shared by every agent-facing route below the register call: resolves
// "Authorization: Bearer <token>" to an endpoint row via endpoint_secrets.
// Returns null (and has already written the error response) on failure, so
// callers can `if (!endpoint) return;`.
// An agent can report events under a policy that was deleted after its last
// policy sync (its queue holds them). The policy_id column references
// policies, so one such row made the whole batch fail; the agent then re-sent
// the same batch forever and no later event of that kind arrived. Unknown
// policy ids are stored as null, as "on delete set null" does for rows
// already stored.
async function withKnownPolicies(rows) {
  const ids = [...new Set(rows.map((r) => r.policy_id).filter(Boolean))];
  if (ids.length === 0) return rows;
  const { data, error } = await supabase.from('policies').select('id').in('id', ids);
  if (error || !Array.isArray(data)) return rows; // the insert reports the real failure
  const known = new Set(data.map((p) => p.id));
  return rows.map((r) => (r.policy_id && !known.has(r.policy_id) ? { ...r, policy_id: null } : r));
}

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
router.post('/register', registerLimiter, async (req, res) => {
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
  await recordPlatform(endpoint.id, req.body);

  return res.status(200).json({
    token,
    endpoint_id: endpoint.id,
    heartbeat_interval_seconds: HEARTBEAT_INTERVAL_SECONDS,
  });
});

// POST /api/agents/heartbeat -- unchanged from main except the best-effort UEBA
// liveness ledger write below (migration 0046).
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

  const {
    hostname,
    os_version,
    agent_version,
    logged_in_user,
    cpu_usage_percent: cpuUsagePercent,
    ram_usage_percent: ramUsagePercent,
    disk_usage_percent: diskUsagePercent,
    uptime_seconds: uptimeSeconds,
  } = req.body || {};
  const update = {
    status: 'online',
    last_seen_at: new Date().toISOString(),
    ip_address: getClientIp(req),
  };
  if (hostname) update.hostname = hostname;
  if (os_version) update.os_version = os_version;
  if (agent_version) update.agent_version = agent_version;
  if (logged_in_user !== undefined) update.logged_in_user = logged_in_user || null;

  const { error: updateError } = await supabase
    .from('endpoints')
    .update(update)
    .eq('id', secret.endpoint_id);

    if (updateError) {
      console.error('[heartbeat] update failed:', updateError.message);
      return res.status(500).json({ error: 'internal error' });
    }

  if (
    cpuUsagePercent !== undefined ||
    ramUsagePercent !== undefined ||
    diskUsagePercent !== undefined ||
    uptimeSeconds !== undefined
  ) {
    const { error: healthError } = await supabase
      .from('endpoint_health')
      .upsert(
        {
          endpoint_id: secret.endpoint_id,
          cpu_usage_percent: cpuUsagePercent ?? null,
          ram_usage_percent: ramUsagePercent ?? null,
          disk_usage_percent: diskUsagePercent ?? null,
          uptime_seconds: uptimeSeconds ?? 0,
          updated_at: new Date().toISOString(),
        },
        { onConflict: 'endpoint_id' }
      );

    if (healthError) {
      console.error('[heartbeat] health upsert failed:', healthError.message);
    }
  }

  // Platform and capabilities (migration 0091); written only when they change.
  await recordPlatform(secret.endpoint_id, req.body);

  // Evidence the agent was running (one row per endpoint per hour). Not awaited:
  // it can never delay or fail a heartbeat, and it swallows its own errors.
  void recordUebaLiveness(secret.endpoint_id);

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
      // Provenance for the agent's policy decisions (migration 0059): the
      // policy's version number and its content hash. Older agents ignore them.
      version: Number.isInteger(p.version) ? p.version : null,
      content_hash: contentHashOf(p),
      // Only meaningful for block_file_copy (null for every other type) --
      // included unconditionally since it's harmless for types that don't
      // use it, same as this route omits target_type/target_id, which the
      // agent also never needs to see (resolution already happened here).
      extensions: p.extensions ?? null,
      // Only meaningful for pii_discovery (null for every other type),
      // same unconditional-inclusion reasoning as extensions above. This
      // is the ONLY field that turns file content scanning on at all --
      // see FileActivityWatcher.TryScanForPii on the agent, which treats
      // a missing/null discovery_config (or no pii_discovery winner, or
      // enabled=false) as "never scan", not "scan with defaults".
      discovery_config: p.discovery_config ?? null,
      // Only meaningful for detect_phishing_url (migration 0035); null =
      // every phishing setting at its default.
      phishing_config: p.phishing_config ?? null,
      // Only meaningful for monitor_clipboard / block_sensitive_clipboard
      // (migration 0037); null = every clipboard setting at its default.
      // Clipboard security reads nothing else -- not discovery_config.
      clipboard_config: p.clipboard_config ?? null,
      // Only meaningful for monitor_printing / block_sensitive_printing
      // (migration 0038); null = every print setting at its default.
      print_config: p.print_config ?? null,
      // Only meaningful for monitor_usb_devices / block_usb_devices
      // (migration 0039); null = every USB setting at its default.
      usb_config: p.usb_config ?? null,
      // Only meaningful for monitor_bluetooth_devices / block_bluetooth_devices
      // (migration 0040); null = every Bluetooth setting at its default.
      bluetooth_config: p.bluetooth_config ?? null,
      // Only meaningful for monitor_browser_uploads (migration 0041); null =
      // every browser upload setting at its default.
      browser_upload_config: p.browser_upload_config ?? null,
      // Only meaningful for monitor_network (migration 0043); null = every
      // network monitoring setting at its default.
      network_config: p.network_config ?? null,
      // Only meaningful for monitor_screenshots / block_screenshots
      // (migration 0056); null = every screenshot setting at its default
      // (detection only, nothing enforced).
      screenshot_config: p.screenshot_config ?? null,
      // Only meaningful for monitor_user_activity (migration 0058); null =
      // every user activity setting at its default.
      user_activity_config: p.user_activity_config ?? null,
      // Only meaningful for monitor_webcam (migration 0067); null = every
      // webcam setting at its default (log-only).
      webcam_config: p.webcam_config ?? null,
      // Only meaningful for email_dlp (migration 0074); null = every email
      // DLP setting at its default.
      email_dlp_config: p.email_dlp_config ?? null,
    })),
    resolved_hash: resolvedHash,
    // Format of resolved_hash (lib/policyHash.js). Agents treat the hash as
    // opaque; the first poll after the switch from v1 re-applies once.
    hash_version: RESOLVED_HASH_VERSION,
    poll_interval_seconds: POLICY_POLL_INTERVAL_SECONDS,
  });
});

// POST /api/agents/policy/ack. unsupported_policies (optional) lists the
// effective policies the agent cannot carry out on its platform; they are
// recorded on the endpoint and never count as acknowledged.
router.post('/policy/ack', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { policy_ids: policyIds, resolved_hash: resolvedHash, unsupported_policies: unsupportedPolicies } = req.body || {};
  if (!Array.isArray(policyIds) || policyIds.some((id) => typeof id !== 'string' || !UUID_RE.test(id))) {
    return res.status(400).json({ error: 'policy_ids must be an array of policy id strings' });
  }
  if (!resolvedHash || typeof resolvedHash !== 'string') {
    return res.status(400).json({ error: 'resolved_hash is required' });
  }
  if (policyIds.length === 0 && !Array.isArray(unsupportedPolicies)) {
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

  await recordUnsupportedPolicies(endpoint.id, unsupportedPolicies, winners);
  if (policyIds.length === 0) {
    return res.status(200).json({ ok: true, acknowledged: 0 });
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

// Validates one item of the `events` array against the file_events check
// constraints (migration 0007). Returns an error string, or null if valid.
function validateFileEventItem(item, index) {
  if (!item || typeof item !== 'object') {
    return `events[${index}] must be an object`;
  }
  const { event_type: eventType, file_path: filePath, file_name: fileName, location_type: locationType, occurred_at: occurredAt } =
    item;

  if (!eventType || !VALID_FILE_EVENT_TYPES.has(eventType)) {
    return `events[${index}].event_type must be one of: ${[...VALID_FILE_EVENT_TYPES].join(', ')}`;
  }
  if (!filePath || typeof filePath !== 'string') {
    return `events[${index}].file_path is required`;
  }
  if (!fileName || typeof fileName !== 'string') {
    return `events[${index}].file_name is required`;
  }
  if (!locationType || !VALID_LOCATION_TYPES.has(locationType)) {
    return `events[${index}].location_type must be one of: ${[...VALID_LOCATION_TYPES].join(', ')}`;
  }
  if (!occurredAt || Number.isNaN(Date.parse(occurredAt))) {
    return `events[${index}].occurred_at must be a valid timestamp`;
  }
  if (item.extension !== undefined && item.extension !== null && typeof item.extension !== 'string') {
    return `events[${index}].extension must be a string or null`;
  }
  if (
    item.file_size_bytes !== undefined &&
    item.file_size_bytes !== null &&
    (typeof item.file_size_bytes !== 'number' || item.file_size_bytes < 0)
  ) {
    return `events[${index}].file_size_bytes must be a non-negative number or null`;
  }
  // user_name / old_path (migration 0023) are optional: agents built
  // before they existed omit them, and those batches must keep flowing.
  if (item.user_name !== undefined && item.user_name !== null && typeof item.user_name !== 'string') {
    return `events[${index}].user_name must be a string or null`;
  }
  if (item.old_path !== undefined && item.old_path !== null) {
    if (typeof item.old_path !== 'string' || item.old_path === '') {
      return `events[${index}].old_path must be a non-empty string or null`;
    }
    // Mirrors file_events_old_path_check: only a rename/move has a
    // previous path, so a create/modify/delete carrying one is malformed.
    if (!OLD_PATH_EVENT_TYPES.has(eventType)) {
      return `events[${index}].old_path is only allowed for rename/move events`;
    }
  }
  // file_hash (migration 0026) is optional too: older agents omit it, and
  // the agent sends null whenever a file couldn't be hashed. Mirrors
  // file_events_file_hash_check: SHA-256 as 64 lowercase hex characters,
  // and never on a delete (the file is gone, so any value would be invented).
  if (item.file_hash !== undefined && item.file_hash !== null) {
    if (typeof item.file_hash !== 'string' || !SHA256_HEX.test(item.file_hash)) {
      return `events[${index}].file_hash must be a SHA-256 as 64 lowercase hex characters, or null`;
    }
    if (eventType === 'delete') {
      return `events[${index}].file_hash is not allowed on a delete event`;
    }
  }
  // detected_file_type (migration 0029): optional; exactly the set the
  // agent's FileTypeDetector can report, and never on a delete.
  if (item.detected_file_type !== undefined && item.detected_file_type !== null) {
    if (typeof item.detected_file_type !== 'string' || !VALID_DETECTED_FILE_TYPES.has(item.detected_file_type)) {
      return `events[${index}].detected_file_type must be one of: ${[...VALID_DETECTED_FILE_TYPES].join(', ')}, or null`;
    }
    if (eventType === 'delete') {
      return `events[${index}].detected_file_type is not allowed on a delete event`;
    }
  }
  // file_created_at (migration 0032): the file's own creation time, used as
  // move evidence. Optional; never on a delete (nothing left to stat).
  if (item.file_created_at !== undefined && item.file_created_at !== null) {
    if (typeof item.file_created_at !== 'string' || Number.isNaN(Date.parse(item.file_created_at))) {
      return `events[${index}].file_created_at must be a valid timestamp or null`;
    }
    if (eventType === 'delete') {
      return `events[${index}].file_created_at is not allowed on a delete event`;
    }
  }
  // hash_skip_reason (migration 0032): why there is no file_hash. Mirrors
  // file_events_hash_skip_reason_check.
  if (item.hash_skip_reason !== undefined && item.hash_skip_reason !== null) {
    if (!VALID_HASH_SKIP_REASONS.has(item.hash_skip_reason)) {
      return `events[${index}].hash_skip_reason must be one of: ${[...VALID_HASH_SKIP_REASONS].join(', ')}, or null`;
    }
    if (eventType === 'delete') {
      return `events[${index}].hash_skip_reason is not allowed on a delete event`;
    }
    if (item.file_hash !== undefined && item.file_hash !== null) {
      return `events[${index}].hash_skip_reason is only allowed when file_hash is null`;
    }
  }
  // source_path is set only by the database's copy classification
  // (migration 0027) -- an agent supplying one is claiming a copy it can't.
  if (item.source_path !== undefined && item.source_path !== null) {
    return `events[${index}].source_path is derived by the manager and must not be sent`;
  }

  return null;
}

const OLD_PATH_EVENT_TYPES = new Set(['rename', 'move']);
const SHA256_HEX = /^[0-9a-f]{64}$/;
// Mirrors file_events_hash_skip_reason_check (migration 0032).
const VALID_HASH_SKIP_REASONS = new Set([
  'gone', 'too_large', 'locked', 'access_denied', 'changed_while_hashing', 'disabled', 'error',
]);
// Mirrors file_events_detected_file_type_check (migration 0029).
const VALID_DETECTED_FILE_TYPES = new Set([
  'empty', 'text', 'csv', 'json', 'pdf', 'png', 'jpeg', 'gif',
  'zip', 'docx', 'xlsx', 'pptx', 'ole2', 'exe', 'dll', 'unknown',
]);

// POST /api/agents/file-events -- body shape unchanged from main apart
// from the optional user_name/old_path fields (migration 0023) and
// file_hash (migration 0026).
router.post('/file-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_FILE_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_FILE_EVENTS_PER_BATCH} per batch` });
  }

  for (let i = 0; i < events.length; i++) {
    const validationError = validateFileEventItem(events[i], i);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const rows = events.map((item) => ({
    endpoint_id: endpoint.id,
    event_type: item.event_type,
    file_path: item.file_path,
    file_name: item.file_name,
    extension: item.extension || null,
    location_type: item.location_type,
    file_size_bytes: item.file_size_bytes ?? null,
    occurred_at: item.occurred_at,
    user_name: item.user_name ?? null,
    old_path: item.old_path ?? null,
    file_hash: item.file_hash ?? null,
    detected_file_type: item.detected_file_type ?? null,
    file_created_at: item.file_created_at ?? null,
    hash_skip_reason: item.hash_skip_reason ?? null,
  }));

  const { error } = await supabase.from('file_events').insert(rows);

  if (error) {
    console.error('[file-events] batch insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  await recordRisk(supabase, 'file', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

const MAX_PRINT_EVENTS_PER_BATCH = 1000;

function validateBrowserUploadEventItem(item, index) {
  if (!item || typeof item !== 'object') {
    return `events[${index}] must be an object`;
  }
  const {
    browser_process_name: browserProcessName,
    browser_process_id: browserProcessId,
    confidence,
    notes,
    occurred_at: occurredAt,
  } = item;

  if (!browserProcessName || typeof browserProcessName !== 'string') {
    return `events[${index}].browser_process_name is required`;
  }
  if (!Number.isInteger(browserProcessId) || browserProcessId < 0) {
    return `events[${index}].browser_process_id must be a non-negative integer`;
  }
  if (!confidence || !VALID_BROWSER_UPLOAD_CONFIDENCE_LEVELS.has(confidence)) {
    return `events[${index}].confidence must be one of: ${[...VALID_BROWSER_UPLOAD_CONFIDENCE_LEVELS].join(', ')}`;
  }
  if (!notes || typeof notes !== 'string') {
    return `events[${index}].notes is required -- every detection must explain why it got its confidence tier`;
  }
  if (!occurredAt || Number.isNaN(Date.parse(occurredAt))) {
    return `events[${index}].occurred_at must be a valid timestamp`;
  }
  if (item.selected_file_path !== undefined && item.selected_file_path !== null && typeof item.selected_file_path !== 'string') {
    return `events[${index}].selected_file_path must be a string or null`;
  }
  if (item.selected_file_name !== undefined && item.selected_file_name !== null && typeof item.selected_file_name !== 'string') {
    return `events[${index}].selected_file_name must be a string or null`;
  }
  if (
    item.selected_file_extension !== undefined &&
    item.selected_file_extension !== null &&
    typeof item.selected_file_extension !== 'string'
  ) {
    return `events[${index}].selected_file_extension must be a string or null`;
  }
  if (
    item.corroborating_domain !== undefined &&
    item.corroborating_domain !== null &&
    typeof item.corroborating_domain !== 'string'
  ) {
    return `events[${index}].corroborating_domain must be a string or null`;
  }

  return null;
}

// Validates one item of the `events` array against the pii_scan_events
// check constraints (migration 0022). Returns an error string, or null if
// valid. Same shape/strictness as validateBrowserUploadEventItem above.
function validatePiiScanEventItem(item, index) {
  if (!item || typeof item !== 'object') {
    return `events[${index}] must be an object`;
  }
  const {
    detection_type: detectionType,
    rule_name: ruleName,
    masked_value: maskedValue,
    confidence,
    risk_score: riskScore,
    file_path: filePath,
    file_name: fileName,
    location_type: locationType,
    policy_id: policyId,
    occurred_at: occurredAt,
  } = item;

  if (!detectionType || !VALID_PII_DETECTION_TYPES.has(detectionType)) {
    return `events[${index}].detection_type must be one of: ${[...VALID_PII_DETECTION_TYPES].join(', ')}`;
  }
  if (CUSTOM_RULE_DETECTION_TYPES.includes(detectionType)) {
    if (!ruleName || typeof ruleName !== 'string') {
      return `events[${index}].rule_name is required when detection_type is "${detectionType}"`;
    }
  } else if (ruleName !== undefined && ruleName !== null && typeof ruleName !== 'string') {
    return `events[${index}].rule_name must be a string or null`;
  }
  if (!maskedValue || typeof maskedValue !== 'string') {
    return `events[${index}].masked_value is required`;
  }
  if (typeof confidence !== 'number' || confidence < 0 || confidence > 1) {
    return `events[${index}].confidence must be a number between 0 and 1`;
  }
  if (!Number.isInteger(riskScore) || riskScore < 0 || riskScore > 100) {
    return `events[${index}].risk_score must be an integer between 0 and 100`;
  }
  if (
    item.has_checksum !== undefined && item.has_checksum !== null && typeof item.has_checksum !== 'boolean'
  ) {
    return `events[${index}].has_checksum must be a boolean`;
  }
  if (
    item.checksum_valid !== undefined && item.checksum_valid !== null && typeof item.checksum_valid !== 'boolean'
  ) {
    return `events[${index}].checksum_valid must be a boolean`;
  }
  if (!filePath || typeof filePath !== 'string') {
    return `events[${index}].file_path is required`;
  }
  if (!fileName || typeof fileName !== 'string') {
    return `events[${index}].file_name is required`;
  }
  if (item.extension !== undefined && item.extension !== null && typeof item.extension !== 'string') {
    return `events[${index}].extension must be a string or null`;
  }
  if (!locationType || !VALID_LOCATION_TYPES.has(locationType)) {
    return `events[${index}].location_type must be one of: ${[...VALID_LOCATION_TYPES].join(', ')}`;
  }
  if (policyId !== undefined && policyId !== null && !UUID_RE.test(policyId)) {
    return `events[${index}].policy_id must be a valid id or null`;
  }
  if (!occurredAt || Number.isNaN(Date.parse(occurredAt))) {
    return `events[${index}].occurred_at must be a valid timestamp`;
  }
  // content_source (migration 0030) is optional: older agents omit it.
  if (item.content_source !== undefined && item.content_source !== null && !VALID_PII_CONTENT_SOURCES.has(item.content_source)) {
    return `events[${index}].content_source must be one of: ${[...VALID_PII_CONTENT_SOURCES].join(', ')}, or null`;
  }
  // scan_trigger (migration 0033) is optional: older agents omit it.
  if (item.scan_trigger !== undefined && item.scan_trigger !== null && !VALID_SCAN_TRIGGERS.has(item.scan_trigger)) {
    return `events[${index}].scan_trigger must be one of: ${[...VALID_SCAN_TRIGGERS].join(', ')}, or null`;
  }
  // event_id (migration 0034) is optional: older agents omit it.
  if (item.event_id !== undefined && item.event_id !== null && (typeof item.event_id !== 'string' || !UUID_RE.test(item.event_id))) {
    return `events[${index}].event_id must be a valid id or null`;
  }

  return null;
}

// Mirrors pii_scan_events_content_source_check (migration 0030).
const VALID_PII_CONTENT_SOURCES = new Set(['text', 'docx', 'xlsx', 'pdf']);
// Mirrors the scan_trigger checks (migration 0033).
const VALID_SCAN_TRIGGERS = new Set(['on_change', 'on_demand']);
// Mirrors file_classifications_classification_check (migration 0033).
const VALID_CLASSIFICATIONS = new Set(['public', 'internal', 'confidential', 'restricted']);
const FINDING_CLASSIFICATIONS = new Set(['confidential', 'restricted']);
const MAX_FILE_CLASSIFICATIONS_PER_BATCH = 1000;

// Validates one item of the `classifications` array against the
// file_classifications check constraints (migration 0033). Returns an error
// string, or null if valid. The level must agree with the findings it is
// derived from (see the migration's header) -- the same rule the table
// enforces, checked here for a clear per-field message.
function validateFileClassificationItem(item, index) {
  const at = `classifications[${index}]`;
  if (!item || typeof item !== 'object' || Array.isArray(item)) {
    return `${at} must be an object`;
  }
  if (!item.file_path || typeof item.file_path !== 'string') {
    return `${at}.file_path is required`;
  }
  if (!item.file_name || typeof item.file_name !== 'string') {
    return `${at}.file_name is required`;
  }
  if (item.extension !== undefined && item.extension !== null && typeof item.extension !== 'string') {
    return `${at}.extension must be a string or null`;
  }
  if (!VALID_LOCATION_TYPES.has(item.location_type)) {
    return `${at}.location_type must be one of: ${[...VALID_LOCATION_TYPES].join(', ')}`;
  }
  if (!VALID_CLASSIFICATIONS.has(item.classification)) {
    return `${at}.classification must be one of: ${[...VALID_CLASSIFICATIONS].join(', ')}`;
  }
  if (!Number.isInteger(item.finding_count) || item.finding_count < 0) {
    return `${at}.finding_count must be a non-negative integer`;
  }
  const hasFindings = item.finding_count > 0;
  if (FINDING_CLASSIFICATIONS.has(item.classification) !== hasFindings) {
    return `${at}.classification ${item.classification} does not match finding_count ${item.finding_count}`;
  }
  const risk = item.max_risk_score ?? null;
  if (hasFindings ? !(Number.isInteger(risk) && risk >= 0 && risk <= 100) : risk !== null) {
    return hasFindings
      ? `${at}.max_risk_score must be an integer between 0 and 100 when there are findings`
      : `${at}.max_risk_score must be null when there are no findings`;
  }
  if (item.bulk !== undefined && item.bulk !== null && typeof item.bulk !== 'boolean') {
    return `${at}.bulk must be a boolean`;
  }
  if (item.bulk === true && !hasFindings) {
    return `${at}.bulk requires findings`;
  }
  if (item.policy_id !== undefined && item.policy_id !== null && !UUID_RE.test(item.policy_id)) {
    return `${at}.policy_id must be a valid id or null`;
  }
  if (!VALID_SCAN_TRIGGERS.has(item.scan_trigger)) {
    return `${at}.scan_trigger must be one of: ${[...VALID_SCAN_TRIGGERS].join(', ')}`;
  }
  if (item.content_source !== undefined && item.content_source !== null && !VALID_PII_CONTENT_SOURCES.has(item.content_source)) {
    return `${at}.content_source must be one of: ${[...VALID_PII_CONTENT_SOURCES].join(', ')}, or null`;
  }
  if (!item.classified_at || typeof item.classified_at !== 'string' || Number.isNaN(Date.parse(item.classified_at))) {
    return `${at}.classified_at must be a valid timestamp`;
  }
  return null;
}

// POST /api/agents/file-classifications
// Requires "Authorization: Bearer <token>". Batch ingest of one summary per
// completed PII discovery scan (migration 0033), including clean files --
// what the console's Sensitivity column reads. Same gating story as
// /pii-scan-events: the agent only scans (and so only sends these) under an
// active pii_discovery policy. The endpoint is always the authenticated
// one, never taken from the body.
router.post('/file-classifications', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;
  const { classifications } = req.body || {};
  if (!Array.isArray(classifications)) {
    return res.status(400).json({ error: 'classifications must be an array' });
  }
  if (classifications.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (classifications.length > MAX_FILE_CLASSIFICATIONS_PER_BATCH) {
    return res.status(400).json({ error: `classifications must not exceed ${MAX_FILE_CLASSIFICATIONS_PER_BATCH} per batch` });
  }
  for (let i = 0; i < classifications.length; i++) {
    const validationError = validateFileClassificationItem(classifications[i], i);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }
  const rows = classifications.map((item) => ({
    endpoint_id: endpoint.id,
    file_path: item.file_path,
    file_name: item.file_name,
    extension: item.extension || null,
    location_type: item.location_type,
    classification: item.classification,
    finding_count: item.finding_count,
    max_risk_score: item.max_risk_score ?? null,
    bulk: item.bulk ?? false,
    policy_id: item.policy_id || null,
    scan_trigger: item.scan_trigger,
    content_source: item.content_source ?? null,
    classified_at: item.classified_at,
  }));
  const { error } = await supabase.from('file_classifications').insert(await withKnownPolicies(rows));
  if (error) {
    console.error('[file-classifications] batch insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/print-events
// Requires "Authorization: Bearer <token>". Print job events (lib/
// printSecurity.js): the 0012 shape from older agents (blocked / attempted,
// inserted as before) and print-security events (migration 0038: allowed,
// blocked or attempted, with destination, inspection, masked findings, risk,
// decision and enforcement outcome), ingested idempotently by event_id so a
// re-sent batch never duplicates a row or an incident. Rows are converted to
// incidents + alerts by incidentize_print_event.
router.post('/print-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_PRINT_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_PRINT_EVENTS_PER_BATCH} per batch` });
  }

  // Decision provenance (0060) is validated apart from the event itself.
  const split = events.map((e) => splitKeys(e, PROVENANCE_KEYS));
  for (let i = 0; i < events.length; i++) {
    const validationError = validatePrintEventItem(split[i][0], i) || validatePolicyProvenance(split[i][1], `events[${i}]`);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const rows = await completePrintUsers(supabase, endpoint.id,
    split.map(([item, provenance]) => ({ ...toPrintRow(endpoint.id, item), ...provenanceColumns(provenance) })));
  const legacyRows = rows.filter((r) => !r.event_id);
  const securityRows = rows.filter((r) => r.event_id);

  if (legacyRows.length > 0) {
    const { error } = await supabase.from('print_events').insert(legacyRows);
    if (error) {
      console.error('[print-events] batch insert failed:', error.message);
      return res.status(500).json({ error: 'internal error' });
    }
  }
  if (securityRows.length > 0) {
    const { error } = await supabase.from('print_events').upsert(securityRows, { onConflict: 'event_id', ignoreDuplicates: true });
    if (error) {
      console.error('[print-events] batch upsert failed:', error.message);
      return res.status(500).json({ error: 'internal error' });
    }
  }

  await recordRisk(supabase, 'print', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/usb-events -- USB device lifecycle events (migration
// 0039). Ingested once per event_id (a re-sent batch creates no duplicate
// row, incident or alert); the usb_devices inventory and incidents are kept
// by triggers. Device instance paths and raw serials are refused.
const MAX_USB_EVENTS_PER_BATCH = 1000;
router.post('/usb-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_USB_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_USB_EVENTS_PER_BATCH} per batch` });
  }
  // Attribution (0058) and decision provenance (0060) are validated apart
  // from the USB event itself.
  const split = events.map((e) => {
    const [rest, attribution] = splitKeys(e, USB_ATTRIBUTION_KEYS);
    const [item, provenance] = splitKeys(rest, PROVENANCE_KEYS);
    return [item, attribution, provenance];
  });
  for (let i = 0; i < events.length; i++) {
    const validationError = validateUsbEventItem(split[i][0], i) || validateUsbAttribution(split[i][1], `events[${i}]`)
      || validatePolicyProvenance(split[i][2], `events[${i}]`);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  // Oldest first, so the inventory trigger sees events in order. Attribution
  // (0058) is the console-session user, or none -- see lib/userActivity.js.
  const rows = split.map(([item, attribution, provenance]) => ({
    ...toUsbRow(endpoint.id, item), ...usbAttributionColumns(attribution), ...provenanceColumns(provenance),
  }))
    .sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  const { error } = await supabase.from('usb_device_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[usb-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  await recordRisk(supabase, 'usb', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/user-activity-events -- monitor_user_activity (migration
// 0058): Windows session lifecycle, input-idle transitions and per-hour
// application foreground usage. Metadata only. Ingested once per event_id;
// user_sessions is kept by a trigger. Older agents never call this.
router.post('/user-activity-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_USER_ACTIVITY_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_USER_ACTIVITY_EVENTS_PER_BATCH} per batch` });
  }
  const now = Date.now();
  for (let i = 0; i < events.length; i++) {
    const validationError = validateUserActivityEventItem(events[i], i, now);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  // Oldest first, so the session trigger sees a batch in event order (it is
  // order-tolerant anyway: state only moves forward in event time).
  const rows = events.map((item) => toUserActivityRow(endpoint.id, item))
    .sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  const { error } = await supabase.from('user_activity_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[user-activity-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/bluetooth-events -- Bluetooth device events (migration
// 0040), ingested once per event_id; the bluetooth_devices inventory and
// incidents are kept by triggers. Addresses, device paths, inconsistent
// remediation claims and risk factors that don't add up are refused.
const MAX_BLUETOOTH_EVENTS_PER_BATCH = 1000;
router.post('/bluetooth-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_BLUETOOTH_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_BLUETOOTH_EVENTS_PER_BATCH} per batch` });
  }
  // Decision provenance (0060) is validated apart from the event itself.
  const split = events.map((e) => splitKeys(e, PROVENANCE_KEYS));
  for (let i = 0; i < events.length; i++) {
    const validationError = validateBluetoothEventItem(split[i][0], i) || validatePolicyProvenance(split[i][1], `events[${i}]`);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  // Oldest first, so the inventory trigger sees events in order.
  const rows = split.map(([item, provenance]) => ({ ...toBluetoothRow(endpoint.id, item), ...provenanceColumns(provenance) }))
    .sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  const { error } = await supabase.from('bluetooth_device_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[bluetooth-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  await recordBluetoothRisk(supabase, rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/screenshot-events -- screenshot security events (migration
// 0056), ingested once per event_id; incidents are raised by trigger.
// Metadata only: unknown fields (image bytes, clipboard text, window titles),
// paths and dishonest enforcement claims are refused.
const MAX_SCREENSHOT_EVENTS_PER_BATCH = 1000;
router.post('/screenshot-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_SCREENSHOT_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_SCREENSHOT_EVENTS_PER_BATCH} per batch` });
  }
  for (let i = 0; i < events.length; i++) {
    const validationError = validateScreenshotEventItem(events[i], i);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const rows = events.map((item) => toScreenshotRow(endpoint.id, item))
    .sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  const { error } = await supabase.from('screenshot_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[screenshot-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  await recordRisk(supabase, 'screenshot', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/webcam-events -- monitor_webcam (migration 0067): phone /
// camera detections and monitoring status, ingested once per event_id;
// incidents are raised and correlated by trigger. Metadata only and log-only:
// unknown fields (images, frames, boxes) and any other mode are refused.
router.post('/webcam-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_WEBCAM_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_WEBCAM_EVENTS_PER_BATCH} per batch` });
  }
  const now = Date.now();
  for (let i = 0; i < events.length; i++) {
    const validationError = validateWebcamEventItem(events[i], i, now);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  // Oldest first, so an incident is opened by the first sighting.
  const rows = events.map((item) => toWebcamRow(endpoint.id, item))
    .sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  const { error } = await supabase.from('webcam_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[webcam-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  // Monitoring status is not a risk.
  await recordRisk(supabase, 'webcam', rows.filter((r) => r.detection_class));
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/email-dlp-events -- email_dlp (migration 0074): one
// event per outbound message with findings, ingested once per event_id;
// quarantines and alerts raise incidents by trigger. Metadata only: unknown
// fields (subjects, addresses, content) are refused.
router.post('/email-dlp-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_EMAIL_DLP_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_EMAIL_DLP_EVENTS_PER_BATCH} per batch` });
  }
  const now = Date.now();
  for (let i = 0; i < events.length; i++) {
    const validationError = validateEmailDlpEventItem(events[i], i, now);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }
  const rows = events.map((item) => toEmailDlpRow(endpoint.id, item))
    .sort((a, b) => Date.parse(a.occurred_at) - Date.parse(b.occurred_at));
  const { error } = await supabase.from('email_dlp_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[email-dlp-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/network-events -- network monitoring events (migration
// 0043): connection / DNS metadata, ingested once per event_id; the
// network_connections latest-state table and incidents are kept by
// triggers. Unknown fields (payloads, byte counts, URLs), a UDP "peer",
// a block decision and risk factors that don't add up are refused.
const MAX_NETWORK_EVENTS_PER_BATCH = 1000;
router.post('/network-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_NETWORK_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_NETWORK_EVENTS_PER_BATCH} per batch` });
  }
  for (let i = 0; i < events.length; i++) {
    const validationError = validateNetworkEventItem(events[i], i);
    if (validationError) {
      console.warn(`[network-events] batch from endpoint ${endpoint.id} refused: ${validationError}`);
      return res.status(400).json({ error: validationError });
    }
  }

  // Oldest first, so the connection-state trigger sees events in order.
  const rows = events.map((item) => toNetworkRow(endpoint.id, item))
    .sort((a, b) => Date.parse(a.observed_at) - Date.parse(b.observed_at));
  const { error } = await supabase.from('network_events').upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true });
  if (error) {
    console.error('[network-events] batch upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  await recordRisk(supabase, 'network', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// POST /api/agents/network-health -- the network collector's telemetry
// health (latest per endpoint): which sources work, which don't and why.
router.post('/network-health', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const validationError = validateNetworkHealth(req.body);
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }
  const { error } = await supabase.from('network_health').upsert(toNetworkHealthRow(endpoint.id, req.body), { onConflict: 'endpoint_id' });
  if (error) {
    console.error('[network-health] upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ ok: true });
});

// POST /api/agents/browser-upload-events -- browser file-selection events.
// Legacy events (agents before Phase 1: no event_id) are validated and
// stored exactly as before. Phase 1 events (migration 0041) are validated
// in full -- no upload confirmations, no enforced blocks, no raw PII, no
// URLs -- and stored once per event_id, so a resend is not a duplicate.
router.post('/browser-upload-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_BROWSER_UPLOAD_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_BROWSER_UPLOAD_EVENTS_PER_BATCH} per batch` });
  }

  // User attribution (0058): the browser process's own account, validated
  // separately so the module validators keep their exact field lists.
  const split = events.map((e) => splitKeys(e, PROCESS_ATTRIBUTION_KEYS));
  for (let i = 0; i < events.length; i++) {
    const [item, attribution] = split[i];
    const validationError = (isPhase1Event(item)
      ? validatePhase1BrowserUploadEvent(item, i)
      : validateBrowserUploadEventItem(item, i)) || validateProcessAttribution(attribution, `events[${i}]`);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const legacyRows = split.filter(([e]) => !isPhase1Event(e))
    .map(([item, attribution]) => ({ ...toLegacyBrowserUploadRow(endpoint.id, item), ...processAttributionColumns(attribution) }));
  const phase1Rows = split.filter(([e]) => isPhase1Event(e))
    .map(([item, attribution]) => ({ ...toBrowserUploadRow(endpoint.id, item), ...processAttributionColumns(attribution) }));

  // Idempotent rows first: if they fail (e.g. a manager without migration
  // 0041), nothing is stored and the agent's retry can't duplicate the
  // legacy rows, which have no event_id.
  if (phase1Rows.length > 0) {
    const { error } = await supabase.from('browser_upload_events').upsert(phase1Rows, { onConflict: 'event_id', ignoreDuplicates: true });
    if (error) {
      console.error('[browser-upload-events] batch upsert failed:', error.message);
      return res.status(500).json({ error: 'internal error' });
    }
  }
  if (legacyRows.length > 0) {
    const { error } = await supabase.from('browser_upload_events').insert(legacyRows);
    if (error) {
      console.error('[browser-upload-events] batch insert failed:', error.message);
      return res.status(500).json({ error: 'internal error' });
    }
  }

  await recordRisk(supabase, 'browser_upload', [...phase1Rows, ...legacyRows]);
  return res.status(200).json({ ok: true, inserted: events.length });
});

// POST /api/agents/browser-extension-status -- the agent's view of the
// Aegis-DLP browser extension / native host per browser (migration 0042):
// versions, connected or not, and whether the policy asks for extension
// enforcement. Latest state per endpoint and browser.
router.post('/browser-extension-status', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;
  const error = validateExtensionStatus(req.body);
  if (error) return res.status(400).json({ error });
  const { enforcement_configured: enforcementConfigured, statuses, reported_at: reportedAt } = req.body;
  if (statuses.length === 0) return res.status(200).json({ ok: true, updated: 0 });
  const rows = statuses.map((s) => ({
    endpoint_id: endpoint.id, browser: s.browser, extension_version: s.extension_version, host_version: s.host_version,
    protocol_version: s.protocol_version, status: s.status, connections: s.connections, enforcement_configured: enforcementConfigured,
    last_seen_at: s.last_seen_at, reported_at: reportedAt, updated_at: new Date().toISOString(),
  }));
  const { error: dbError } = await supabase.from('browser_extension_status').upsert(rows, { onConflict: 'endpoint_id,browser' });
  if (dbError) {
    console.error('[browser-extension-status] upsert failed:', dbError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  return res.status(200).json({ ok: true, updated: rows.length });
});

// POST /api/agents/pii-scan-events
// Requires "Authorization: Bearer <token>". Batch ingest for the PII /
// sensitive-data discovery feature -- the agent buffers locally (see
// agent/Services/PiiScanEventQueue.cs) and flushes periodically rather
// than calling this once per detection, same shape as
// POST /api/agents/browser-upload-events. Detection/logging only -- this
// route never blocks or rejects a request based on what the events
// describe. Every inserted row is picked up by migration 0022's
// incidentize_pii_scan_event trigger and converted into an incidents +
// alerts row automatically -- this route does not touch those tables
// itself.
//
// This route has NO independent policy-gating of its own: whether
// content was ever read to produce these events was already decided
// entirely on the agent, before this request was ever sent (see
// FileActivityWatcher.TryScanForPii's ordering) -- an agent with no
// active pii_discovery policy simply never calls this endpoint. Adding a
// second gate here would be redundant, not an extra safety net (same
// reasoning migration 0022 applies to not re-tiering by confidence like
// browser_upload does).
router.post('/pii-scan-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_PII_SCAN_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_PII_SCAN_EVENTS_PER_BATCH} per batch` });
  }

  for (let i = 0; i < events.length; i++) {
    const validationError = validatePiiScanEventItem(events[i], i);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const rows = events.map((item) => ({
    endpoint_id: endpoint.id,
    detection_type: item.detection_type,
    rule_name: item.rule_name || null,
    masked_value: item.masked_value,
    confidence: item.confidence,
    risk_score: item.risk_score,
    has_checksum: item.has_checksum ?? false,
    checksum_valid: item.checksum_valid ?? false,
    file_path: item.file_path,
    file_name: item.file_name,
    extension: item.extension || null,
    location_type: item.location_type,
    policy_id: item.policy_id || null,
    occurred_at: item.occurred_at,
    content_source: item.content_source ?? null,
    scan_trigger: item.scan_trigger ?? null,
    event_id: item.event_id ?? null,
  }));

  // Idempotent on event_id (migration 0034): the agent keeps a batch queued
  // until it gets this response, so a batch stored just before a timeout is
  // sent again -- rows whose event_id is already stored are skipped (ON
  // CONFLICT DO NOTHING; the incident trigger only fires for rows actually
  // inserted), never duplicated. Rows from older agents have no event_id
  // and are inserted as before (NULLs never conflict).
  const { error } = await supabase
    .from('pii_scan_events')
    .upsert(await withKnownPolicies(rows), { onConflict: 'event_id', ignoreDuplicates: true });

  if (error) {
    console.error('[pii-scan-events] batch insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  await recordRisk(supabase, 'pii', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});


// Validates one item of the `events` array against the
// phishing_url_events check constraints (migration 0025). Returns an
// error string, or null if valid. Every item here already represents a
// positive match -- see PhishingUrlDetector.cs -- so unlike
// validateBrowserUploadEventItem there is no confidence tier to check;
// match_type plus its corresponding required/exclusive field
// (blocklist_source xor matched_brand) is what the DB check constraint
// actually enforces, mirrored here so a bad batch fails with a clear
// per-field message instead of a raw Postgres constraint-violation error.
function validatePhishingUrlEventItem(item, index) {
  if (!item || typeof item !== 'object') {
    return `events[${index}] must be an object`;
  }
  const {
    url,
    host,
    browser_process_name: browserProcessName,
    browser_process_id: browserProcessId,
    match_type: matchType,
    blocklist_source: blocklistSource,
    matched_brand: matchedBrand,
    notes,
    occurred_at: occurredAt,
  } = item;

  // source (migration 0036): 'browser' (default, older agents) or 'email'.
  const source = item.source ?? 'browser';
  if (!VALID_PHISHING_SOURCES.has(source)) {
    return `events[${index}].source must be one of: ${[...VALID_PHISHING_SOURCES].join(', ')}`;
  }
  if (source === 'browser') {
    if (!url || typeof url !== 'string') {
      return `events[${index}].url is required`;
    }
    if (!browserProcessName || typeof browserProcessName !== 'string') {
      return `events[${index}].browser_process_name is required`;
    }
    if (!Number.isInteger(browserProcessId) || browserProcessId < 0) {
      return `events[${index}].browser_process_id must be a non-negative integer`;
    }
    for (const f of ['email_sender_domain', 'email_subject', 'email_message_hash', 'email_model_score', 'email_model_version', 'email_url_count', 'email_attachments']) {
      if (item[f] !== undefined && item[f] !== null) return `events[${index}].${f} is only for email events`;
    }
    if (matchType === 'email_model') return `events[${index}].match_type "email_model" is only for email events`;
  } else {
    const emailErr = validateEmailPhishingFields(item, index);
    if (emailErr) return emailErr;
  }
  if (!host || typeof host !== 'string') {
    return `events[${index}].host is required`;
  }
  if (!matchType || !VALID_PHISHING_URL_MATCH_TYPES.has(matchType)) {
    return `events[${index}].match_type must be one of: ${[...VALID_PHISHING_URL_MATCH_TYPES].join(', ')}`;
  }
  if (matchType === 'blocklist') {
    if (!blocklistSource || typeof blocklistSource !== 'string') {
      return `events[${index}].blocklist_source is required when match_type is "blocklist"`;
    }
    if (matchedBrand !== undefined && matchedBrand !== null) {
      return `events[${index}].matched_brand must not be set when match_type is "blocklist"`;
    }
  } else if (matchType === 'ml' || matchType === 'email_model' || matchType === 'ml_suspicious') {
    if (blocklistSource !== undefined && blocklistSource !== null) {
      return `events[${index}].blocklist_source must not be set when match_type is "${matchType}"`;
    }
    if (matchedBrand !== undefined && matchedBrand !== null && typeof matchedBrand !== 'string') {
      return `events[${index}].matched_brand must be a string or null`;
    }
    if (matchType === 'ml_suspicious' && source !== 'browser') {
      return `events[${index}].match_type "ml_suspicious" is only for browser events`;
    }
    if (typeof item.confidence !== 'number') {
      return `events[${index}].confidence is required when match_type is "${matchType}"`;
    }
  } else {
    if (!matchedBrand || typeof matchedBrand !== 'string') {
      return `events[${index}].matched_brand is required when match_type is "typosquat"`;
    }
    if (blocklistSource !== undefined && blocklistSource !== null) {
      return `events[${index}].blocklist_source must not be set when match_type is "typosquat"`;
    }
  }
  if (!notes || typeof notes !== 'string') {
    return `events[${index}].notes is required -- every detection must explain why it was flagged`;
  }
  if (!occurredAt || Number.isNaN(Date.parse(occurredAt))) {
    return `events[${index}].occurred_at must be a valid timestamp`;
  }
  return validatePhishingScores(item, index);
}

// Email-source fields (migration 0036). Only metadata: never a body, never
// attachment contents; the subject arrives already masked by the agent.
function validateEmailPhishingFields(item, index) {
  const has = (v) => v !== undefined && v !== null;
  if (has(item.browser_process_name) || has(item.browser_process_id)) {
    return `events[${index}].browser_process_name/browser_process_id must not be set for email events`;
  }
  if (has(item.url) && (typeof item.url !== 'string' || item.url.length > 2048)) {
    return `events[${index}].url must be a string of at most 2048 characters or null`;
  }
  if (typeof item.email_message_hash !== 'string' || !EMAIL_HASH_RE.test(item.email_message_hash)) {
    return `events[${index}].email_message_hash must be a lowercase hex SHA-256`;
  }
  if (has(item.email_sender_domain) && (typeof item.email_sender_domain !== 'string' || item.email_sender_domain.length > 253)) {
    return `events[${index}].email_sender_domain must be a string of at most 253 characters`;
  }
  if (has(item.email_subject) && (typeof item.email_subject !== 'string' || item.email_subject.length > 150)) {
    return `events[${index}].email_subject must be a string of at most 150 characters`;
  }
  if (has(item.email_model_score) && (typeof item.email_model_score !== 'number' || !(item.email_model_score >= 0 && item.email_model_score <= 1))) {
    return `events[${index}].email_model_score must be a number between 0 and 1`;
  }
  if (has(item.email_model_version) && (typeof item.email_model_version !== 'string' || item.email_model_version.length > 64)) {
    return `events[${index}].email_model_version must be a string of at most 64 characters`;
  }
  if (has(item.email_url_count) && (!Number.isInteger(item.email_url_count) || item.email_url_count < 0)) {
    return `events[${index}].email_url_count must be a non-negative integer`;
  }
  if (has(item.email_attachments)) {
    const a = item.email_attachments;
    if (!Array.isArray(a) || a.length > 50 || Buffer.byteLength(JSON.stringify(a)) > 8192) {
      return `events[${index}].email_attachments must be an array of at most 50 metadata items`;
    }
    for (const x of a) {
      if (!x || typeof x !== 'object' || Array.isArray(x)
          || typeof x.file_name !== 'string' || x.file_name.length > 100
          || typeof x.extension !== 'string' || x.extension.length > 20
          || !Number.isInteger(x.size) || x.size < 0
          || typeof x.mime_type !== 'string' || x.mime_type.length > 100
          || typeof x.dangerous !== 'boolean'
          || Object.keys(x).some((k) => !['file_name', 'extension', 'size', 'mime_type', 'dangerous'].includes(k))) {
        return `events[${index}].email_attachments items must be {file_name, extension, size, mime_type, dangerous} metadata`;
      }
    }
  }
  return null;
}

// The analyzer fields (migration 0035). All optional -- older agents send
// none -- but confidence, risk_score and risk_band come together and must
// agree with each other.
function validatePhishingScores(item, index) {
  const has = (v) => v !== undefined && v !== null;
  const { confidence, risk_score: risk, risk_band: band } = item;
  if (has(confidence) !== has(risk) || has(risk) !== has(band)) {
    return `events[${index}].confidence, risk_score and risk_band must be sent together`;
  }
  if (has(confidence) && (typeof confidence !== 'number' || !(confidence >= 0 && confidence <= 1))) {
    return `events[${index}].confidence must be a number between 0 and 1`;
  }
  if (has(risk) && (!Number.isInteger(risk) || risk < 0 || risk > 100)) {
    return `events[${index}].risk_score must be an integer between 0 and 100`;
  }
  if (has(band) && (!VALID_PHISHING_RISK_BANDS.includes(band) || band !== phishingRiskBand(risk))) {
    return `events[${index}].risk_band must be the band of risk_score (${VALID_PHISHING_RISK_BANDS.join(', ')})`;
  }
  if (has(item.ml_score) && (typeof item.ml_score !== 'number' || !(item.ml_score >= 0 && item.ml_score <= 1))) {
    return `events[${index}].ml_score must be a number between 0 and 1`;
  }
  for (const [field, max] of [['model_version', 64], ['feature_version', 32]]) {
    if (has(item[field]) && (typeof item[field] !== 'string' || item[field].length > max)) {
      return `events[${index}].${field} must be a string of at most ${max} characters`;
    }
  }
  if (has(item.evidence)) {
    const ev = item.evidence;
    if (!Array.isArray(ev) || ev.length > MAX_PHISHING_EVIDENCE_ITEMS
        || Buffer.byteLength(JSON.stringify(ev)) > MAX_PHISHING_EVIDENCE_BYTES) {
      return `events[${index}].evidence must be an array of at most ${MAX_PHISHING_EVIDENCE_ITEMS} items`;
    }
    for (const e of ev) {
      if (!e || typeof e !== 'object' || Array.isArray(e)
          || typeof e.code !== 'string' || !EVIDENCE_CODE_RE.test(e.code)
          || typeof e.weight !== 'number' || !(e.weight >= 0 && e.weight <= 1)
          || (has(e.detail) && (typeof e.detail !== 'string' || e.detail.length > 120))
          || Object.keys(e).some((k) => !['code', 'weight', 'detail'].includes(k))) {
        return `events[${index}].evidence items must be {code, weight 0-1, detail <= 120 chars}`;
      }
    }
  }
  if (has(item.policy_id) && (typeof item.policy_id !== 'string' || !UUID_RE.test(item.policy_id))) {
    return `events[${index}].policy_id must be a valid id or null`;
  }
  if (has(item.event_id) && (typeof item.event_id !== 'string' || !UUID_RE.test(item.event_id))) {
    return `events[${index}].event_id must be a valid id or null`;
  }
  return null;
}

// POST /api/agents/phishing-url-events
// Requires "Authorization: Bearer <token>". Batch ingest for URL phishing
// detection (see agent/Services/PhishingUrlDetector.cs) -- the agent
// buffers locally (PhishingUrlEventQueue) and flushes periodically, same
// shape as print-events/browser-upload-events above. Detection/logging
// only: this route never blocks or rejects a request based on what the
// events describe. Every accepted row triggers incidentize_phishing_url_
// event (migration 0025) unconditionally -- see that migration's header
// for why this source has no confidence-tier filter the way browser_
// upload does.
router.post('/phishing-url-events', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_PHISHING_URL_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_PHISHING_URL_EVENTS_PER_BATCH} per batch` });
  }

  for (let i = 0; i < events.length; i++) {
    const validationError = validatePhishingUrlEventItem(events[i], i)
      || validateProcessAttribution(events[i], `events[${i}]`)
      || (events[i].source === 'email' && events[i].user_attribution === 'process_token'
        ? `events[${i}]: email events are not attributed to a browser process` : null);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const rows = events.map((item) => ({
    endpoint_id: endpoint.id,
    // The browser process's own account (0058), never the console user.
    ...processAttributionColumns(item),
    host: item.host,
    match_type: item.match_type,
    blocklist_source: item.blocklist_source || null,
    matched_brand: item.matched_brand || null,
    notes: item.notes,
    occurred_at: item.occurred_at,
    confidence: item.confidence ?? null,
    risk_score: item.risk_score ?? null,
    risk_band: item.risk_band ?? null,
    ml_score: item.ml_score ?? null,
    model_version: item.model_version ?? null,
    feature_version: item.feature_version ?? null,
    evidence: item.evidence ?? null,
    policy_id: item.policy_id ?? null,
    event_id: item.event_id ?? null,
    source: item.source ?? 'browser',
    url: item.url ?? null,
    browser_process_name: item.browser_process_name ?? null,
    browser_process_id: item.browser_process_id ?? null,
    email_sender_domain: item.email_sender_domain ?? null,
    email_subject: item.email_subject ?? null,
    email_message_hash: item.email_message_hash ?? null,
    email_model_score: item.email_model_score ?? null,
    email_model_version: item.email_model_version ?? null,
    email_url_count: item.email_url_count ?? null,
    email_attachments: item.email_attachments ?? null,
  }));

  // Idempotent on event_id (migration 0035): a batch the agent re-sends
  // after a lost response is skipped row by row (ON CONFLICT DO NOTHING --
  // the incident trigger fires only for rows actually inserted). Rows from
  // older agents have no event_id and insert as before.
  const { error } = await supabase
    .from('phishing_url_events')
    .upsert(await withKnownPolicies(rows), { onConflict: 'event_id', ignoreDuplicates: true });

  if (error) {
    console.error('[phishing-url-events] batch insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  await recordRisk(supabase, 'phishing', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
});

// Shared batch-ingest body for the two text-finding sources below. Same
// shape as every other event route: authenticate, validate the whole batch
// first (all-or-nothing), insert, return the count.
async function ingestTextFindingBatch(req, res, { table, validate, toRow, idempotent = false }) {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { events } = req.body || {};
  if (!Array.isArray(events)) {
    return res.status(400).json({ error: 'events must be an array' });
  }
  if (events.length === 0) {
    return res.status(200).json({ ok: true, inserted: 0 });
  }
  if (events.length > MAX_TEXT_FINDING_EVENTS_PER_BATCH) {
    return res.status(400).json({ error: `events must not exceed ${MAX_TEXT_FINDING_EVENTS_PER_BATCH} per batch` });
  }

  for (let i = 0; i < events.length; i++) {
    const validationError = validate(events[i], i);
    if (validationError) {
      return res.status(400).json({ error: validationError });
    }
  }

  const rows = await withKnownPolicies(events.map((item) => toRow(endpoint.id, item)));
  // idempotent: rows carry an agent event_id (clipboard security, 0037); a
  // re-sent batch is ignored row by row. Rows without one (older agents)
  // never conflict and insert as before.
  const { error } = idempotent
    ? await supabase.from(table).upsert(rows, { onConflict: 'event_id', ignoreDuplicates: true })
    : await supabase.from(table).insert(rows);
  if (error) {
    console.error(`[${table}] batch insert failed:`, error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  if (table === 'clipboard_events') await recordRisk(supabase, 'clipboard', rows);
  return res.status(200).json({ ok: true, inserted: rows.length });
}

// POST /api/agents/clipboard-events
// Requires "Authorization: Bearer <token>". Clipboard findings (migration
// 0031): a sensitive or flagged-URL copy, or a paste of content already
// found sensitive (paste / paste_blocked). Only detector output reaches
// this route -- masked PII values and URL hosts, never clipboard text.
// Every row is converted to an incident + alert by
// incidentize_clipboard_event.
// Since 0037: clipboard-security rows (finding_kind 'clipboard'), one per
// operation with masked findings, risk and decision, de-duplicated by
// event_id.
router.post('/clipboard-events', (req, res) =>
  ingestTextFindingBatch(req, res, {
    table: 'clipboard_events',
    validate: validateClipboardEventItem,
    toRow: toClipboardRow,
    idempotent: true,
  }));

// POST /api/agents/screen-text-events
// Requires "Authorization: Bearer <token>". Findings from OCR of the
// foreground window (migration 0031). Same privacy rule as above: masked
// PII values and URL hosts only, never OCR text or screenshots. Every row
// is converted by incidentize_screen_text_event.
router.post('/screen-text-events', (req, res) =>
  ingestTextFindingBatch(req, res, {
    table: 'screen_text_events',
    validate: validateScreenTextEventItem,
    toRow: toScreenTextRow,
  }));

// GET /api/agents/commands
// Pending commands for this endpoint, oldest first. Enforcement commands
// past their expiry are marked expired first (and never handed out); the
// agent checks expiry, endpoint and integrity again before acting.
router.get('/commands', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const nowIso = new Date().toISOString();
  const { error: expireError } = await supabase
    .from('remote_commands')
    .update({ status: 'expired', result_code: 'expired', result: 'expired before the agent picked it up' })
    .eq('endpoint_id', endpoint.id)
    .eq('status', 'pending')
    .lt('expires_at', nowIso);
  if (expireError) {
    console.error('[commands] expiry sweep failed:', expireError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const { data, error } = await supabase
    .from('remote_commands')
    .select('*')
    .eq('endpoint_id', endpoint.id)
    .eq('status', 'pending')
    .order('requested_at', { ascending: true });

  if (error) {
    console.error('[commands] agent fetch failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ commands: data || [] });
});

// POST /api/agents/commands/:id/ack
// Status report for one of this endpoint's commands. Lifecycle (enforced by
// the remote_commands_guard trigger, 0061):
//   pending -> acknowledged -> [accepted -> executing ->] completed | failed |
//   partially_succeeded   (and expired / cancelled before execution).
// Acknowledged only means the agent received it. Re-sending the current
// status is a no-op (idempotent); a finished command never changes.
// enforcement_result (enforcement commands, on completion): the structured
// result, stored in enforcement_results and linked to the command.
router.post('/commands/:id/ack', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid command id' });
  }

  const { status, result, enforcement_result: enforcementResult } = req.body || {};
  if (!status || !isValidAckStatus(status)) {
    return res.status(400).json({ error: `status must be one of: ${COMMAND_STATUSES.filter((s) => s !== 'pending').join(', ')}` });
  }
  if (result !== undefined && result !== null && (typeof result !== 'string' || result.length > 4000)) {
    return res.status(400).json({ error: 'result must be a string (at most 4000 characters) or null' });
  }
  if (enforcementResult !== undefined && enforcementResult !== null) {
    const invalid = validateEnforcementResult(enforcementResult);
    if (invalid) return res.status(400).json({ error: `enforcement_result: ${invalid}` });
    if (enforcementResult.remote_command_id !== id) {
      return res.status(400).json({ error: 'enforcement_result must belong to this command' });
    }
    if (!FINAL_COMMAND_STATUSES.has(status)) {
      return res.status(400).json({ error: 'enforcement_result is only accepted with a final status' });
    }
  }

  const { data: current, error: currentError } = await supabase
    .from('remote_commands')
    .select('*')
    .eq('id', id)
    .eq('endpoint_id', endpoint.id)
    .maybeSingle();
  if (currentError) {
    console.error('[commands] ack lookup failed:', currentError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!current) {
    return res.status(404).json({ error: 'command not found for this endpoint' });
  }
  if (current.status === status && FINAL_COMMAND_STATUSES.has(status)) {
    return res.status(200).json(current); // a repeated final report: nothing changes
  }

  if (enforcementResult) {
    const { error: resultError } = await supabase
      .from('enforcement_results')
      .upsert(toEnforcementResultRow(enforcementResult, endpoint.id), { onConflict: 'id', ignoreDuplicates: true });
    if (resultError) {
      console.error('[commands] enforcement result store failed:', resultError.message);
      return res.status(resultError.code === '23514' || resultError.code === '23503' ? 400 : 500).json({ error: 'could not store the enforcement result' });
    }
  }

  const update = { status };
  if (result !== undefined) {
    update.result = result;
  }
  if (enforcementResult) {
    update.enforcement_result_id = enforcementResult.result_id;
    update.result_code = enforcementResult.result_code;
  }

  const { data, error } = await supabase
    .from('remote_commands')
    .update(update)
    .eq('id', id)
    .eq('endpoint_id', endpoint.id)
    .select()
    .maybeSingle();

  if (error) {
    if (error.code === '23514') {
      return res.status(409).json({ error: `command status ${current.status} cannot change to ${status}` });
    }
    console.error('[commands] ack failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'command not found for this endpoint' });
  }

  return res.status(200).json(data);
});

// POST /api/agents/enforcement-results
// Batch of structured results from the agent's Central Enforcement Engine
// (policy-driven, module-reported, agent-lifecycle and remote). Idempotent
// on the agent's result id. A result naming a remote command that is not
// this endpoint's is refused.
router.post('/enforcement-results', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const results = req.body?.results;
  if (!Array.isArray(results) || results.length === 0 || results.length > 200) {
    return res.status(400).json({ error: 'results must be a non-empty array of at most 200 results' });
  }
  for (let i = 0; i < results.length; i += 1) {
    const invalid = validateEnforcementResult(results[i]);
    if (invalid) return res.status(400).json({ error: `results[${i}]: ${invalid}` });
  }

  const commandIds = [...new Set(results.map((r) => r.remote_command_id).filter(Boolean))];
  if (commandIds.length > 0) {
    const { data: owned, error: ownedError } = await supabase
      .from('remote_commands')
      .select('id')
      .eq('endpoint_id', endpoint.id)
      .in('id', commandIds);
    if (ownedError) {
      console.error('[enforcement-results] command lookup failed:', ownedError.message);
      return res.status(500).json({ error: 'internal error' });
    }
    const ownedIds = new Set((owned || []).map((c) => c.id));
    const foreign = commandIds.find((c) => !ownedIds.has(c));
    if (foreign) return res.status(400).json({ error: 'a result names a remote command of another endpoint' });
  }

  const rows = results.map((r) => toEnforcementResultRow(r, endpoint.id));
  const { data, error } = await supabase
    .from('enforcement_results')
    .upsert(rows, { onConflict: 'id', ignoreDuplicates: true })
    .select('id');
  if (error) {
    console.error('[enforcement-results] insert failed:', error.message);
    return res.status(error.code === '23514' || error.code === '23503' ? 400 : 500).json({ error: 'could not store enforcement results' });
  }
  return res.status(200).json({ inserted: (data || []).length });
});

// POST /api/agents/uninstall-token/verify
// Agent-facing, "Authorization: Bearer <token>". Called by uninstall.ps1
// before it does anything destructive. Marks the token used_at on success
// -- single-use, matching enrollment_codes' pattern -- so a leaked/reused
// token can't authorize a second uninstall. Deliberately checks
// endpoint_id match: a token issued for one machine must not work on a
// different one, even if somehow presented with a different (still valid)
// endpoint bearer token.
router.post('/uninstall-token/verify', uninstallVerifyLimiter, async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { token } = req.body || {};
  if (!token || typeof token !== 'string') {
    return res.status(400).json({ error: 'token is required' });
  }

  const tokenHash = hashApiToken(token);

  const { data: record, error } = await supabase
    .from('uninstall_tokens')
    .select('id, endpoint_id, expires_at, used_at')
    .eq('token_hash', tokenHash)
    .maybeSingle();

  if (error) {
    console.error('[uninstall-token] lookup failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!record || record.endpoint_id !== endpoint.id) {
    return res.status(401).json({ error: 'invalid uninstall token for this endpoint' });
  }
  if (record.used_at) {
    return res.status(409).json({ error: 'uninstall token has already been used' });
  }
  if (new Date(record.expires_at) < new Date()) {
    return res.status(401).json({ error: 'uninstall token has expired' });
  }

  const { error: updateError } = await supabase
    .from('uninstall_tokens')
    .update({ used_at: new Date().toISOString() })
    .eq('id', record.id);

  if (updateError) {
    console.error('[uninstall-token] mark-used failed:', updateError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({ ok: true });
});

// POST /api/agents/tamper-alert
// Agent-facing, "Authorization: Bearer <token>". Called by the agent
// itself when it detects it was restarted without a matching expected-
// restart marker (see Worker.cs) -- i.e. something stopped the service
// (an intentional "sc stop", not a crash and not our own restart_agent
// remote command) and Windows Service Recovery brought it back. Writes
// straight to alerts, no incidents row (tamper detection isn't a DLP
// policy violation in the same sense as USB/print/upload -- see
// incidents.source's fixed check constraint, which this deliberately
// does not touch).
router.post('/tamper-alert', tamperAlertLimiter, async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { data: endpointRow, error: endpointError } = await supabase
    .from('endpoints')
    .select('hostname, display_name')
    .eq('id', endpoint.id)
    .maybeSingle();

  if (endpointError) {
    console.error('[tamper-alert] endpoint lookup failed:', endpointError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const label = endpointRow?.display_name || endpointRow?.hostname || endpoint.id;
  const { error } = await supabase.from('alerts').insert({
    type: 'tamper_attempt',
    message: `${label}: agent service restarted without an expected-restart marker -- possible unauthorized stop attempt.`,
    severity: 'critical',
  });

  if (error) {
    console.error('[tamper-alert] insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(201).json({ ok: true });
});

// Compares two MAJOR.MINOR.PATCH strings -- UNCHANGED from main.
function compareVersions(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

const VALID_UPDATE_STATUSES = new Set(['downloading', 'verifying', 'installed', 'failed', 'rolled_back']);
const UPDATE_DOWNLOAD_URL_TTL_SECONDS = 300;

function buildUpdateCheckFilter(endpoint) {
  if (!endpoint || !UUID_RE.test(endpoint.id)) {
    return null;
  }
  if (endpoint.group_id) {
    if (!UUID_RE.test(endpoint.group_id)) {
      return null;
    }
    return (
      `target_type.eq.all,and(target_type.eq.device,target_id.eq.${endpoint.id}),` +
      `and(target_type.eq.group,target_id.eq.${endpoint.group_id})`
    );
  }
  return `target_type.eq.all,and(target_type.eq.device,target_id.eq.${endpoint.id})`;
}

// GET /api/agents/update-check -- UNCHANGED from main.
router.get('/update-check', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const currentVersion = String(req.query.current_version || '').trim();
  if (!/^\d+\.\d+\.\d+$/.test(currentVersion)) {
    return res.status(400).json({ error: 'current_version query param is required and must look like MAJOR.MINOR.PATCH' });
  }

  const filter = buildUpdateCheckFilter(endpoint);
  if (!filter) {
    console.error('[update-check] endpoint id/group_id failed UUID validation -- refusing to build filter.');
    return res.status(500).json({ error: 'internal error' });
  }

  let query = supabase.from('agent_builds').select('*').or(filter);

  const { data: candidates, error } = await query;
  if (error) {
    console.error('[update-check] candidate fetch failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const newer = (candidates || []).filter((b) => compareVersions(b.version, currentVersion) > 0);
  if (newer.length === 0) {
    return res.status(200).json({ update_available: false });
  }

  newer.sort((x, y) => compareVersions(x.version, y.version));
  const build = newer[newer.length - 1];

  const { data: signed, error: signError } = await supabase.storage
    .from(build.storage_bucket)
    .createSignedUrl(build.storage_path, UPDATE_DOWNLOAD_URL_TTL_SECONDS);
  if (signError) {
    console.error('[update-check] failed to sign download url:', signError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json({
    update_available: true,
    build_id: build.id,
    version: build.version,
    sha256_hash: build.sha256_hash,
    signature: build.signature,
    download_url: signed.signedUrl,
  });
});

// POST /api/agents/updates/:buildId/status -- UNCHANGED from main.
router.post('/updates/:buildId/status', async (req, res) => {
  const endpoint = await authenticateAgent(req, res);
  if (!endpoint) return;

  const { buildId } = req.params;
  if (!UUID_RE.test(buildId)) {
    return res.status(400).json({ error: 'invalid build id' });
  }

  const { status, error_message: errorMessage } = req.body || {};
  if (!status || !VALID_UPDATE_STATUSES.has(status)) {
    return res.status(400).json({ error: `status must be one of: ${[...VALID_UPDATE_STATUSES].join(', ')}` });
  }
  if (errorMessage !== undefined && errorMessage !== null && typeof errorMessage !== 'string') {
    return res.status(400).json({ error: 'error_message must be a string or null' });
  }

  const { data, error } = await supabase
    .from('agent_update_status')
    .upsert(
      {
        build_id: buildId,
        endpoint_id: endpoint.id,
        status,
        error_message: errorMessage ?? null,
        updated_at: new Date().toISOString(),
      },
      { onConflict: 'build_id,endpoint_id' }
    )
    .select()
    .maybeSingle();

  if (error) {
    console.error('[updates] status upsert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(200).json(data);
});

module.exports = {
  router, buildUpdateCheckFilter, validatePiiScanEventItem, validateFileEventItem, VALID_DETECTED_FILE_TYPES, VALID_HASH_SKIP_REASONS,
  validateFileClassificationItem, VALID_CLASSIFICATIONS, validatePhishingUrlEventItem,
};
