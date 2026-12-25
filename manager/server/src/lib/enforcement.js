'use strict';
// Central Enforcement Engine -- manager side.
//
//   * validateEnforcementResult / toEnforcementResultRow: the agent's
//     structured results (POST /api/agents/enforcement-results and the
//     enforcement_result carried by a command completion). Mirrors
//     agent/Services/Enforcement/EnforcementResultQueue.cs.
//   * validateEnforcementCommand: an admin's remote enforcement command
//     (POST /api/endpoints/:id/commands) -- exact target, confirmation for
//     destructive actions, bounded expiry.
//   * commandCanonical / commandMac: the integrity code the agent verifies.
//     Must match RemoteEnforcementCommands.Canonical / Mac in
//     agent/Services/Enforcement/RemoteEnforcement.cs byte for byte.
const crypto = require('crypto');

const ORIGINS = ['local_policy', 'remote_command', 'module_reported', 'agent_lifecycle'];
const ACTIONS = ['block', 'allow', 'warn_user', 'notify_user', 'quarantine_file', 'restore_quarantined_file',
  'kill_process', 'disable_device', 'enable_device', 'remove_pairing'];
const TARGET_TYPES = ['usb_device_node', 'bluetooth_device_node', 'bluetooth_device', 'print_job', 'browser_upload',
  'clipboard_paste', 'screenshot_shortcut', 'screenshot_clipboard', 'file', 'quarantine_item', 'process', 'user_session', 'endpoint'];
const STATUSES = ['pending', 'accepted', 'executing', 'succeeded', 'failed', 'unsupported', 'rejected', 'expired', 'cancelled',
  'partially_succeeded'];

const ENFORCEMENT_COMMANDS = ['quarantine_file', 'restore_quarantined_file', 'kill_process', 'disable_device', 'enable_device', 'notify_user'];
const ADMIN_COMMANDS = ['restart_agent', 'refresh_policy', 'collect_logs', 'force_scan', 'lock_workstation', 'restart_endpoint', 'shutdown_endpoint',
  // timed paste lockdown on the agent (default 30 minutes); also sent by automatic risk enforcement
  'disable_clipboard'];
// Destructive or disruptive: the request must repeat the exact target.
const CONFIRM_REQUIRED = new Set(['quarantine_file', 'kill_process', 'disable_device']);
const COMMAND_STATUSES = ['pending', 'acknowledged', 'accepted', 'executing', 'completed', 'failed', 'partially_succeeded', 'expired', 'cancelled'];
const FINAL_COMMAND_STATUSES = new Set(['completed', 'failed', 'partially_succeeded', 'expired', 'cancelled']);

const DEFAULT_EXPIRY_MINUTES = 15;
const MAX_EXPIRY_MINUTES = 24 * 60;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/;
const CODE_RE = /^[a-z0-9_]{1,64}$/;
const MODULE_RE = /^[a-z][a-z0-9_]{0,63}$/;
const SID_RE = /^S-1-[0-9-]{1,180}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

const isStr = (v, max, min = 1) => typeof v === 'string' && v.length >= min && v.length <= max;
const optStr = (v, max) => v === undefined || v === null || isStr(v, max, 0);
const isTime = (v) => typeof v === 'string' && v.length <= 40 && !Number.isNaN(Date.parse(v));

// Returns an error string or null.
function validateEnforcementResult(r) {
  if (!r || typeof r !== 'object' || Array.isArray(r)) return 'result must be an object';
  if (!UUID_RE.test(r.result_id || '')) return 'result_id must be a uuid';
  if (!isStr(r.request_id, 128)) return 'request_id is required';
  if (!ORIGINS.includes(r.origin)) return 'unknown origin';
  if (!MODULE_RE.test(r.source_module || '')) return 'invalid source_module';
  if (!ACTIONS.includes(r.action)) return 'unknown action';
  if (!TARGET_TYPES.includes(r.target_type)) return 'unknown target_type';
  if (!isStr(r.target_id, 2048)) return 'target_id is required';
  if (!STATUSES.includes(r.status)) return 'unknown status';
  if (typeof r.attempted !== 'boolean' || typeof r.verified !== 'boolean') return 'attempted and verified must be booleans';
  if (r.verified && !r.attempted) return 'a verified result must have been attempted';
  if (!CODE_RE.test(r.result_code || '')) return 'invalid result_code';
  if (!isStr(r.explanation, 500, 0)) return 'explanation is required';
  if (!optStr(r.failure_reason, 300)) return 'failure_reason too long';
  if (!optStr(r.decision_id, 128)) return 'decision_id too long';
  if (r.policy_id != null && !UUID_RE.test(r.policy_id)) return 'policy_id must be a uuid';
  if (r.policy_version != null && !(Number.isInteger(r.policy_version) && r.policy_version >= 1 && r.policy_version <= 999999999)) return 'invalid policy_version';
  if (r.policy_content_hash != null && !HEX64.test(r.policy_content_hash)) return 'invalid policy_content_hash';
  if ((r.policy_version == null) !== (r.policy_content_hash == null)) return 'policy_version and policy_content_hash go together';
  if (!optStr(r.reason_code, 128)) return 'reason_code too long';
  if (r.remote_command_id != null && !UUID_RE.test(r.remote_command_id)) return 'remote_command_id must be a uuid';
  if (r.origin === 'remote_command' && r.remote_command_id == null) return 'a remote result names its command';
  if (r.user_sid != null && !SID_RE.test(r.user_sid)) return 'invalid user_sid';
  if (!optStr(r.adapter_name, 64) || !optStr(r.adapter_version, 32)) return 'adapter fields too long';
  if (!isTime(r.requested_at) || !isTime(r.completed_at)) return 'requested_at and completed_at are required';
  if (r.started_at != null && !isTime(r.started_at)) return 'invalid started_at';
  if (!(Number.isInteger(r.duration_ms) && r.duration_ms >= 0 && r.duration_ms <= 7 * 86400000)) return 'invalid duration_ms';
  if (r.metadata != null) {
    if (typeof r.metadata !== 'object' || Array.isArray(r.metadata)) return 'metadata must be an object';
    const entries = Object.entries(r.metadata);
    if (entries.length > 16) return 'too many metadata entries';
    for (const [k, v] of entries) {
      if (!/^[a-z0-9_]{1,64}$/.test(k) || typeof v !== 'string' || v.length > 256) return 'invalid metadata entry';
    }
  }
  return null;
}

function toEnforcementResultRow(r, endpointId) {
  return {
    id: r.result_id,
    request_id: r.request_id,
    endpoint_id: endpointId,
    origin: r.origin,
    source_module: r.source_module,
    action: r.action,
    target_type: r.target_type,
    target_id: r.target_id,
    status: r.status,
    attempted: r.attempted,
    verified: r.verified,
    result_code: r.result_code,
    explanation: r.explanation,
    failure_reason: r.failure_reason ?? null,
    decision_id: r.decision_id ?? null,
    policy_id: r.policy_id ?? null,
    policy_version: r.policy_version ?? null,
    policy_content_hash: r.policy_content_hash ?? null,
    reason_code: r.reason_code ?? null,
    remote_command_id: r.remote_command_id ?? null,
    user_sid: r.user_sid ?? null,
    adapter_name: r.adapter_name ?? null,
    adapter_version: r.adapter_version ?? null,
    requested_at: r.requested_at,
    started_at: r.started_at ?? null,
    completed_at: r.completed_at,
    duration_ms: r.duration_ms,
    metadata: r.metadata || {},
  };
}

// --- remote enforcement commands --------------------------------------------

const PARAM_RULES = {
  quarantine_file: { required: ['path'], optional: ['reason', 'dry_run'], target: (p) => p.path },
  restore_quarantined_file: { required: ['quarantine_id'], optional: ['reason', 'dry_run'], target: (p) => p.quarantine_id },
  kill_process: { required: ['pid', 'image_path'], optional: ['start_time', 'reason', 'dry_run'], target: (p) => `${p.pid}:${p.image_path}` },
  disable_device: { required: ['device_family', 'instance_id'], optional: ['reason'], target: (p) => p.instance_id },
  enable_device: { required: ['device_family', 'instance_id'], optional: ['reason'], target: (p) => p.instance_id },
  notify_user: { required: ['title', 'message'], optional: ['severity', 'session_id', 'reason'], target: () => 'notify' },
};

// Returns { error } or { parameters, expiresAt, idempotencyKey, reason }.
function validateEnforcementCommand(commandType, body, now = new Date()) {
  const rules = PARAM_RULES[commandType];
  if (!rules) return { error: 'not an enforcement command' };
  const input = body.parameters;
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { error: 'parameters must be an object' };
  const parameters = {};
  for (const [k, v] of Object.entries(input)) {
    if (![...rules.required, ...rules.optional].includes(k)) return { error: `unknown parameter ${k}` };
    if (typeof v !== 'string' || v.length === 0 || v.length > (k === 'message' ? 600 : 1024)) return { error: `parameter ${k} must be a non-empty string` };
    if (CONTROL_RE.test(k === 'message' ? v.replace(/\n/g, '') : v)) return { error: `parameter ${k} contains control characters` };
    parameters[k] = v;
  }
  for (const k of rules.required) if (!(k in parameters)) return { error: `parameter ${k} is required` };
  if ('dry_run' in parameters && parameters.dry_run !== 'true') return { error: 'dry_run must be "true" when given' };

  switch (commandType) {
    case 'quarantine_file':
      if (!/^[A-Za-z]:\\/.test(parameters.path) || /(^|\\)\.\.?(\\|$)/.test(parameters.path) || parameters.path.indexOf(':', 2) >= 0) {
        return { error: 'path must be a full local Windows path (no relative segments, streams or network paths)' };
      }
      break;
    case 'restore_quarantined_file':
      if (!/^[0-9a-f]{32}$/.test(parameters.quarantine_id)) return { error: 'quarantine_id must be a quarantine item id' };
      break;
    case 'kill_process':
      if (!/^[1-9][0-9]{0,9}$/.test(parameters.pid) || Number(parameters.pid) > 4294967295 || ['4'].includes(parameters.pid)) return { error: 'pid must be a process id' };
      // Windows drive path, or an absolute Linux path without relative segments.
      if (!/^[A-Za-z]:\\/.test(parameters.image_path) && !(/^\/[^/]/.test(parameters.image_path) && !/(^|\/)\.\.?(\/|$)/.test(parameters.image_path))) return { error: 'image_path must be the full executable path' };
      if (parameters.start_time !== undefined && !isTime(parameters.start_time)) return { error: 'start_time must be a timestamp' };
      break;
    case 'disable_device':
    case 'enable_device':
      if (parameters.device_family !== 'usb') return { error: 'only device_family "usb" is supported remotely' };
      if (!/^USB(STOR)?\\[A-Za-z0-9_&.\\#{}-]{3,250}$/i.test(parameters.instance_id)) return { error: 'instance_id must be a USB device instance id' };
      break;
    case 'notify_user':
      if (parameters.title.length > 120) return { error: 'title is at most 120 characters' };
      if (parameters.severity !== undefined && !['info', 'warning', 'critical'].includes(parameters.severity)) return { error: 'severity must be info, warning or critical' };
      if (parameters.session_id !== undefined && !/^[1-9][0-9]{0,4}$/.test(parameters.session_id)) return { error: 'session_id must be a user session id' };
      break;
    default:
      break;
  }

  if (CONFIRM_REQUIRED.has(commandType) && body.confirm_target !== rules.target(parameters)) {
    return { error: 'confirm_target must repeat the exact target to confirm this action', code: 'confirmation_required' };
  }

  let minutes = DEFAULT_EXPIRY_MINUTES;
  if (body.expires_in_minutes !== undefined) {
    if (!Number.isInteger(body.expires_in_minutes) || body.expires_in_minutes < 1 || body.expires_in_minutes > MAX_EXPIRY_MINUTES) {
      return { error: `expires_in_minutes must be 1..${MAX_EXPIRY_MINUTES}` };
    }
    minutes = body.expires_in_minutes;
  }
  // Whole seconds: the integrity code covers the expiry as epoch seconds.
  const expiresAt = new Date(Math.floor(now.getTime() / 1000) * 1000 + minutes * 60000);

  let idempotencyKey = null;
  if (body.idempotency_key !== undefined) {
    if (typeof body.idempotency_key !== 'string' || !/^[A-Za-z0-9_.:-]{1,128}$/.test(body.idempotency_key)) return { error: 'invalid idempotency_key' };
    idempotencyKey = body.idempotency_key;
  }
  let reason = null;
  if (body.reason !== undefined && body.reason !== null) {
    if (typeof body.reason !== 'string' || body.reason.length > 500 || CONTROL_RE.test(body.reason)) return { error: 'reason must be plain text up to 500 characters' };
    reason = body.reason;
  }
  return { parameters, expiresAt, idempotencyKey, reason };
}

function commandCanonical(c) {
  const exp = c.expires_at ? Math.floor(new Date(c.expires_at).getTime() / 1000) : null;
  let s = 'aegis.command.v1\n';
  s += `${c.id}\n${c.endpoint_id || ''}\n${c.command_type}\n${exp === null ? '' : exp}\n${c.idempotency_key || ''}\n`;
  const params = c.parameters || {};
  // Ordinal (UTF-16 code unit) order, as the agent's StringComparer.Ordinal.
  for (const k of Object.keys(params).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) s += `${k}=${params[k]}\n`;
  return s;
}

// key: the endpoint's api_token_hash (lowercase hex of SHA-256(token)).
function commandMac(c, tokenHash) {
  return crypto.createHmac('sha256', Buffer.from(tokenHash, 'utf8')).update(commandCanonical(c), 'utf8').digest('hex');
}

// remote_commands.status for an agent's ack (old agents send acknowledged /
// completed / failed only).
function isValidAckStatus(s) {
  return COMMAND_STATUSES.includes(s) && s !== 'pending';
}

module.exports = {
  ORIGINS, ACTIONS, TARGET_TYPES, STATUSES, ENFORCEMENT_COMMANDS, ADMIN_COMMANDS, CONFIRM_REQUIRED, COMMAND_STATUSES,
  FINAL_COMMAND_STATUSES, DEFAULT_EXPIRY_MINUTES, MAX_EXPIRY_MINUTES,
  validateEnforcementResult, toEnforcementResultRow, validateEnforcementCommand, commandCanonical, commandMac, isValidAckStatus,
};
