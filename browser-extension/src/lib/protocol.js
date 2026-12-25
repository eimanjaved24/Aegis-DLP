// Aegis-DLP browser upload protection -- protocol v1 (extension side).
// Mirrors agent/Services/BrowserExtensionProtocol.cs: every message from the
// native host is validated here before it is used, and every message the
// content scripts send to the service worker is validated before it is
// acted on. Unknown fields or values are rejected, never ignored.

export const VERSION = 1;
export const HOST_NAME = 'com.aegisdlp.browser_host';
export const MAX_FILES = 32;
export const MECHANISMS = ['file_input', 'drag_drop', 'paste'];
export const OUTCOMES = ['withheld', 'released', 'user_proceeded', 'user_cancelled', 'superseded', 'release_failed', 'withhold_failed'];
export const FALLBACK_REASONS = ['host_unavailable', 'agent_unavailable', 'decision_timeout'];
export const FALLBACK_MODES = ['fail_open', 'fail_closed'];
// Webmail pre-send check (BxEmailCheck / BxEmailVerdict on the agent).
export const GMAIL_ORIGIN = 'https://mail.google.com';
export const MAX_RECIPIENTS = 100;
export const MAX_ADDRESS_CHARS = 320;
export const MAX_SUBJECT_CHARS = 998;
export const MAX_EMAIL_BODY_CHARS = 40000;

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

const isObj = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
const onlyKeys = (o, keys) => Object.keys(o).every((k) => keys.includes(k));
const str = (v, max) => typeof v === 'string' && v.length <= max && !CONTROL_RE.test(v);
const optStr = (v, max) => v === undefined || v === null || str(v, max);
const int = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

export const isUuid = (s) => typeof s === 'string' && UUID_RE.test(s);

// "https://a.example:8443" for an http(s) origin, else null (opaque, file:, ...).
export function normalizeOrigin(origin) {
  if (typeof origin !== 'string') return null;
  let u;
  try {
    u = new URL(origin);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (!u.hostname) return null;
  return `${u.protocol}//${u.host}`.toLowerCase();
}

export function validateFile(f) {
  if (!isObj(f) || !onlyKeys(f, ['name', 'size', 'last_modified', 'mime', 'sha256'])) return 'file fields';
  if (!str(f.name, 255) || f.name.length === 0 || /[/\\:]/.test(f.name) || f.name === '.' || f.name === '..') return 'file name';
  if (!int(f.size, 0, 2 ** 53)) return 'file size';
  if (!int(f.last_modified, 0, 32503680000000)) return 'file last_modified';
  if (!optStr(f.mime, 100)) return 'file mime';
  if (!(f.sha256 === undefined || f.sha256 === null || SHA256_RE.test(f.sha256))) return 'file sha256';
  return null;
}

// --------------------------------------------------- host -> extension

function validateConfig(c) {
  if (!isObj(c) || !onlyKeys(c, ['policy_active', 'enforcement', 'fallback_mode', 'decision_timeout_ms', 'warn_mode', 'policy_version'])) return 'config';
  if (typeof c.policy_active !== 'boolean') return 'policy_active';
  if (!['off', 'extension'].includes(c.enforcement)) return 'enforcement';
  if (!FALLBACK_MODES.includes(c.fallback_mode)) return 'fallback_mode';
  if (!int(c.decision_timeout_ms, 1000, 60000)) return 'decision_timeout_ms';
  if (!['confirm', 'notify'].includes(c.warn_mode)) return 'warn_mode';
  if (!optStr(c.policy_version, 64)) return 'policy_version';
  return null;
}

const HOST_VALIDATORS = {
  hello_ack: (m) => {
    if (!onlyKeys(m, ['v', 'type', 'protocol_version', 'host_version', 'agent', 'config'])) return 'fields';
    if (!['connected', 'unavailable'].includes(m.agent)) return 'agent';
    if ((m.agent === 'connected') !== (m.config !== undefined && m.config !== null)) return 'config presence';
    return m.config ? validateConfig(m.config) : null;
  },
  config: (m) => (onlyKeys(m, ['v', 'type', 'config']) ? validateConfig(m.config) : 'fields'),
  decision: (m) => {
    if (!onlyKeys(m, ['v', 'type', 'id', 'decision', 'effective_action', 'reasons', 'message', 'risk_score', 'policy_version',
      'decided_at', 'expires_at', 'token', 'files'])) return 'fields';
    if (!isUuid(m.id)) return 'id';
    if (!['allow', 'warn', 'block'].includes(m.decision)) return 'decision';
    if (!['allow', 'warn', 'block', 'monitor'].includes(m.effective_action)) return 'effective_action';
    if (!Array.isArray(m.reasons) || m.reasons.length > 8) return 'reasons';
    if (!str(m.message, 300)) return 'message';
    if (!int(m.risk_score, 0, 100)) return 'risk_score';
    if (!TOKEN_RE.test(m.token || '')) return 'token';
    if (Number.isNaN(Date.parse(m.expires_at))) return 'expires_at';
    if (!Array.isArray(m.files) || m.files.length > MAX_FILES) return 'files';
    return null;
  },
  ack: (m) => (onlyKeys(m, ['v', 'type', 'id', 'status']) && isUuid(m.id) && m.status === 'recorded' ? null : 'ack'),
  error: (m) => (onlyKeys(m, ['v', 'type', 'id', 'code', 'message']) && (m.id === undefined || isUuid(m.id)) && str(m.code, 40) && str(m.message, 200) ? null : 'error'),
  pong: (m) => (onlyKeys(m, ['v', 'type', 'agent_status']) && ['connected', 'unavailable'].includes(m.agent_status) ? null : 'pong'),
  email_verdict: (m) => {
    if (!onlyKeys(m, ['v', 'type', 'id', 'decision', 'message', 'types'])) return 'fields';
    if (!isUuid(m.id)) return 'id';
    if (!['allow', 'block'].includes(m.decision)) return 'decision';
    if (!str(m.message, 300)) return 'message';
    if (!Array.isArray(m.types) || m.types.length > 8 || !m.types.every((t) => str(t, 40) && t.length > 0)) return 'types';
    return null;
  },
};

// Returns the message, or null when it is not an acceptable host message.
export function parseHostMessage(m) {
  if (!isObj(m) || m.v !== VERSION || typeof m.type !== 'string') return null;
  const validate = HOST_VALIDATORS[m.type];
  if (!validate) return null;
  return validate(m) === null ? m : null;
}

// --------------------------------------------- content script -> worker

export function validateContentMessage(m) {
  if (!isObj(m) || typeof m.kind !== 'string') return 'kind';
  if (m.kind === 'evaluate' || m.kind === 'fallback_report') {
    const a = m.attempt;
    if (!isObj(a) || !onlyKeys(a, ['id', 'mechanism', 'top_origin', 'files', 'observed_at'])) return 'attempt';
    if (!isUuid(a.id)) return 'id';
    if (!MECHANISMS.includes(a.mechanism)) return 'mechanism';
    if (!(a.top_origin === null || a.top_origin === undefined || normalizeOrigin(a.top_origin))) return 'top_origin';
    if (!Array.isArray(a.files) || a.files.length === 0 || a.files.length > MAX_FILES) return 'files';
    for (const f of a.files) {
      const e = validateFile(f);
      if (e) return e;
    }
    if (Number.isNaN(Date.parse(a.observed_at))) return 'observed_at';
    if (m.kind === 'fallback_report') {
      if (!onlyKeys(m, ['kind', 'attempt', 'reason', 'fallback_mode', 'outcome'])) return 'fields';
      if (!FALLBACK_REASONS.includes(m.reason) || !FALLBACK_MODES.includes(m.fallback_mode)) return 'fallback';
      if ((m.fallback_mode === 'fail_closed') !== (m.outcome === 'withheld') || !['withheld', 'released'].includes(m.outcome)) return 'outcome';
    } else if (!onlyKeys(m, ['kind', 'attempt'])) {
      return 'fields';
    }
    return null;
  }
  if (m.kind === 'outcome') {
    if (!onlyKeys(m, ['kind', 'id', 'outcome', 'detail'])) return 'fields';
    if (!isUuid(m.id) || !OUTCOMES.includes(m.outcome) || !optStr(m.detail, 200)) return 'outcome';
    return null;
  }
  if (m.kind === 'status') return onlyKeys(m, ['kind']) ? null : 'fields';
  if (m.kind === 'email_check') {
    if (!onlyKeys(m, ['kind', 'mail'])) return 'fields';
    return validateMail(m.mail);
  }
  return 'kind';
}

// The message a Gmail compose window is about to send, as gmail.js reads it.
// Body text may hold line breaks and tabs; nothing else may hold controls.
export function validateMail(mail) {
  if (!isObj(mail) || !onlyKeys(mail, ['id', 'recipients', 'subject', 'body', 'attachment_count', 'observed_at'])) return 'mail';
  if (!isUuid(mail.id)) return 'id';
  if (!Array.isArray(mail.recipients) || mail.recipients.length > MAX_RECIPIENTS
      || !mail.recipients.every((a) => str(a, MAX_ADDRESS_CHARS) && a.length > 0)) return 'recipients';
  if (!str(mail.subject, MAX_SUBJECT_CHARS)) return 'subject';
  // eslint-disable-next-line no-control-regex
  if (typeof mail.body !== 'string' || mail.body.length > MAX_EMAIL_BODY_CHARS || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(mail.body)) return 'body';
  if (!int(mail.attachment_count, 0, 1000)) return 'attachment_count';
  if (Number.isNaN(Date.parse(mail.observed_at))) return 'observed_at';
  return null;
}
