// Outbound email DLP (migrations 0074, 0083, 0090): policy config, agent event
// validation and the console query. Mirrors the database checks so a bad
// request gets a clear 400 instead of a constraint error.
//
// Events are metadata only: domains, finding types and counts with masked
// samples, the decision and the message hash. Unknown fields are refused, so
// a subject, an address or message content can never be stored.
'use strict';

const { PROCESS_ATTRIBUTION_KEYS, validateProcessAttribution, processAttributionColumns } = require('./userActivity');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
const HASH_RE = /^[0-9a-f]{64}$/;
const QUARANTINE_RE = /^[A-Za-z0-9._-]{1,100}$/;
const CONTROL_RE = /[\x00-\x1f\x7f]/;

const DETECTION_TYPES = Object.freeze(['card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email',
  'passport_number', 'date_of_birth']);
const ACTIONS = Object.freeze(['quarantine', 'alert']);
const SEVERITIES = Object.freeze(['info', 'warning', 'critical']);
// blocked: held in the browser before sending (Gmail web, 0083).
const DECISIONS = Object.freeze(['quarantined', 'released', 'alerted', 'blocked']);
const CHANNELS = Object.freeze(['pickup_folder', 'gmail_web']);
const MAX_EVENTS_PER_BATCH = 200;
const MAX_FUTURE_SKEW_MS = 10 * 60 * 1000;

// What the agent uses when a key is absent (EmailDlpSettings.From).
const CONFIG_DEFAULTS = Object.freeze({
  action: 'quarantine',
  trusted_domains: [],
  internal_domains: [],
  learn_trusted_after: 3,
  notify_sender: true,
  detection_types: ['card_number', 'iban', 'bank_account', 'national_id', 'passport_number'],
  min_confidence: 0.7,
  incident_severity: null, // critical for a quarantine, warning for an alert
});

const isNull = (v) => v === undefined || v === null;
const isDomain = (v) => typeof v === 'string' && v.length <= 253 && DOMAIN_RE.test(v);
const intIn = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

function domainList(v, at, max) {
  if (!Array.isArray(v) || v.length > max) return { error: `${at} must be a list of at most ${max} domains` };
  const out = [];
  for (const d of v) {
    const norm = typeof d === 'string' ? d.trim().toLowerCase().replace(/^@/, '').replace(/\.$/, '') : d;
    if (!isDomain(norm)) return { error: `${at} must contain domain names such as example.com` };
    if (!out.includes(norm)) out.push(norm);
  }
  return { value: out };
}

function validateEmailDlpConfig(cfg) {
  if (isNull(cfg)) return { value: null };
  if (typeof cfg !== 'object' || Array.isArray(cfg)) return { error: 'email_dlp_config must be an object' };
  const out = {};
  for (const [k, v] of Object.entries(cfg)) {
    const at = `email_dlp_config.${k}`;
    if (k === 'action') {
      if (!ACTIONS.includes(v)) return { error: `${at} must be quarantine or alert` };
      out[k] = v;
    } else if (k === 'trusted_domains' || k === 'internal_domains') {
      const r = domainList(v, at, k === 'trusted_domains' ? 200 : 50);
      if (r.error) return r;
      out[k] = r.value;
    } else if (k === 'learn_trusted_after') {
      if (!intIn(v, 0, 100)) return { error: `${at} must be an integer 0..100 (0 turns learning off)` };
      out[k] = v;
    } else if (k === 'notify_sender') {
      if (typeof v !== 'boolean') return { error: `${at} must be true or false` };
      out[k] = v;
    } else if (k === 'detection_types') {
      if (!Array.isArray(v) || v.length === 0 || !v.every((t) => DETECTION_TYPES.includes(t))) {
        return { error: `${at} must be a non-empty list of: ${DETECTION_TYPES.join(', ')}` };
      }
      out[k] = [...new Set(v)];
    } else if (k === 'min_confidence') {
      if (typeof v !== 'number' || !(v >= 0 && v <= 1)) return { error: `${at} must be a number from 0 to 1` };
      out[k] = v;
    } else if (k === 'incident_severity') {
      if (!SEVERITIES.includes(v)) return { error: `${at} must be one of: ${SEVERITIES.join(', ')}` };
      out[k] = v;
    } else {
      return { error: `${at} is not a known setting` };
    }
  }
  return { value: out };
}

// --- agent events -----------------------------------------------------------

const EVENT_KEYS = Object.freeze(['event_id', 'occurred_at', 'decision', 'decision_reason', 'sender_domain',
  'recipient_count', 'recipient_domains', 'untrusted_domains', 'findings', 'attachment_count', 'message_hash',
  'quarantine_id', 'sender_notified', 'policy_id', 'channel', ...PROCESS_ATTRIBUTION_KEYS]);

function validateEmailDlpEventItem(e, index, now = Date.now()) {
  const at = `events[${index}]`;
  if (!e || typeof e !== 'object' || Array.isArray(e)) return `${at} must be an object`;
  for (const k of Object.keys(e)) if (!EVENT_KEYS.includes(k)) return `${at}.${k} is not an accepted field`;
  if (typeof e.event_id !== 'string' || !UUID_RE.test(e.event_id)) return `${at}.event_id must be a UUID`;
  const occurred = typeof e.occurred_at === 'string' ? Date.parse(e.occurred_at) : NaN;
  if (Number.isNaN(occurred)) return `${at}.occurred_at must be a valid timestamp`;
  if (occurred > now + MAX_FUTURE_SKEW_MS) return `${at}.occurred_at is in the future`;
  if (!DECISIONS.includes(e.decision)) return `${at}.decision must be one of: ${DECISIONS.join(', ')}`;
  const expectedReason = e.decision === 'released' ? 'trusted_recipients' : 'untrusted_recipient';
  if (e.decision_reason !== expectedReason) return `${at}.decision_reason must be ${expectedReason} for ${e.decision}`;
  if (!isNull(e.sender_domain) && !isDomain(e.sender_domain)) return `${at}.sender_domain must be a domain name`;
  if (!intIn(e.recipient_count, 1, 1000)) return `${at}.recipient_count must be an integer 1..1000`;
  if (!Array.isArray(e.recipient_domains) || e.recipient_domains.length < 1 || e.recipient_domains.length > 50
      || !e.recipient_domains.every(isDomain)) return `${at}.recipient_domains must list 1..50 domain names`;
  const untrusted = isNull(e.untrusted_domains) ? [] : e.untrusted_domains;
  if (!Array.isArray(untrusted) || untrusted.length > 50 || !untrusted.every(isDomain)) return `${at}.untrusted_domains must list at most 50 domain names`;
  if (!untrusted.every((d) => e.recipient_domains.includes(d))) return `${at}.untrusted_domains must be recipient domains`;
  if ((e.decision === 'released') !== (untrusted.length === 0)) {
    return `${at}: a release names no untrusted domain; a quarantine, block or alert names at least one`;
  }
  if (!Array.isArray(e.findings) || e.findings.length < 1 || e.findings.length > 20) return `${at}.findings must list 1..20 finding types`;
  const seen = new Set();
  for (const [j, f] of e.findings.entries()) {
    const fat = `${at}.findings[${j}]`;
    if (!f || typeof f !== 'object' || Array.isArray(f)) return `${fat} must be an object`;
    for (const k of Object.keys(f)) if (!['type', 'count', 'sample'].includes(k)) return `${fat}.${k} is not an accepted field`;
    if (!DETECTION_TYPES.includes(f.type) || seen.has(f.type)) return `${fat}.type must be a distinct detection type`;
    seen.add(f.type);
    if (!intIn(f.count, 1, 100000)) return `${fat}.count must be an integer 1..100000`;
    // The agent sends the detector's masked value; anything long or with
    // control characters is not a masked value.
    if (!isNull(f.sample) && (typeof f.sample !== 'string' || f.sample.length > 64 || CONTROL_RE.test(f.sample))) {
      return `${fat}.sample must be a masked value of at most 64 characters`;
    }
  }
  if (!isNull(e.attachment_count) && !intIn(e.attachment_count, 0, 50)) return `${at}.attachment_count must be an integer 0..50`;
  if (typeof e.message_hash !== 'string' || !HASH_RE.test(e.message_hash)) return `${at}.message_hash must be a lowercase SHA-256 hex digest`;
  if ((e.decision === 'quarantined') !== (typeof e.quarantine_id === 'string')) return `${at}.quarantine_id is required for, and only for, a quarantine`;
  if (!isNull(e.quarantine_id) && !QUARANTINE_RE.test(e.quarantine_id)) return `${at}.quarantine_id must be a file name`;
  if (!isNull(e.sender_notified) && typeof e.sender_notified !== 'boolean') return `${at}.sender_notified must be true or false`;
  if (!isNull(e.policy_id) && (typeof e.policy_id !== 'string' || !UUID_RE.test(e.policy_id))) return `${at}.policy_id must be a UUID`;
  if (!isNull(e.channel) && !CHANNELS.includes(e.channel)) return `${at}.channel must be one of: ${CHANNELS.join(', ')}`;
  if (e.decision === 'blocked' && e.channel !== 'gmail_web') return `${at}: only a webmail check can block before sending`;
  if (e.channel !== 'gmail_web' && PROCESS_ATTRIBUTION_KEYS.some((k) => !isNull(e[k]))) return `${at}: only a webmail check names a user`;
  return validateProcessAttribution(e, at);
}

function toEmailDlpRow(endpointId, e) {
  return {
    event_id: e.event_id,
    endpoint_id: endpointId,
    occurred_at: new Date(e.occurred_at).toISOString(),
    decision: e.decision,
    decision_reason: e.decision_reason,
    sender_domain: e.sender_domain ?? null,
    recipient_count: e.recipient_count,
    recipient_domains: [...new Set(e.recipient_domains)],
    untrusted_domains: [...new Set(e.untrusted_domains || [])],
    detection_types: e.findings.map((f) => f.type),
    finding_count: e.findings.reduce((n, f) => n + f.count, 0),
    findings: e.findings.map((f) => ({ type: f.type, count: f.count, ...(isNull(f.sample) ? {} : { sample: f.sample }) })),
    attachment_count: e.attachment_count ?? 0,
    message_hash: e.message_hash,
    quarantine_id: e.quarantine_id ?? null,
    sender_notified: e.sender_notified === true,
    policy_id: e.policy_id ?? null,
    channel: e.channel ?? 'pickup_folder',
    ...processAttributionColumns(e),
  };
}

// --- console query ----------------------------------------------------------

function parseEmailDlpQuery(query = {}) {
  const pick = (k) => (query[k] === undefined || query[k] === '' ? null : String(query[k]));
  const out = {
    page: Math.max(1, Number.parseInt(pick('page') || '1', 10) || 1),
    pageSize: Math.min(200, Math.max(1, Number.parseInt(pick('pageSize') || '50', 10) || 50)),
    endpointId: pick('endpoint_id'),
    decision: pick('decision'),
    channel: pick('channel'),
    detectionType: pick('detection_type'),
    domain: pick('domain'),
    from: pick('from'),
    to: pick('to'),
  };
  if (out.endpointId && !UUID_RE.test(out.endpointId)) return { error: 'endpoint_id must be a valid id' };
  if (out.decision && !DECISIONS.includes(out.decision)) return { error: `decision must be one of: ${DECISIONS.join(', ')}` };
  if (out.channel && !CHANNELS.includes(out.channel)) return { error: `channel must be one of: ${CHANNELS.join(', ')}` };
  if (out.detectionType && !DETECTION_TYPES.includes(out.detectionType)) return { error: `detection_type must be one of: ${DETECTION_TYPES.join(', ')}` };
  if (out.domain) {
    out.domain = out.domain.trim().toLowerCase();
    if (!isDomain(out.domain)) return { error: 'domain must be a domain name' };
  }
  for (const k of ['from', 'to']) {
    if (out[k] && Number.isNaN(Date.parse(out[k]))) return { error: `${k} must be a valid date` };
    if (out[k]) out[k] = new Date(out[k]).toISOString();
  }
  return { value: out };
}

module.exports = {
  CONFIG_DEFAULTS, DETECTION_TYPES, DECISIONS, CHANNELS, MAX_EVENTS_PER_BATCH,
  validateEmailDlpConfig, validateEmailDlpEventItem, toEmailDlpRow, parseEmailDlpQuery,
};
