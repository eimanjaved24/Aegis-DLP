// Console side of the email_dlp policy (migration 0074): form state, the
// saved config (only what differs from the defaults), labels and the page
// query. Defaults mirror lib/emailDlp.js CONFIG_DEFAULTS on the manager.

export const ED_DETECTION_LABELS = {
  card_number: 'Card numbers',
  iban: 'IBANs',
  bank_account: 'Bank account numbers',
  national_id: 'National ID (CNIC)',
  passport_number: 'Passport numbers',
  phone: 'Phone numbers',
  email: 'Email addresses',
  date_of_birth: 'Dates of birth',
};

export const ED_DEFAULT_TYPES = ['card_number', 'iban', 'bank_account', 'national_id', 'passport_number'];

export const ED_DECISION_LABELS = {
  quarantined: 'Quarantined',
  alerted: 'Sent, alert raised',
  released: 'Sent (trusted recipients)',
  blocked: 'Blocked before sending',
};

export const ED_CHANNEL_LABELS = {
  pickup_folder: 'Outbox folder',
  gmail_web: 'Gmail (browser)',
};

export const ED_HOW_IT_WORKS =
  'The agent scans outgoing .eml messages that a mail relay or client drops into its outbound folder. ' +
  'Clean messages, and messages whose recipients are all internal or trusted, go to the release folder. ' +
  'A message with sensitive data for any other domain is quarantined (never deleted) or, with alert only, ' +
  'released and reported. In Gmail on the web, the browser extension checks each message at Send with the same ' +
  'rules and blocks one with sensitive data for an untrusted domain before it leaves (with alert only, it is sent ' +
  'and reported). Only domains, finding types and masked samples reach the console.';

const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function emailDlpFormState(config) {
  const c = config || {};
  return {
    action: c.action === 'alert' ? 'alert' : 'quarantine',
    internal_domains: (c.internal_domains || []).join('\n'),
    trusted_domains: (c.trusted_domains || []).join('\n'),
    learn_trusted_after: String(c.learn_trusted_after ?? 3),
    notify_sender: c.notify_sender ?? true,
    detection_types: c.detection_types || ED_DEFAULT_TYPES,
    min_confidence: String(c.min_confidence ?? 0.7),
    incident_severity: c.incident_severity || '',
  };
}

function domains(text, label, max) {
  const list = [...new Set(text.split(/[\s,]+/).map((d) => d.trim().toLowerCase().replace(/^@/, '').replace(/\.$/, '')).filter(Boolean))];
  if (list.length > max) return { error: `${label}: at most ${max} domains` };
  const bad = list.find((d) => d.length > 253 || !DOMAIN_RE.test(d));
  if (bad) return { error: `${label}: "${bad}" is not a domain name` };
  return { value: list };
}

// -> { config } (null = every default) or { error }
export function buildEmailDlpConfig(state) {
  const config = {};
  if (state.action === 'alert') config.action = 'alert';
  for (const [key, label, max] of [['internal_domains', 'Internal domains', 50], ['trusted_domains', 'Trusted domains', 200]]) {
    const r = domains(state[key], label, max);
    if (r.error) return r;
    if (r.value.length) config[key] = r.value;
  }
  const learn = Number(state.learn_trusted_after);
  if (String(state.learn_trusted_after).trim() === '' || !Number.isInteger(learn) || learn < 0 || learn > 100) {
    return { error: 'Learn a domain as trusted after must be a whole number from 0 to 100' };
  }
  if (learn !== 3) config.learn_trusted_after = learn;
  if (!state.notify_sender) config.notify_sender = false;
  const types = Object.keys(ED_DETECTION_LABELS).filter((t) => state.detection_types.includes(t));
  if (types.length === 0) return { error: 'Choose at least one kind of sensitive data' };
  const isDefault = types.length === ED_DEFAULT_TYPES.length && ED_DEFAULT_TYPES.every((t) => types.includes(t));
  if (!isDefault) config.detection_types = types;
  const conf = Number(state.min_confidence);
  if (String(state.min_confidence).trim() === '' || !(conf >= 0 && conf <= 1)) return { error: 'Minimum confidence must be from 0 to 1' };
  if (conf !== 0.7) config.min_confidence = conf;
  if (state.incident_severity) config.incident_severity = state.incident_severity;
  return { config: Object.keys(config).length ? config : null };
}

export const ED_EMPTY_FILTERS = { decision: '', channel: '', detection_type: '', domain: '', from: '', to: '' };

export function emailDlpQuery(filters, page, pageSize) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) {
    if (!v) continue;
    params.set(k, k === 'from' || k === 'to' ? new Date(v).toISOString() : v);
  }
  params.set('page', String(page));
  params.set('pageSize', String(pageSize));
  return params.toString();
}
