// Policy hashing (migration 0059, docs/POLICY_HASHING.md).
//
// Three different things, never interchangeable:
//   * policy content hash   one policy's BEHAVIOUR content (policies.content_hash,
//                           computed by the database: public.policy_content_hash)
//   * effective-set hash    the set of policies resolved for ONE endpoint
//                           (resolved_hash sent to the agent and acknowledged)
//   * policy version        policies.version, sequential per policy
//
// The database is authoritative for the content hash. policyContentHash()
// here mirrors it exactly (same canonical text: jsonb's) so the manager can
// still hash a row that lacks content_hash (a database without 0059) and so
// tests can prove the two agree.

const crypto = require('crypto');

const CONTENT_PREFIX = 'aegis.policy.content.v1\n';
const SET_PREFIX = 'aegis.policy.set.v2\n';
// resolved_hash format announced to agents as hash_version. Version 1 was
// sha256 over [{id,type,enabled,updated_at}] (pre-0059).
const RESOLVED_HASH_VERSION = 2;

// Every behaviour field of a policy, in the shape of public.policy_content().
// Name, timestamps, authorship, version and the hash itself are excluded.
const CONTENT_FIELDS = [
  'id', 'type', 'enabled', 'target_type', 'target_id', 'excluded_group_id', 'extensions',
  'discovery_config', 'phishing_config', 'clipboard_config', 'print_config', 'usb_config',
  'bluetooth_config', 'browser_upload_config', 'network_config', 'screenshot_config', 'user_activity_config',
];

// Added after the first hashes were recorded (0067, 0074): in the content only when
// set, so the hash of a policy without it never changes.
const OPTIONAL_CONTENT_FIELDS = ['webcam_config', 'email_dlp_config'];

function policyContent(policy) {
  const out = {};
  for (const f of CONTENT_FIELDS) out[f] = policy[f] === undefined ? null : policy[f];
  for (const f of OPTIONAL_CONTENT_FIELDS) if (policy[f] !== undefined && policy[f] !== null) out[f] = policy[f];
  return out;
}

// PostgreSQL's escape_json(): \" \\ \b \f \n \r \t, other control
// characters as \u00xx (lowercase hex); everything else literal.
function jsonbString(s) {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === '"') out += '\\"';
    else if (ch === '\\') out += '\\\\';
    else if (ch === '\b') out += '\\b';
    else if (ch === '\f') out += '\\f';
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (c < 0x20) out += `\\u${c.toString(16).padStart(4, '0')}`;
    else out += ch;
  }
  return `${out}"`;
}

// jsonb orders object keys by byte length, then bytewise.
function compareJsonbKeys(a, b) {
  const ba = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ba.length - bb.length || Buffer.compare(ba, bb);
}

// The text jsonb produces for a value: the canonical form hashed by the
// database. Deterministic for any key order of the input.
function canonicalJsonb(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new TypeError('canonicalJsonb: non-finite number');
    return String(value);
  }
  if (typeof value === 'string') return jsonbString(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJsonb).join(', ')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort(compareJsonbKeys);
    return `{${keys.map((k) => `${jsonbString(k)}: ${canonicalJsonb(value[k])}`).join(', ')}}`;
  }
  throw new TypeError(`canonicalJsonb: unsupported ${typeof value}`);
}

const sha256 = (text) => crypto.createHash('sha256').update(text, 'utf8').digest('hex');

function policyContentHash(policy) {
  return sha256(CONTENT_PREFIX + canonicalJsonb(policyContent(policy)));
}

// The database's hash when the row has one, else the mirror.
function contentHashOf(policy) {
  return typeof policy.content_hash === 'string' && /^[0-9a-f]{64}$/.test(policy.content_hash)
    ? policy.content_hash
    : policyContentHash(policy);
}

// Effective-set hash v2: what an endpoint's resolved policies ARE, not when
// they were saved. Order-independent; an empty set has a fixed hash.
function computeEffectiveSetHash(winners) {
  const entries = (winners || [])
    .map((p) => ({ type: p.type, id: p.id, content_hash: contentHashOf(p) }))
    .sort((a, b) => (a.type < b.type ? -1 : a.type > b.type ? 1 : a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return sha256(SET_PREFIX + canonicalJsonb(entries));
}

module.exports = {
  CONTENT_FIELDS,
  RESOLVED_HASH_VERSION,
  policyContent,
  canonicalJsonb,
  policyContentHash,
  contentHashOf,
  computeEffectiveSetHash,
};
