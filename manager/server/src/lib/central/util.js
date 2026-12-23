// Small pure helpers shared by the central normalizers. Nothing here throws.

const net = require('node:net');
const crypto = require('node:crypto');
const { EVENT_ID_NAMESPACE, FORBIDDEN_METADATA_KEYS } = require('./constants');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function str(value, max) {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  return t ? t.slice(0, max) : null;
}

function num(value) {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

function int(value, min, max) {
  const n = num(value);
  return n !== null && Number.isInteger(n) && n >= min && n <= max ? n : null;
}

// A vocabulary token safe to store and compare: lower-case [a-z0-9_].
function token(value, max = 32) {
  const t = str(value, 128);
  if (!t) return null;
  const s = t.toLowerCase().replace(/[^a-z0-9_]/g, '_').replace(/_+/g, '_').replace(/^_|_$/g, '').slice(0, max);
  return s || null;
}

// Last path segment of a process name/path; null when nothing usable is left.
function processBaseName(value) {
  const t = str(value, 1024);
  if (!t) return null;
  const base = t.split(/[\\/]/).pop().trim().slice(0, 260);
  return base || null;
}

function fileExtension(value) {
  const t = str(value, 64);
  if (!t) return null;
  const e = t.toLowerCase().replace(/^\./, '');
  return /^[a-z0-9_+-]{1,32}$/.test(e) ? e : null;
}

// A DNS name / host as stored: lower-case, no trailing dot. null when it
// could not be a host name.
function hostName(value) {
  const t = str(value, 300);
  if (!t) return null;
  const h = t.toLowerCase().replace(/\.$/, '');
  return h.length <= 253 && /^[a-z0-9_]([a-z0-9_.:-]*[a-z0-9_])?$/.test(h) ? h : null;
}

// An IP address in canonical text form. Accepts the "/32" or "/128" suffix
// PostgreSQL's inet adds. null for anything else.
function ipAddress(value) {
  if (typeof value !== 'string') return null;
  const t = value.trim().replace(/\/(32|128)$/, '');
  return net.isIP(t) ? t.toLowerCase() : null;
}

// A SHA-256 as 64 lower-case hex characters, or null.
function sha256Hex(value) {
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value.trim()) ? value.trim().toLowerCase() : null;
}

// Windows paths are case-insensitive and use either slash; two sources
// reporting the same file differently must still match. UNC prefix (\\) is kept.
function normalizePath(value) {
  if (typeof value !== 'string') return null;
  let p = value.trim();
  if (!p) return null;
  p = p.replace(/\//g, '\\');
  const unc = p.startsWith('\\\\');
  p = p.replace(/\\+/g, '\\');
  if (unc) p = `\\${p}`;
  p = p.replace(/\\+$/, '').toLowerCase();
  return p || null;
}

// "fp1-" + 128 bits of SHA-256 of the normalised path. Lets two sources
// agree it is the same file without the canonical store holding the path.
// A pseudonym, not a secret: the source rows (RLS-protected) still hold the path.
function hashFilePath(value) {
  const p = normalizePath(value);
  if (!p) return null;
  return `fp1-${crypto.createHash('sha256').update(p, 'utf8').digest('hex').slice(0, 32)}`;
}

function uuidV5(name, namespace = EVENT_ID_NAMESPACE) {
  const ns = Buffer.from(namespace.replace(/-/g, ''), 'hex');
  const h = crypto.createHash('sha1').update(ns).update(String(name), 'utf8').digest();
  h[6] = (h[6] & 0x0f) | 0x50;
  h[8] = (h[8] & 0x3f) | 0x80;
  const x = h.subarray(0, 16).toString('hex');
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-${x.slice(12, 16)}-${x.slice(16, 20)}-${x.slice(20, 32)}`;
}

// Same source row -> same canonical id, always.
function canonicalEventId(sourceTable, sourceRowId) {
  return uuidV5(`${sourceTable}:${String(sourceRowId).toLowerCase()}`);
}

const FORBIDDEN = new Set(FORBIDDEN_METADATA_KEYS);

// Metadata: scalars only (strings clipped to 128), plus one level of string
// values under `source_keys`. Empty values and forbidden keys are dropped.
function cleanMetadata(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (FORBIDDEN.has(k) || v === null || v === undefined || v === '') continue;
    if (k === 'source_keys' && v && typeof v === 'object' && !Array.isArray(v)) {
      const keys = {};
      for (const [kk, vv] of Object.entries(v)) {
        if (FORBIDDEN.has(kk) || typeof vv !== 'string' || !vv) continue;
        keys[kk] = vv.slice(0, 128);
      }
      if (Object.keys(keys).length) out.source_keys = keys;
    } else if (typeof v === 'string') out[k] = v.slice(0, 128);
    else if (typeof v === 'number' && Number.isFinite(v)) out[k] = v;
    else if (typeof v === 'boolean') out[k] = v;
  }
  return out;
}

// Indicator tokens: "prefix:value" built from vocabulary tokens.
function indicator(prefix, value, max = 40) {
  const t = token(value, max);
  return t ? `${prefix}:${t}` : null;
}

module.exports = {
  UUID_RE, str, num, int, token, processBaseName, fileExtension, hostName, ipAddress, sha256Hex,
  normalizePath, hashFilePath, uuidV5, canonicalEventId, cleanMetadata, indicator,
};
