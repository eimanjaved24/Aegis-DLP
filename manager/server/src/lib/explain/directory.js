// Who is this person in the organisation? Read-only lookup of job title,
// department, manager and groups in Active Directory or another LDAP
// directory. Off unless LDAP_URL is set.
//
// The role is context for the analyst. It never changes a severity, a risk
// score or a decision, and nothing found here is stored: results stay in
// memory for a few minutes.
//
// A local Windows account must not be shown with the job of a domain user who
// happens to share the name, so an account is only looked up when its SID is
// known, or when its domain part is LDAP_DOMAIN.

const fs = require('node:fs');
const { Client, EqualityFilter } = require('ldapts');
const { normalizeUserId, normalizeSid } = require('../ueba/identity');

const FOUND_TTL_MS = 10 * 60 * 1000;
const MISSING_TTL_MS = 60 * 1000;
const MAX_CACHE = 500;
const MAX_GROUPS = 15;
const ACCOUNT_DISABLED = 0x2; // userAccountControl flag
const PRIVILEGED_GROUPS = new Set(['domain admins', 'enterprise admins', 'schema admins', 'administrators', 'account operators', 'backup operators']);

// -> null (not configured) or { config } or { error }
function loadDirectoryConfig(env = process.env) {
  if (!env.LDAP_URL) return null;
  const missing = ['LDAP_BIND_DN', 'LDAP_BIND_PASSWORD', 'LDAP_BASE_DN', 'LDAP_DOMAIN'].filter((k) => !env[k]);
  if (missing.length) return { error: `${missing.join(', ')} must be set when LDAP_URL is set` };
  if (!/^ldaps?:\/\/\S+$/i.test(env.LDAP_URL)) return { error: 'LDAP_URL must start with ldaps:// or ldap://' };
  const ldaps = /^ldaps:/i.test(env.LDAP_URL);
  const startTls = env.LDAP_STARTTLS === 'true';
  if (!ldaps && !startTls && env.LDAP_ALLOW_INSECURE !== 'true') {
    return { error: 'LDAP_URL is unencrypted: use ldaps://, or set LDAP_STARTTLS=true' };
  }
  const attribute = env.LDAP_USER_ATTRIBUTE || 'sAMAccountName';
  if (!/^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(attribute)) return { error: 'LDAP_USER_ATTRIBUTE is not a valid attribute name' };
  let ca;
  if (env.LDAP_CA_FILE) {
    try { ca = fs.readFileSync(env.LDAP_CA_FILE); } catch { return { error: 'LDAP_CA_FILE cannot be read' }; }
  }
  return {
    config: {
      url: env.LDAP_URL, bindDn: env.LDAP_BIND_DN, bindPassword: env.LDAP_BIND_PASSWORD, baseDn: env.LDAP_BASE_DN,
      domains: env.LDAP_DOMAIN.split(',').map((d) => d.trim().toLowerCase()).filter(Boolean),
      startTls: startTls && !ldaps, attribute, tlsOptions: ca ? { ca } : undefined,
    },
  };
}

// What to search for, or null when the account is not one of this directory's.
function searchKey(config, userName, userSid) {
  const { sid, service } = normalizeSid(userSid);
  if (service) return null;
  if (sid && config.attribute.toLowerCase() === 'samaccountname') return { attribute: 'objectSid', value: sid };
  const { userId } = normalizeUserId(userName);
  if (!userId) return null;
  const windows = /^([^\\]+)\\([^\\]+)$/.exec(userId);
  if (windows) return config.domains.includes(windows[1]) ? { attribute: config.attribute, value: windows[2] } : null;
  const upn = /^([^@\s]+)@([^@\s]+)$/.exec(userId);
  if (upn && config.domains.includes(upn[2])) return { attribute: 'userPrincipalName', value: userId };
  return null;
}

const asList = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]).map(String).filter(Boolean);
// eslint-disable-next-line no-control-regex
const text = (v, max = 120) => (asList(v)[0] || '').replace(/[\u0000-\u001f\u007f]+/g, ' ').trim().slice(0, max) || null;
// "CN=Smith\, Jane,OU=Staff,DC=corp" -> "Smith, Jane"
function commonName(dn) {
  const m = /^[A-Za-z]+=((?:\\.|[^,\\])+)/.exec(dn);
  return m ? text(m[1].replace(/\\(.)/g, '$1')) : null;
}

function toProfile(entry) {
  // Attribute names are case-insensitive in LDAP.
  const e = Object.fromEntries(Object.entries(entry).map(([k, v]) => [k.toLowerCase(), v]));
  const groups = asList(e.memberof).map(commonName).filter(Boolean);
  const flags = Number(asList(e.useraccountcontrol)[0]);
  const manager = asList(e.manager)[0];
  return {
    display_name: text(e.displayname) || text(e.cn),
    title: text(e.title),
    department: text(e.department),
    manager: manager ? commonName(manager) : null,
    groups: groups.slice(0, MAX_GROUPS),
    privileged: groups.some((g) => PRIVILEGED_GROUPS.has(g.toLowerCase())),
    disabled: Number.isInteger(flags) ? (flags & ACCOUNT_DISABLED) !== 0 : null,
  };
}

async function search(config, key) {
  const client = new Client({ url: config.url, timeout: 5000, connectTimeout: 5000, tlsOptions: config.startTls ? undefined : config.tlsOptions });
  try {
    if (config.startTls) await client.startTLS(config.tlsOptions || {});
    await client.bind(config.bindDn, config.bindPassword);
    const { searchEntries } = await client.search(config.baseDn, {
      scope: 'sub', sizeLimit: 2, timeLimit: 5,
      // The library escapes the value, so an account name cannot change the filter.
      filter: new EqualityFilter(key),
      attributes: ['displayName', 'cn', 'title', 'department', 'manager', 'memberOf', 'userAccountControl'],
    });
    return searchEntries;
  } finally {
    await client.unbind().catch(() => {});
  }
}

// Returns lookupUser(userName, userSid) -> { status, profile? }, never throws.
// status: not_configured | not_in_directory | found | ambiguous | unavailable
function createDirectory({ env = process.env, logger = console, now = Date.now } = {}) {
  const loaded = loadDirectoryConfig(env);
  if (loaded?.error) logger.error(`[directory] disabled: ${loaded.error}`);
  const cache = new Map();

  async function lookupUser(userName, userSid) {
    if (!loaded) return { status: 'not_configured' };
    if (loaded.error) return { status: 'unavailable' };
    const key = searchKey(loaded.config, userName, userSid);
    if (!key) return { status: 'not_in_directory' };
    const id = `${key.attribute}=${key.value}`;
    const hit = cache.get(id);
    if (hit && hit.until > now()) return hit.result;

    let result;
    try {
      const entries = await search(loaded.config, key);
      if (entries.length === 0) result = { status: 'not_in_directory' };
      else if (entries.length > 1) result = { status: 'ambiguous' };
      else result = { status: 'found', profile: toProfile(entries[0]) };
    } catch (err) {
      if (err?.name === 'SizeLimitExceededError') result = { status: 'ambiguous' };
      else {
        // The error text can quote the bind DN; log the kind of failure only.
        logger.error(`[directory] lookup failed: ${err?.name || 'error'} ${err?.code ?? ''}`.trim());
        result = { status: 'unavailable' };
      }
    }
    if (cache.size >= MAX_CACHE) cache.delete(cache.keys().next().value);
    cache.set(id, { result, until: now() + (result.status === 'found' ? FOUND_TTL_MS : MISSING_TTL_MS) });
    return result;
  }
  return { lookupUser };
}

module.exports = { createDirectory, loadDirectoryConfig, searchKey, toProfile, commonName };
