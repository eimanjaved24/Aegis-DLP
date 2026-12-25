// What an agent says about its platform (register / heartbeat) and which
// effective policies it could not carry out (policy ack). Migration 0091.
//
// These writes are separate and best effort: a manager whose database does
// not have 0091 yet still registers endpoints and accepts heartbeats, and an
// agent that sends none of it is treated exactly as before.
const { supabase } = require('./supabaseClient');

const PLATFORMS = ['windows', 'linux'];
const CAPABILITY_STATUSES = ['supported', 'partial', 'unsupported', 'not_configured', 'error'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// eslint-disable-next-line no-control-regex
const clean = (v, max) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) || null : null);

function capabilitiesOf(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const out = {};
  for (const [name, c] of Object.entries(value).slice(0, 40)) {
    if (!/^[a-z_]{2,40}$/.test(name) || !c || !CAPABILITY_STATUSES.includes(c.monitoring) || !CAPABILITY_STATUSES.includes(c.enforcement)) continue;
    out[name] = { monitoring: c.monitoring, enforcement: c.enforcement, detail: clean(c.detail, 200) };
  }
  return Object.keys(out).length ? out : null;
}

// Null when the body carries no (valid) platform.
function platformUpdate(body) {
  if (!body || !PLATFORMS.includes(body.platform)) return null;
  return {
    platform: body.platform,
    os_name: clean(body.os_name, 200),
    architecture: /^[a-z0-9_]{1,20}$/.test(body.architecture || '') ? body.architecture : null,
    kernel_version: clean(body.kernel_version, 200),
    capabilities: capabilitiesOf(body.capabilities),
  };
}

const isMissingColumn = (error) => ['42703', 'PGRST204'].includes(error?.code);
let warned = false;
async function save(endpointId, update) {
  const { error } = await supabase.from('endpoints').update(update).eq('id', endpointId);
  if (!error) return true;
  if (!isMissingColumn(error)) console.error('[platform] update failed:', error.message);
  else if (!warned) {
    warned = true;
    console.warn('[platform] migration 0091 is not applied: platform and capability details are not stored.');
  }
  return false;
}

// Heartbeats repeat the same report; it is written when it changes.
const lastReport = new Map();
async function recordPlatform(endpointId, body) {
  const update = platformUpdate(body);
  if (!update) return;
  const key = JSON.stringify(update);
  if (lastReport.get(endpointId) === key) return;
  if (await save(endpointId, update)) lastReport.set(endpointId, key);
}

// Agents that support every type send no list; nothing is written for them.
async function recordUnsupportedPolicies(endpointId, items, winners) {
  if (!Array.isArray(items)) return;
  const effective = new Map(winners.map((p) => [p.id, p.type]));
  const list = items
    .filter((i) => i && UUID_RE.test(i.policy_id || '') && effective.has(i.policy_id))
    .map((i) => ({ policy_id: i.policy_id, type: effective.get(i.policy_id), reason: clean(i.reason, 200) }));
  await save(endpointId, { unsupported_policies: list });
}

// Policy ids an endpoint row says it cannot carry out.
const unsupportedIds = (endpoint) => new Set((Array.isArray(endpoint.unsupported_policies) ? endpoint.unsupported_policies : []).map((i) => i.policy_id));

module.exports = { platformUpdate, recordPlatform, recordUnsupportedPolicies, unsupportedIds };
