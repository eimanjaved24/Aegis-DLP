// What an administrator recorded about a device (endpoint_asset_context, 0077)
// and what that means for device risk.
//   * Criticality multiplies an existing score. It never creates one, never
//     lowers one, and an unmarked device keeps its score.
//   * Ownership confidence is reported, not scored: not knowing whose device it
//     is says nothing about how risky its activity was.
'use strict';
const { canonicalJson, sha256, levelFor } = require('./riskConfig');

const DEVICE_RISK_VERSION = 3; // 2: criticality multiplier; 3: correlated incidents
const CRITICALITY = ['low', 'medium', 'high', 'critical'];
// No larger than the largest default source weight (1.2): context may move a
// score by about one level, not replace the evidence.
const DEFAULT_CRITICALITY = Object.freeze({ high: 1.1, critical: 1.2 });

function resolveDeviceCriticality(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new TypeError('device criticality must be an object');
  const c = { ...DEFAULT_CRITICALITY, ...input };
  for (const [k, v] of Object.entries(c)) {
    if (!(k in DEFAULT_CRITICALITY)) throw new TypeError(`unknown device criticality setting ${k}`);
    if (!Number.isFinite(v) || v < 1 || v > 1.5) throw new TypeError(`device criticality ${k} must be from 1 to 1.5`);
  }
  if (c.high > c.critical) throw new TypeError('device criticality high must not exceed critical');
  return Object.freeze(c);
}

const deviceConfigHash = (resolved) => sha256(canonicalJson({ v: DEVICE_RISK_VERSION, config: resolved.device,
  criticality: resolved.deviceCriticality || DEFAULT_CRITICALITY }));

// For scoreWithIncidents: importance raises the event part, not an incident.
const importanceOf = (criticality, resolved) => ({ multiplier: (resolved.deviceCriticality || DEFAULT_CRITICALITY)[criticality] || 1,
  apply: (result) => applyCriticality(result, criticality, resolved) });

function applyCriticality(result, criticality, resolved) {
  const multiplier = (resolved.deviceCriticality || DEFAULT_CRITICALITY)[criticality] || 1;
  const out = { ...result, base_score: result.score, criticality: criticality || null, criticality_multiplier: multiplier };
  if (result.status !== 'scored') return out;
  const score = Math.min(100, Math.round(result.score * multiplier));
  return { ...out, score, level: levelFor(score, resolved.device) };
}

// The table belongs to the central engine and may not be deployed yet.
const missingTable = (error) => ['42P01', 'PGRST205'].includes(error?.code);

// Map endpoint id -> { criticality, owner_name, department }. Any other read
// error is thrown: ignoring it would lower scores and close escalations.
async function loadAssetContext(client, ids) {
  const out = new Map();
  for (let i = 0; i < ids.length; i += 100) {
    const { data, error } = await client.from('endpoint_asset_context')
      .select('endpoint_id,criticality,owner_name,department').in('endpoint_id', ids.slice(i, i + 100));
    if (missingTable(error)) return new Map();
    if (error) throw new Error(`endpoint_asset_context: ${error.message}`);
    for (const r of data || []) out.set(r.endpoint_id, r);
  }
  return out;
}

const account = (s) => String(s).trim().toLowerCase().split('\\').pop().split('@')[0];

// rows: scored events { user_id, key, group_key }. The recorded owner is free
// text, so a display name that is not an account name cannot be confirmed.
function ownershipConfidence(ownerName, rows) {
  const activities = new Map();
  for (const r of rows) if (r.user_id) activities.set(r.group_key || r.key, r.user_id);
  const counts = new Map();
  for (const u of activities.values()) counts.set(u, (counts.get(u) || 0) + 1);
  const [mainUser, n] = [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))[0] || [null, 0];
  const share = mainUser ? Math.round((n / activities.size) * 100) / 100 : null;
  const base = { owner_name: ownerName || null, main_user: mainUser, main_user_share: share, users: counts.size };
  if (ownerName) {
    if (!mainUser) return { ...base, confidence: 'medium', reason: 'owner_recorded_no_user_activity' };
    return account(ownerName) === account(mainUser)
      ? { ...base, confidence: 'high', reason: 'owner_is_main_user' }
      : { ...base, confidence: 'low', reason: 'owner_not_matched_to_main_user' };
  }
  if (!mainUser) return { ...base, confidence: 'unknown', reason: 'no_owner_and_no_user' };
  return share >= 0.8 && activities.size >= 5
    ? { ...base, confidence: 'medium', reason: 'inferred_from_activity' }
    : { ...base, confidence: 'low', reason: 'too_little_or_shared_activity' };
}

module.exports = { DEVICE_RISK_VERSION, CRITICALITY, resolveDeviceCriticality, deviceConfigHash, applyCriticality, importanceOf,
  loadAssetContext, ownershipConfidence, missingTable };
