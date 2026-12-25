// Automatic enforcement at a risk threshold (FYP-1 Module 8): when a device's
// or a user's composite risk score reaches the threshold (default 90), the
// manager queues lock_workstation and disable_clipboard for the endpoint
// concerned. Runs inside the escalation evaluation (escalationService).
//
//   * Off by default: settings.enforcement.enabled must be true.
//   * One action per entity per cooldown (default 60 minutes), read from the
//     append-only risk_auto_enforcements table, so a score that stays high
//     does not lock the workstation again on every evaluation.
//   * A user is enforced on the endpoint of their most recent scored event;
//     a device on itself. An endpoint gets at most one action per run.
//   * Commands expire (default 15 minutes): an offline endpoint is not
//     locked hours later when it reconnects.
'use strict';

const DEFAULT_ENFORCEMENT_CONFIG = Object.freeze({
  enabled: false,
  threshold: 90,
  lockWorkstation: true,
  disableClipboard: true,
  clipboardMinutes: 30,
  cooldownMinutes: 60,
  includeUsers: true,
  commandExpiryMinutes: 15,
});

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function resolveEnforcementConfig(input) {
  if (input === undefined || input === null) return DEFAULT_ENFORCEMENT_CONFIG;
  if (typeof input !== 'object' || Array.isArray(input)) throw new TypeError('enforcement settings must be an object');
  for (const k of Object.keys(input)) {
    if (!(k in DEFAULT_ENFORCEMENT_CONFIG)) throw new TypeError(`unknown enforcement setting ${k}`);
  }
  const c = { ...DEFAULT_ENFORCEMENT_CONFIG, ...input };
  for (const k of ['enabled', 'lockWorkstation', 'disableClipboard', 'includeUsers']) {
    if (typeof c[k] !== 'boolean') throw new TypeError(`enforcement.${k} must be true or false`);
  }
  const int = (k, min, max) => {
    if (!Number.isInteger(c[k]) || c[k] < min || c[k] > max) throw new TypeError(`enforcement.${k} must be a whole number from ${min} to ${max}`);
  };
  int('threshold', 50, 100);
  int('clipboardMinutes', 1, 240);
  int('cooldownMinutes', 5, 1440);
  int('commandExpiryMinutes', 1, 60);
  if (c.enabled && !c.lockWorkstation && !c.disableClipboard) {
    throw new TypeError('enforcement is enabled but no action is selected');
  }
  return Object.freeze(c);
}

function actionsFor(config) {
  const a = [];
  if (config.lockWorkstation) a.push('lock_workstation');
  if (config.disableClipboard) a.push('disable_clipboard');
  return a;
}

// Pure: which entities reach the threshold, and on which endpoint each is
// enforced. `userEndpoints` maps a user id to the endpoint of their latest
// scored event. Highest score first; one entry per endpoint.
function planAutoEnforcement({ devices = [], users = [] }, userEndpoints, config) {
  if (!config.enabled) return [];
  const candidates = [];
  for (const d of devices) {
    if (d.score >= config.threshold && UUID_RE.test(String(d.id))) {
      candidates.push({ entity_kind: 'device', entity_id: d.id, endpoint_id: d.id, score: d.score, level: d.level, sources: d.sources || [] });
    }
  }
  if (config.includeUsers) {
    for (const u of users) {
      const ep = userEndpoints.get(u.id);
      if (u.score >= config.threshold && ep) {
        candidates.push({ entity_kind: 'user', entity_id: u.id, endpoint_id: ep, score: u.score, level: u.level, sources: u.sources || [] });
      }
    }
  }
  candidates.sort((a, b) => b.score - a.score || (a.entity_kind < b.entity_kind ? -1 : 1));
  const seen = new Set();
  return candidates.filter((c) => (seen.has(c.endpoint_id) ? false : (seen.add(c.endpoint_id), true)));
}

// The endpoint of each user's most recent scored event in the last day.
async function latestEndpointsFor(client, userIds, now) {
  const map = new Map();
  if (!userIds.length) return map;
  const since = new Date(now.getTime() - 86400000).toISOString();
  for (let i = 0; i < userIds.length; i += 100) {
    const { data, error } = await client.from('event_risk_scores').select('user_id,endpoint_id,occurred_at')
      .in('user_id', userIds.slice(i, i + 100)).gte('occurred_at', since)
      .order('occurred_at', { ascending: false }).limit(2000);
    if (error) throw new Error(`event_risk_scores: ${error.message}`);
    for (const r of data || []) if (r.endpoint_id && !map.has(r.user_id)) map.set(r.user_id, r.endpoint_id);
  }
  return map;
}

async function inCooldown(client, target, config, now) {
  const since = new Date(now.getTime() - config.cooldownMinutes * 60000).toISOString();
  const byEntity = await client.from('risk_auto_enforcements').select('id')
    .eq('entity_kind', target.entity_kind).eq('entity_id', target.entity_id).gte('created_at', since).limit(1);
  if (byEntity.error) throw new Error(`risk_auto_enforcements: ${byEntity.error.message}`);
  if (byEntity.data.length) return true;
  // the same endpoint was just enforced for another entity (e.g. its user)
  const byEndpoint = await client.from('risk_auto_enforcements').select('id')
    .eq('endpoint_id', target.endpoint_id).gte('created_at', since).limit(1);
  if (byEndpoint.error) throw new Error(`risk_auto_enforcements: ${byEndpoint.error.message}`);
  return byEndpoint.data.length > 0;
}

// Queues the commands and records the action. Returns counters.
async function applyAutoEnforcement(client, ranked, config, settingsVersion, now = new Date()) {
  const counts = { auto_enforced: 0, auto_enforcement_cooldown: 0, auto_enforcement_failed: 0 };
  if (!config.enabled) return counts;
  const userEndpoints = config.includeUsers
    ? await latestEndpointsFor(client, (ranked.users || []).filter((u) => u.score >= config.threshold).map((u) => u.id), now)
    : new Map();
  const plan = planAutoEnforcement(ranked, userEndpoints, config);
  const actions = actionsFor(config);
  const expires = new Date(now.getTime() + config.commandExpiryMinutes * 60000).toISOString();
  for (const target of plan) {
    if (await inCooldown(client, target, config, now)) {
      counts.auto_enforcement_cooldown += 1;
      continue;
    }
    const reason = `Automatic: ${target.entity_kind} risk ${target.score} reached the enforcement threshold ${config.threshold} (risk settings v${settingsVersion}).`;
    const rows = actions.map((type) => ({
      endpoint_id: target.endpoint_id,
      command_type: type,
      requested_by: null,
      requested_role: 'system',
      parameters: type === 'disable_clipboard' ? { minutes: String(config.clipboardMinutes) } : {},
      expires_at: expires,
      reason,
    }));
    const inserted = await client.from('remote_commands').insert(rows).select('id');
    if (inserted.error) {
      // e.g. the endpoint was removed meanwhile; the next run tries again
      console.error('[risk-auto-enforcement] could not queue commands:', inserted.error.message);
      counts.auto_enforcement_failed += 1;
      continue;
    }
    const record = await client.from('risk_auto_enforcements').insert({
      entity_kind: target.entity_kind, entity_id: target.entity_id, endpoint_id: target.endpoint_id,
      score: target.score, threshold: config.threshold, settings_version: settingsVersion, actions,
      command_ids: inserted.data.map((r) => r.id),
      reason: { level: target.level, sources: target.sources, clipboard_minutes: config.disableClipboard ? config.clipboardMinutes : null },
      created_at: now.toISOString(),
    });
    if (record.error) throw new Error(`risk_auto_enforcements: ${record.error.message}`);
    counts.auto_enforced += 1;
  }
  return counts;
}

async function listAutoEnforcements(client, { limit = 50 } = {}) {
  const n = Math.min(200, Math.max(1, Number(limit) || 50));
  const { data, error } = await client.from('risk_auto_enforcements').select('*').order('created_at', { ascending: false }).limit(n);
  if (error) throw new Error(`risk_auto_enforcements: ${error.message}`);
  return { items: data };
}

module.exports = {
  DEFAULT_ENFORCEMENT_CONFIG, resolveEnforcementConfig, planAutoEnforcement, applyAutoEnforcement, listAutoEnforcements, actionsFor,
};
