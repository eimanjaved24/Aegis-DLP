// Stored score history (migration 0069). Recording never breaks the caller.
'use strict';
const { getRanking } = require('./rankingService');
const { getActiveSettings } = require('./riskSettings');
const { COMPOSITE_VERSION } = require('./compositeRisk');
const { canonicalJson, sha256 } = require('./riskConfig');
const { DEVICE_RISK_VERSION, deviceConfigHash } = require('./deviceContext');

const KINDS = { users: ['user', 'user'], devices: ['device', 'device'], sessions: ['session', 'session'] };

async function recordHistory(client, now = new Date()) {
  const out = { history_recorded: 0, history_failed: false };
  try {
    const active = await getActiveSettings(client);
    for (const [rankKind, [kind, group]] of Object.entries(KINDS)) {
      const device = kind === 'device';
      const hash = device ? deviceConfigHash(active.resolved) : sha256(canonicalJson({ v: COMPOSITE_VERSION, config: active.resolved[group] }));
      const { items } = await getRanking(client, { kind: rankKind, limit: 100, days: 90 }, now);
      for (const i of items) {
        const { data, error } = await client.rpc('risk_history_record', { p_kind: kind, p_entity: i.id, p_score: i.score,
          p_level: i.level, p_formula: device ? DEVICE_RISK_VERSION : COMPOSITE_VERSION, p_config_hash: hash, p_settings: active.version,
          p_sources: i.sources, p_now: now.toISOString() });
        if (error) throw new Error(error.message);
        if (data === true) out.history_recorded += 1;
      }
    }
  } catch (err) {
    console.error('[risk-history] not recorded:', err.message);
    out.history_failed = true;
  }
  return out;
}

async function listHistory(client, kind, id, limit = 30) {
  const { data, error } = await client.from('risk_score_history')
    .select('score,level,formula_version,config_hash,settings_version,sources,recorded_at')
    .eq('entity_kind', kind).eq('entity_id', id).order('recorded_at', { ascending: false }).limit(limit);
  if (error) return { available: false, items: [] }; // e.g. 0069 not applied yet
  return { available: true, items: data || [] };
}
module.exports = { recordHistory, listHistory };
