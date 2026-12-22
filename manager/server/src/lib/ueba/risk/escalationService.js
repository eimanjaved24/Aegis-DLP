// Escalates users and devices whose risk is high or critical (per the settings
// thresholds). The state machine is in the database (risk_escalation_apply).
'use strict';
const readModel = require('../api/readModel');
const { getRanking } = require('./rankingService');
const { getActiveSettings } = require('./riskSettings');
const { recordHistory } = require('./history');
const { applyAutoEnforcement } = require('./autoEnforcement');

const KINDS = { users: 'user', devices: 'device' };

async function evaluateEscalations(client, now = new Date()) {
  const active = await getActiveSettings(client);
  const counts = { opened: 0, raised: 0, lowered: 0, unchanged: 0, recovered: 0, suppressed: 0 };
  const apply = async (kind, id, level, score, hash, reason) => {
    const { data, error } = await client.rpc('risk_escalation_apply', { p_kind: kind, p_entity: id, p_level: level, p_score: score,
      p_config_hash: hash, p_reason: reason, p_now: now.toISOString() });
    if (error) throw new Error(`risk_escalation_apply: ${error.message}`);
    if (data in counts) counts[data] += 1;
  };
  const ranked = {};
  for (const [rankKind, kind] of Object.entries(KINDS)) {
    const ranking = await getRanking(client, { kind: rankKind, limit: 100 }, now, { includeBehaviour: false });
    ranked[rankKind] = ranking.items;
    const seen = new Set();
    for (const item of ranking.items) {
      seen.add(item.id);
      const reason = { score: item.score, level: item.level, sources: item.sources, events: item.events, settings_version: active.version };
      await apply(kind, item.id, ['high', 'critical'].includes(item.level) ? item.level : null, item.score, `settings:${active.version}`, reason);
    }
    // open escalations whose entity no longer ranks have recovered
    const open = await client.from('risk_entity_escalations').select('entity_id').eq('entity_kind', kind).in('status', ['open', 'acknowledged']).limit(500);
    if (open.error) throw new Error(`risk_entity_escalations: ${open.error.message}`);
    for (const row of open.data) if (!seen.has(row.entity_id)) await apply(kind, row.entity_id, null, 0, `settings:${active.version}`, {});
  }
  // automatic lock / clipboard lockdown for scores at the enforcement threshold
  const enforced = await applyAutoEnforcement(client, ranked, active.resolved.enforcement, active.version, now);
  return { evaluated_at: now.toISOString(), settings_version: active.version, ...counts, ...enforced, ...await recordHistory(client, now) };
}

async function listEscalations(client, query = {}) {
  const status = query.status;
  if (status !== undefined && !['open', 'acknowledged', 'resolved', 'unresolved'].includes(status)) throw new readModel.UebaInputError('invalid status');
  const { kind, level } = query;
  if (kind && !['user', 'device'].includes(kind)) throw new readModel.UebaInputError('invalid kind');
  if (level && !['high', 'critical'].includes(level)) throw new readModel.UebaInputError('invalid level');
  let q = client.from('risk_entity_escalations').select('*');
  if (kind) q = q.eq('entity_kind', kind);
  if (level) q = q.eq('level', level);
  if (status === 'unresolved') q = q.in('status', ['open', 'acknowledged']); else if (status) q = q.eq('status', status);
  const { data, error } = await q.order('opened_at', { ascending: false }).limit(100);
  if (error) throw new Error(`risk_entity_escalations: ${error.message}`);
  return { items: data };
}

async function actOnEscalation(client, id, action, actor, note, now = new Date()) {
  const { error } = await client.rpc('risk_escalation_act', { p_id: id, p_action: action, p_actor: actor, p_note: note || null, p_now: now.toISOString() });
  if (!error) return { ok: true };
  if (error.code === 'P0002') return null;
  if (error.code === '55000') throw new readModel.UebaInputError(error.message);
  throw new Error(`risk_escalation_act: ${error.message}`);
}
module.exports = { evaluateEscalations, listEscalations, actOnEscalation };
