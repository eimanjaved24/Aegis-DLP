// Device risk on demand. Reuses the event aggregation of compositeRisk.js
// (dedup, activity groups, decay, repeat cap, source damping). No behaviour part.
'use strict';
const readModel = require('../api/readModel');
const { UUID_RE } = require('../identity');
const { incidentInputs, loadIncidents, scoreWithIncidents } = require('./incidentInput');
const { getActiveSettings } = require('./riskSettings');
const { DEVICE_RISK_VERSION, deviceConfigHash, importanceOf, loadAssetContext, ownershipConfidence } = require('./deviceContext');

const MAX_ROWS = 1000;

async function getDeviceRisk(client, endpointId, now = new Date()) {
  if (!UUID_RE.test(endpointId)) throw new readModel.UebaInputError('endpointId must be a UUID');
  const found = await client.from('endpoints').select('id').eq('id', endpointId).limit(1);
  if (found.error) throw new Error(`endpoints: ${found.error.message}`);
  if (!found.data.length) return null;

  const active = await getActiveSettings(client);
  const config = active.resolved.device;
  const from = new Date(now.getTime() - config.windowDays * 86400000).toISOString();
  const { data, error } = await client.from('event_risk_scores')
    .select('source,source_event_id,score,occurred_at,group_key,formula_version,user_id,endpoint_id')
    .eq('endpoint_id', endpointId).gte('occurred_at', from).gte('score', config.minEventScore) // rows that cannot contribute must not use up the cap
    .order('occurred_at', { ascending: false }).limit(MAX_ROWS);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  const rows = data.filter((r) => r.score !== null).map((r) => ({ ...r, key: `${r.source}:${r.source_event_id}` }));
  const linked = await loadIncidents(client, active.resolved.incidents, from, { endpointId });
  const incidents = incidentInputs(linked.incidents, rows, { endpointId }, active.resolved.event);
  const asset = (await loadAssetContext(client, [endpointId])).get(endpointId) || null;
  const result = scoreWithIncidents({ events: rows.map((r) => ({
    key: r.key, score: r.score, source: r.source, groupKey: r.group_key,
    formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString(),
  })) }, incidents, config, { asOf: now.toISOString() }, importanceOf(asset?.criticality, active.resolved));
  return { endpoint_id: endpointId, status: result.status, score: result.score, level: result.level,
    formula_version: DEVICE_RISK_VERSION, config_hash: deviceConfigHash(active.resolved), as_of: result.as_of,
    sources: result.sources, settings_version: active.version, events_read: rows.length, truncated: data.length === MAX_ROWS,
    base_score: result.base_score, criticality: result.criticality, criticality_multiplier: result.criticality_multiplier,
    department: asset?.department || null,
    ownership: ownershipConfidence(asset?.owner_name, rows),
    incident_part: result.incident_part, incidents: result.incidents, incidents_included: !!active.resolved.incidents?.enabled,
    incidents_truncated: linked.truncated,
    attributed_users: [...new Set(rows.map((r) => r.user_id).filter(Boolean))].sort() };
}
module.exports = { getDeviceRisk };
