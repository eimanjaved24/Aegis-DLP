// Composite user risk on demand: stored behaviour score + stored event scores.
'use strict';
const readModel = require('../api/readModel');
const { canonicalUserIdForQuery } = require('../identity');
const { incidentInputs, loadIncidents, scoreWithIncidents } = require('./incidentInput');
const { getActiveSettings } = require('./riskSettings');

const MAX_ROWS = 1000;

async function getCompositeRisk(client, rawUserId, now = new Date(), { behaviourAsOf } = {}) {
  const risk = await readModel.getRiskUser(client, rawUserId); // validates the id
  const userId = risk ? risk.user_id : canonicalUserIdForQuery(rawUserId);
  const active = await getActiveSettings(client);
  const config = active.resolved.user;
  const from = new Date(now.getTime() - config.windowDays * 86400000).toISOString();
  const { data, error } = await client.from('event_risk_scores')
    .select('source,source_event_id,score,occurred_at,group_key,formula_version,endpoint_id')
    .eq('user_id', userId).gte('occurred_at', from).gte('score', config.minEventScore) // rows that cannot contribute must not use up the cap
    .order('occurred_at', { ascending: false }).limit(MAX_ROWS);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  const rows = (data || []).filter((r) => r.score !== null).map((r) => ({ ...r, key: `${r.source}:${r.source_event_id}` }));
  const events = rows.map((r) => ({
    key: r.key, score: r.score, source: r.source, groupKey: r.group_key,
    formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString(),
  }));
  let behaviour = risk?.snapshot || null;
  if (behaviourAsOf) {
    const then = await client.from('ueba_user_risk_scores').select('status,score')
      .eq('user_id', userId).lte('as_of', behaviourAsOf.toISOString()).order('as_of', { ascending: false }).limit(1);
    if (then.error) throw new Error(`ueba_user_risk_scores: ${then.error.message}`);
    behaviour = then.data?.[0] || null;
  }
  const linked = await loadIncidents(client, active.resolved.incidents, from, { userId });
  const incidents = incidentInputs(linked.incidents, rows, { userId }, active.resolved.event);
  const result = scoreWithIncidents({ behaviour, events }, incidents, config, { asOf: now.toISOString() });
  return { user_id: userId, ...result, events_read: events.length, truncated: (data || []).length === MAX_ROWS,
    incidents_included: !!active.resolved.incidents?.enabled, incidents_truncated: linked.truncated, settings_version: active.version };
}
module.exports = { getCompositeRisk };
