// Composite user risk on demand: stored behaviour score + stored event scores.
'use strict';
const readModel = require('../api/readModel');
const { canonicalUserIdForQuery } = require('../identity');
const { computeCompositeRisk } = require('./compositeRisk');
const { getActiveSettings } = require('./riskSettings');

const MAX_ROWS = 1000;

async function getCompositeRisk(client, rawUserId, now = new Date()) {
  const risk = await readModel.getRiskUser(client, rawUserId); // validates the id
  const userId = risk ? risk.user_id : canonicalUserIdForQuery(rawUserId);
  const active = await getActiveSettings(client);
  const config = active.resolved.user;
  const from = new Date(now.getTime() - config.windowDays * 86400000).toISOString();
  const { data, error } = await client.from('event_risk_scores')
    .select('source,source_event_id,score,occurred_at,group_key,formula_version')
    .eq('user_id', userId).gte('occurred_at', from).gte('score', config.minEventScore) // rows that cannot contribute must not use up the cap
    .order('occurred_at', { ascending: false }).limit(MAX_ROWS);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  const events = (data || []).filter((r) => r.score !== null).map((r) => ({
    key: `${r.source}:${r.source_event_id}`, score: r.score, source: r.source, groupKey: r.group_key,
    formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString(),
  }));
  const result = computeCompositeRisk({ behaviour: risk?.snapshot || null, events }, config, { asOf: now.toISOString() });
  return { user_id: userId, ...result, events_read: events.length, truncated: (data || []).length === MAX_ROWS,
    incidents_included: false, settings_version: active.version };
}
module.exports = { getCompositeRisk };
