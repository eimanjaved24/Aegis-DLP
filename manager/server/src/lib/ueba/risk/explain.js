// Why a user, device or session has its score: the score itself, the events
// behind it, the value 24 hours ago and the stored history.
'use strict';
const readModel = require('../api/readModel');
const { SOURCES } = require('./eventRisk');
const { getCompositeRisk } = require('./compositeService');
const { getDeviceRisk } = require('./deviceService');
const { getSessionRisk } = require('./sessionService');
const { getActiveSettings } = require('./riskSettings');
const { listHistory } = require('./history');
const { riskNarrative, eventNarrative } = require('./narrative');

const EVENT_COLUMNS = 'source,source_event_id,endpoint_id,user_id,occurred_at,status,score,level,formula_version,config_hash,factors,missing';
const json = (v) => (typeof v === 'string' ? JSON.parse(v) : v);
const shape = (r) => ({ ...r, factors: json(r.factors), missing: json(r.missing) });

async function contributors(client, kind, result, config, now) {
  let q = client.from('event_risk_scores').select(`${EVENT_COLUMNS},windows_session_id`).gte('score', config.minEventScore);
  let end = now;
  if (kind === 'sessions') {
    end = new Date(result.window_end);
    q = q.eq('endpoint_id', result.endpoint_id).eq('windows_session_id', result.windows_session_id)
      .gte('occurred_at', result.window_start).lte('occurred_at', result.window_end);
  } else {
    q = q.eq(kind === 'users' ? 'user_id' : 'endpoint_id', kind === 'users' ? result.user_id : result.endpoint_id)
      .gte('occurred_at', new Date(now.getTime() - config.windowDays * 86400000).toISOString()).lte('occurred_at', now.toISOString());
  }
  const { data, error } = await q.order('score', { ascending: false }).limit(200);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  const seen = new Set();
  return data.sort((a, b) => b.formula_version - a.formula_version)
    .filter((r) => !seen.has(`${r.source}:${r.source_event_id}`) && seen.add(`${r.source}:${r.source_event_id}`))
    .map((r) => ({ ...shape(r), weighted: Math.round(r.score * 0.5 ** (Math.max(0, end - Date.parse(r.occurred_at)) / 86400000 / config.halfLifeDays)) }))
    .sort((a, b) => b.weighted - a.weighted).slice(0, 10);
}

async function explainRisk(client, kind, id, sessionKey, now = new Date()) {
  const lookup = { users: (at) => getCompositeRisk(client, id, at), devices: (at) => getDeviceRisk(client, id, at),
    sessions: (at) => getSessionRisk(client, id, sessionKey, at) }[kind];
  if (!lookup) throw new readModel.UebaInputError('kind must be users, devices or sessions');
  const result = await lookup(now);
  if (!result) return null;
  const active = await getActiveSettings(client);
  const config = active.resolved[{ users: 'user', devices: 'device', sessions: 'session' }[kind]];

  let previous = null;
  let behaviour = null;
  if (kind === 'devices') previous = (await lookup(new Date(now.getTime() - 86400000))).score;
  if (kind === 'users') {
    const at = new Date(now.getTime() - 86400000);
    const then = await getCompositeRisk(client, id, at, { behaviourAsOf: at });
    previous = result.behaviour_score !== null && then.behaviour_score === null ? null : then.score;
    const risk = await readModel.getRiskUser(client, id);
    const s = risk?.snapshot;
    if (s) behaviour = { as_of: s.as_of, status: s.status, score: s.score, classified: s.classified_count,
      flagged: s.flagged_count, anomalous: s.anomalous_count, scoring_version: s.scoring_version };
  }
  const events = await contributors(client, kind, result, config, now);
  const weights = active.resolved.event.sourceWeights;
  const entity = kind === 'users' ? result.user_id : kind === 'sessions' ? `${id}/${sessionKey}` : id;
  const out = { kind, current: result, previous_score: previous,
    change: previous === null || result.score === null ? null : result.score - previous,
    behaviour, events, source_weights: Object.fromEntries(events.map((e) => [e.source, weights[e.source]])),
    enforcement: active.resolved.enforcement || null,
    incidents: result.incidents || [], incidents_included: !!result.incidents_included, incidents_truncated: !!result.incidents_truncated,
    history: await listHistory(client, kind.slice(0, -1), entity) };
  return { ...out, narrative: riskNarrative(out) };
}

async function getEventRisk(client, source, eventId) {
  if (!SOURCES.includes(source)) throw new readModel.UebaInputError('unknown source');
  if (typeof eventId !== 'string' || !eventId || eventId.length > 100) throw new readModel.UebaInputError('invalid event id');
  const { data, error } = await client.from('event_risk_scores').select(EVENT_COLUMNS)
    .eq('source', source).eq('source_event_id', eventId).order('formula_version', { ascending: false }).limit(20);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  if (!data.length) return null;
  const records = data.map(shape);
  return { source, event_id: eventId, records, narrative: eventNarrative(source, records) };
}
module.exports = { explainRisk, getEventRisk };
