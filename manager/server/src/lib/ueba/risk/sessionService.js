// Session risk on demand: the event scores that belong to one Windows session,
// aggregated like device risk (dedup, activity groups, repeat cap, source damping).
'use strict';
const readModel = require('../api/readModel');
const { UUID_RE } = require('../identity');
const { computeCompositeRisk } = require('./compositeRisk');
const { getActiveSettings } = require('./riskSettings');

const SESSION_RISK_VERSION = 1;
const MAX_ROWS = 1000;

async function getSessionRisk(client, endpointId, sessionKey, now = new Date()) {
  if (!UUID_RE.test(endpointId) || !UUID_RE.test(sessionKey)) throw new readModel.UebaInputError('endpointId and sessionKey must be UUIDs');
  const found = await client.from('user_sessions')
    .select('endpoint_id,session_key,windows_session_id,user_sid,user_name,session_kind,state,end_status,started_at,first_seen_at,ended_at,last_event_at,start_confidence')
    .eq('endpoint_id', endpointId).eq('session_key', sessionKey).limit(1);
  if (found.error) throw new Error(`user_sessions: ${found.error.message}`);
  const s = found.data[0];
  if (!s) return null;

  const active = await getActiveSettings(client);
  const config = active.resolved.session;
  const from = s.started_at || s.first_seen_at;
  const to = s.ended_at || (s.end_status === 'open' ? now.toISOString() : s.last_event_at);
  const { data, error } = await client.from('event_risk_scores')
    .select('source,source_event_id,score,occurred_at,group_key,formula_version')
    .eq('endpoint_id', endpointId).eq('windows_session_id', s.windows_session_id)
    .gte('occurred_at', new Date(from).toISOString()).lte('occurred_at', new Date(to).toISOString())
    .gte('score', config.minEventScore) // rows that cannot contribute must not use up the cap
    .order('occurred_at', { ascending: false }).limit(MAX_ROWS);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  const rows = data.filter((r) => r.score !== null);
  const result = computeCompositeRisk({ events: rows.map((r) => ({
    key: `${r.source}:${r.source_event_id}`, score: r.score, source: r.source, groupKey: r.group_key,
    formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString(),
  })) }, config, { asOf: new Date(to).toISOString() });
  return { endpoint_id: endpointId, session_key: sessionKey, windows_session_id: s.windows_session_id,
    user_name: s.user_name, user_attributed: Boolean(s.user_sid || s.user_name), session_kind: s.session_kind,
    state: s.state, end_status: s.end_status, history_complete: s.start_confidence === 'confirmed',
    window_start: new Date(from).toISOString(), window_end: new Date(to).toISOString(),
    status: result.status, score: result.score, level: result.level, formula_version: SESSION_RISK_VERSION,
    config_hash: result.config_hash, settings_version: active.version, sources: result.sources,
    events_read: rows.length, truncated: data.length === MAX_ROWS };
}
module.exports = { getSessionRisk };
