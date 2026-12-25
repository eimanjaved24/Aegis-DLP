// SOC ranking: highest-risk users, devices and events from stored event scores.
// User scores are the same composite as the user lookup (behaviour + events).
// With a source filter, or with includeBehaviour:false (escalations), and for
// devices, they are event-based only. Bounded reads; `truncated` says so.
'use strict';
const { UUID_RE } = require('../identity');
const readModel = require('../api/readModel');
const { SOURCES } = require('./eventRisk');
const { computeCompositeRisk } = require('./compositeRisk');
const { getActiveSettings } = require('./riskSettings');
const { entitiesOf, incidentInputs, loadIncidents, scoreWithIncidents } = require('./incidentInput');
const { importanceOf, loadAssetContext } = require('./deviceContext');

const MAX_ROWS = 5000;
const KINDS = ['users', 'devices', 'events', 'sessions'];

// Stored behaviour snapshots, keyed by user: everyone in `ids` plus the highest scorers.
async function currentBehaviour(client, ids) {
  const read = async (q) => {
    const { data, error } = await q;
    if (error) throw new Error(`ueba_user_risk_state: ${error.message}`);
    return data || [];
  };
  const state = () => client.from('ueba_user_risk_state').select('user_id,status,score');
  const top = await read(state().eq('status', 'scored').order('score', { ascending: false }).limit(100));
  const mine = [];
  for (let i = 0; i < ids.length; i += 100) mine.push(...await read(state().in('user_id', ids.slice(i, i + 100))));
  return new Map([...top, ...mine].map((r) => [r.user_id, { status: r.status, score: r.score }]));
}

// The snapshot that was current at `at`, or null if there was none yet.
async function behaviourAt(client, userId, at) {
  const { data, error } = await client.from('ueba_user_risk_scores').select('status,score')
    .eq('user_id', userId).lte('as_of', at.toISOString()).order('as_of', { ascending: false }).limit(1);
  if (error) throw new Error(`ueba_user_risk_scores: ${error.message}`);
  return data?.[0] || null;
}

function parseOptions(q = {}) {
  const num = (name, def, min, max) => {
    if (q[name] === undefined) return def;
    const v = Number(q[name]);
    if (!Number.isInteger(v) || v < min || v > max) throw new readModel.UebaInputError(`${name} must be an integer from ${min} to ${max}`);
    return v;
  };
  const kind = q.kind === undefined ? 'users' : q.kind;
  if (!KINDS.includes(kind)) throw new readModel.UebaInputError('kind must be users, devices or events');
  if (q.source !== undefined && !SOURCES.includes(q.source)) throw new readModel.UebaInputError('unknown source');
  return { kind, source: q.source, limit: num('limit', 20, 1, 100), days: num('days', 7, 1, 90), minScore: num('min_score', 0, 0, 100) };
}

function parseFilters(query = {}) {
  const f = {};
  for (const [k, allowed] of [['level', ['low', 'medium', 'high', 'critical']], ['trend', ['up', 'down']]]) {
    if (query[k]) { if (!allowed.includes(query[k])) throw new readModel.UebaInputError(`${k} must be one of ${allowed.join(', ')}`); f[k] = query[k]; }
  }
  if (query.endpoint_id) { if (!UUID_RE.test(query.endpoint_id)) throw new readModel.UebaInputError('endpoint_id must be a UUID'); f.endpointId = query.endpoint_id; }
  if (query.user_id) { if (typeof query.user_id !== 'string' || query.user_id.length > 128) throw new readModel.UebaInputError('user_id must be text'); f.user = query.user_id.toLowerCase(); }
  return f;
}

// Sessions that had activity in the period, each scored from its own events only.
async function rankSessions(client, rows, from, config, now) {
  const { data, error } = await client.from('user_sessions')
    .select('endpoint_id,session_key,windows_session_id,user_name,end_status,started_at,first_seen_at,ended_at,last_event_at')
    .gte('last_event_at', from).order('last_event_at', { ascending: false }).limit(200);
  if (error) throw new Error(`user_sessions: ${error.message}`);
  const items = [];
  for (const s of data) {
    const start = Date.parse(s.started_at || s.first_seen_at);
    const end = s.ended_at ? Date.parse(s.ended_at) : s.end_status === 'open' ? now.getTime() : Date.parse(s.last_event_at);
    const list = rows.filter((r) => r.endpoint_id === s.endpoint_id && r.windows_session_id === s.windows_session_id
      && Date.parse(r.occurred_at) >= start && Date.parse(r.occurred_at) <= end);
    if (!list.length) continue;
    const res = computeCompositeRisk({ events: list.map((r) => ({ key: r.key, score: r.score, source: r.source,
      groupKey: r.group_key, formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString() })) },
    config, { asOf: new Date(end).toISOString() });
    if (res.status === 'scored') {
      items.push({ id: `${s.endpoint_id}/${s.session_key}`, endpoint_id: s.endpoint_id, session_key: s.session_key, user_id: s.user_name,
        name: `${s.user_name || 'unknown user'} · ${new Date(start).toISOString().slice(0, 16).replace('T', ' ')} UTC`,
        score: res.score, level: res.level, sources: res.sources.map((x) => x.source), events: list.length, previous_score: null, change: null });
    }
  }
  return items;
}

async function getRanking(client, query, now = new Date(), { includeBehaviour = true, settings } = {}) {
  const o = parseOptions(query);
  const f = parseFilters(query);
  const active = settings || await getActiveSettings(client);
  const config = active.resolved[{ devices: 'device', sessions: 'session' }[o.kind] || 'user'];
  const from = new Date(now.getTime() - Math.min(o.days, config.windowDays) * 86400000).toISOString();
  let q = client.from('event_risk_scores')
    .select('source,source_event_id,score,level,occurred_at,group_key,formula_version,user_id,endpoint_id,windows_session_id')
    .gte('occurred_at', from);
  if (o.source) q = q.eq('source', o.source);
  if (f.endpointId) q = q.eq('endpoint_id', f.endpointId);
  // rows that cannot contribute must not use up the cap (informational events can be thousands a day)
  q = q.gte('score', o.kind === 'events' ? o.minScore : config.minEventScore);
  const { data, error } = await q.order('occurred_at', { ascending: false }).limit(MAX_ROWS);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);

  const latest = new Map(); // one row per event: highest formula version
  for (const r of data.filter((x) => x.score !== null)) {
    const key = `${r.source}:${r.source_event_id}`;
    if (!latest.has(key) || r.formula_version > latest.get(key).formula_version) latest.set(key, { ...r, key });
  }
  const rows = [...latest.values()];
  const base = { kind: o.kind, as_of: now.toISOString(), settings_version: active.version, truncated: data.length === MAX_ROWS };

  if (o.kind === 'events') {
    const top = rows.filter((r) => r.score >= o.minScore && (!f.level || r.level === f.level)
      && (!f.user || String(r.user_id || '').toLowerCase().includes(f.user))).sort((a, b) => b.score - a.score || (a.occurred_at < b.occurred_at ? 1 : -1))
      .slice(0, o.limit).map((r) => ({ source: r.source, event_id: r.source_event_id, score: r.score, level: r.level,
        occurred_at: r.occurred_at, endpoint_id: r.endpoint_id, user_id: r.user_id }));
    return { ...base, items: top };
  }

  const wanted = (i) => (!f.level || i.level === f.level)
    && (!f.user || String(o.kind === 'devices' ? '' : i.user_id || i.id).toLowerCase().includes(f.user));
  if (o.kind === 'sessions') {
    const found = (await rankSessions(client, rows, from, config, now))
      .filter((i) => i.score >= o.minScore && wanted(i) && !f.trend)
      .sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1)).slice(0, o.limit);
    return { ...base, items: found };
  }

  const idOf = (r) => (o.kind === 'users' ? r.user_id : r.endpoint_id);
  const groups = new Map();
  for (const r of rows) if (idOf(r)) groups.set(idOf(r), [...(groups.get(idOf(r)) || []), r]);
  const withBehaviour = includeBehaviour && o.kind === 'users' && !o.source && !f.endpointId;
  const behaviour = withBehaviour ? await currentBehaviour(client, [...groups.keys()]) : new Map();
  for (const id of behaviour.keys()) if (!groups.has(id)) groups.set(id, []);
  // an incident spans sources, so a source filter leaves incidents out
  const { incidents, truncated: incidentsTruncated } = await loadIncidents(client, o.source ? null : active.resolved.incidents, from,
    f.endpointId ? { endpointId: f.endpointId } : {});
  for (const id of entitiesOf(incidents, o.kind)) if (!groups.has(id)) groups.set(id, []);
  const toEvents = (list) => list.map((r) => ({ key: r.key, score: r.score, source: r.source,
    groupKey: r.group_key, formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString() }));
  const assets = o.kind === 'devices' ? await loadAssetContext(client, [...groups.keys()]) : new Map();
  const scoreOf = (id, input, at) => {
    const mine = incidentInputs(incidents, groups.get(id), o.kind === 'users' ? { userId: id } : { endpointId: id }, active.resolved.event);
    return scoreWithIncidents(input, mine, config, { asOf: at.toISOString() },
      o.kind === 'devices' ? importanceOf(assets.get(id)?.criticality, active.resolved) : undefined);
  };
  const items = [];
  for (const [id, list] of groups) {
    const res = scoreOf(id, { behaviour: behaviour.get(id) || null, events: toEvents(list) }, now);
    if (res.status === 'scored' && res.score >= o.minScore) {
      items.push({ id, score: res.score, level: res.level, sources: res.sources.map((s) => s.source), events: list.length, incidents: res.incidents.length,
        ...(o.kind === 'devices' ? { criticality: res.criticality } : {}),
        ...(withBehaviour ? { behaviour_score: res.behaviour_score } : {}) });
    }
  }
  items.sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1));
  const matching = items.filter((i) => (o.kind === 'devices' && f.user ? false : wanted(i)));
  // a trend filter needs yesterday's value before the limit can be applied
  const top = matching.slice(0, f.trend ? 100 : o.limit);
  // the same calculation as of 24 hours ago, from what existed then
  const before = new Date(now.getTime() - 86400000);
  for (const t of top) {
    const then = withBehaviour && behaviour.has(t.id) ? await behaviourAt(client, t.id, before) : null;
    // behaviour counts today but had no snapshot then: no comparison, not a false jump
    const comparable = !(withBehaviour && t.behaviour_score !== null && !then);
    const prev = scoreOf(t.id, { behaviour: then,
      events: toEvents(groups.get(t.id).filter((r) => Date.parse(r.occurred_at) <= before.getTime())) }, before);
    t.previous_score = comparable && prev.status === 'scored' ? prev.score : null;
    t.change = t.previous_score === null ? null : t.score - t.previous_score;
  }
  if (f.trend) {
    const moved = top.filter((t) => (f.trend === 'up' ? t.change > 0 : t.change < 0)).slice(0, o.limit);
    top.length = 0;
    top.push(...moved);
  }
  if (o.kind === 'devices' && top.length) {
    const names = await client.from('endpoints').select('id,hostname,display_name').in('id', top.map((t) => t.id));
    if (names.error) throw new Error(`endpoints: ${names.error.message}`);
    const byId = new Map(names.data.map((e) => [e.id, e.display_name || e.hostname]));
    for (const t of top) t.name = byId.get(t.id) || null;
  }
  return { ...base, incidents_truncated: incidentsTruncated, items: top };
}
module.exports = { getRanking, parseOptions };
