// SOC ranking: highest-risk users, devices and events from stored event scores.
// User and device scores here are event-based (no behaviour part); the lookup
// endpoints show the full composite. Bounded read, so very busy periods set
// `truncated`.
'use strict';
const readModel = require('../api/readModel');
const { SOURCES } = require('./eventRisk');
const { computeCompositeRisk } = require('./compositeRisk');
const { getActiveSettings } = require('./riskSettings');

const MAX_ROWS = 5000;
const KINDS = ['users', 'devices', 'events'];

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

async function getRanking(client, query, now = new Date()) {
  const o = parseOptions(query);
  const active = await getActiveSettings(client);
  const config = o.kind === 'devices' ? active.resolved.device : active.resolved.user;
  const from = new Date(now.getTime() - Math.min(o.days, config.windowDays) * 86400000).toISOString();
  let q = client.from('event_risk_scores')
    .select('source,source_event_id,score,level,occurred_at,group_key,formula_version,user_id,endpoint_id')
    .gte('occurred_at', from);
  if (o.source) q = q.eq('source', o.source);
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
    const top = rows.filter((r) => r.score >= o.minScore).sort((a, b) => b.score - a.score || (a.occurred_at < b.occurred_at ? 1 : -1))
      .slice(0, o.limit).map((r) => ({ source: r.source, event_id: r.source_event_id, score: r.score, level: r.level,
        occurred_at: r.occurred_at, endpoint_id: r.endpoint_id, user_id: r.user_id }));
    return { ...base, items: top };
  }

  const idOf = (r) => (o.kind === 'users' ? r.user_id : r.endpoint_id);
  const groups = new Map();
  for (const r of rows) if (idOf(r)) groups.set(idOf(r), [...(groups.get(idOf(r)) || []), r]);
  const items = [];
  for (const [id, list] of groups) {
    const res = computeCompositeRisk({ events: list.map((r) => ({ key: r.key, score: r.score, source: r.source,
      groupKey: r.group_key, formulaVersion: r.formula_version, occurredAt: new Date(r.occurred_at).toISOString() })) },
    config, { asOf: now.toISOString() });
    if (res.status === 'scored' && res.score >= o.minScore) {
      // the same calculation as of 24 hours ago, from the events that existed then
      const before = new Date(now.getTime() - 86400000);
      const prev = computeCompositeRisk({ events: list.filter((r) => Date.parse(r.occurred_at) <= before.getTime()).map((r) => ({
        key: r.key, score: r.score, source: r.source, groupKey: r.group_key, formulaVersion: r.formula_version,
        occurredAt: new Date(r.occurred_at).toISOString() })) }, config, { asOf: before.toISOString() });
      const previous = prev.status === 'scored' ? prev.score : null; // null: nothing significant yesterday
      items.push({ id, score: res.score, level: res.level, sources: res.sources.map((s) => s.source), events: list.length,
        previous_score: previous, change: previous === null ? null : res.score - previous });
    }
  }
  items.sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1));
  const top = items.slice(0, o.limit);
  if (o.kind === 'devices' && top.length) {
    const names = await client.from('endpoints').select('id,hostname,display_name').in('id', top.map((t) => t.id));
    if (names.error) throw new Error(`endpoints: ${names.error.message}`);
    const byId = new Map(names.data.map((e) => [e.id, e.display_name || e.hostname]));
    for (const t of top) t.name = byId.get(t.id) || null;
  }
  return { ...base, items: top };
}
module.exports = { getRanking, parseOptions };
