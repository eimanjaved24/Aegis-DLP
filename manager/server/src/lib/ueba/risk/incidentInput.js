// Correlated incidents (central engine, migrations 0079 and 0080) as an input
// to user and device risk.
//   * Only open or investigating incidents count. Resolved or dismissed ones do
//     not, and their events count one by one as usual.
//   * The events behind an incident count only through it. An incident is worth
//     at least its strongest event.
//   * The result is the higher of the score with and without incidents, so
//     linking events can never lower a score.
//   * A user is only given an incident the engine tied to them.
'use strict';
const { computeCompositeRisk } = require('./compositeRisk');
const { missingTable } = require('./deviceContext');

const MAX_GROUPS = 300;
const COUNTED = ['open', 'investigating'];
const SOURCE = { file_activity: 'file', pii_discovery: 'pii', clipboard: 'clipboard', print: 'print', usb: 'usb', bluetooth: 'bluetooth',
  browser_upload: 'browser_upload', phishing_url: 'phishing', phishing_email: 'phishing', screenshot: 'screenshot', network: 'network', webcam: 'webcam' };
// How sure the correlation is, as the confidence setting it is weighted with.
const STRENGTH = { strong: 'confirmed', moderate: 'high', weak: 'low' };
const TIED = ['confirmed', 'inferred'];

const appliesTo = (group, scope) => (scope.userId
  ? group.user_id === scope.userId && TIED.includes(group.identity_status)
  : group.endpoint_id === scope.endpointId);
const atKey = (source, endpoint, time) => `${source}|${endpoint}|${Date.parse(time)}`;

// Incidents with a correlated group that ended after `from`. scope: {} for all,
// { userId } or { endpointId }. An engine that is not deployed means none; any
// other read error is thrown, so a failed read cannot lower a score.
async function loadIncidents(client, from, scope = {}) {
  const read = async (table, q) => {
    const { data, error } = await q;
    if (error) throw Object.assign(new Error(`${table}: ${error.message}`), { code: error.code });
    return data || [];
  };
  const readIn = async (table, columns, column, ids, size) => {
    const out = [];
    for (let i = 0; i < ids.length; i += size) out.push(...await read(table, client.from(table).select(columns).in(column, ids.slice(i, i + size))));
    return out;
  };
  try {
    let q = client.from('canonical_correlation_groups').select('group_id,endpoint_id,user_id,identity_status,window_end').gte('window_end', from);
    if (scope.userId) q = q.eq('user_id', scope.userId);
    if (scope.endpointId) q = q.eq('endpoint_id', scope.endpointId);
    const groups = await read('canonical_correlation_groups', q.order('window_end', { ascending: false }).limit(MAX_GROUPS));
    if (!groups.length) return [];
    const links = await readIn('canonical_incident_groups', 'group_id,incident_id', 'group_id', groups.map((g) => g.group_id), 100);
    if (!links.length) return [];
    const ids = [...new Set(links.map((l) => l.incident_id))];
    const status = new Map((await readIn('incidents', 'id,status,summary', 'id', ids, 100)).map((i) => [i.id, i]));
    const decided = new Map((await readIn('canonical_incident_links', 'incident_id,severity,strength', 'incident_id', ids, 100)).map((i) => [i.incident_id, i]));
    const open = links.filter((l) => COUNTED.includes(status.get(l.incident_id)?.status) && decided.has(l.incident_id));
    // small pages: an unpaged read returns at most 1000 rows
    const evidence = await readIn('canonical_correlation_evidence', 'group_id,event_id', 'group_id', open.map((l) => l.group_id), 5);
    const events = new Map((await readIn('canonical_security_events', 'event_id,source_module,source_event_id,endpoint_id,event_timestamp',
      'event_id', [...new Set(evidence.map((e) => e.event_id))], 100)).map((e) => [e.event_id, e]));
    const byGroup = new Map(groups.map((g) => [g.group_id, g]));
    const incidents = new Map();
    for (const l of open) {
      const d = decided.get(l.incident_id);
      if (!incidents.has(l.incident_id)) {
        incidents.set(l.incident_id, { id: l.incident_id, severity: d.severity, strength: d.strength, ...status.get(l.incident_id), groups: [] });
      }
      incidents.get(l.incident_id).groups.push({ ...byGroup.get(l.group_id),
        events: evidence.filter((e) => e.group_id === l.group_id).map((e) => events.get(e.event_id)).filter(Boolean) });
    }
    return [...incidents.values()];
  } catch (err) {
    if (missingTable(err)) return [];
    throw err;
  }
}

// Pure. rows: the entity's stored scores { key, source, endpoint_id, occurred_at, group_key, score }.
function incidentInputs(incidents, rows, scope, eventConfig) {
  const byKey = new Map(rows.map((r) => [r.key, r]));
  const byTime = new Map();
  for (const r of rows) {
    const k = atKey(r.source, r.endpoint_id, r.occurred_at);
    byTime.set(k, [...(byTime.get(k) || []), r]);
  }
  const out = [];
  for (const i of incidents) {
    const groups = i.groups.filter((g) => appliesTo(g, scope));
    if (!groups.length) continue;
    const claimed = new Set();
    for (const e of groups.flatMap((g) => g.events)) {
      const source = SOURCE[e.source_module];
      if (!source) continue;
      // file events have no agent id: matched by source, device and time
      const found = e.source_event_id ? [byKey.get(`${source}:${e.source_event_id}`)] : byTime.get(atKey(source, e.endpoint_id, e.event_timestamp)) || [];
      for (const r of found) if (r) claimed.add(r);
    }
    // the rest of the same activity (print job, USB connection, file) belongs to it too
    const activities = new Set([...claimed].map((r) => r.group_key).filter(Boolean));
    for (const r of rows) if (activities.has(r.group_key)) claimed.add(r);
    const own = eventConfig.severityPoints[i.severity] * eventConfig.confidence[STRENGTH[i.strength]];
    out.push({ id: i.id, severity: i.severity, strength: i.strength, status: i.status, summary: i.summary,
      score: Math.min(100, Math.round(Math.max(own, ...[...claimed].map((r) => r.score)))),
      occurredAt: new Date(Math.max(...groups.map((g) => Date.parse(g.window_end)))).toISOString(),
      eventKeys: [...claimed].map((r) => r.key) });
  }
  return out;
}

function scoreWithIncidents(input, incidents, config, options) {
  const without = computeCompositeRisk(input, config, options);
  if (!incidents.length) return { ...without, incidents: [] };
  const withThem = computeCompositeRisk({ ...input, incidents }, config, options);
  const counted = withThem.incident_part !== null && (without.score === null || withThem.score >= without.score);
  const now = Date.parse(options.asOf);
  return { ...(counted ? withThem : without), incidents: incidents
    .filter((i) => Date.parse(i.occurredAt) <= now && now - Date.parse(i.occurredAt) < config.windowDays * 86400000)
    .map(({ eventKeys, ...i }) => ({ ...i, events: eventKeys.length, counted })) };
}

const entitiesOf = (incidents, kind) => [...new Set(incidents.flatMap((i) => i.groups)
  .filter((g) => (kind === 'devices' ? g.endpoint_id : g.user_id && TIED.includes(g.identity_status)))
  .map((g) => (kind === 'devices' ? g.endpoint_id : g.user_id)))];

module.exports = { loadIncidents, incidentInputs, scoreWithIncidents, entitiesOf };
