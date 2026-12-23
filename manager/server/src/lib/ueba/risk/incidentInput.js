// Correlated incidents (central engine, migrations 0079 and 0080) as an input
// to user and device risk.
//   * Only open or investigating incidents count. Resolved or dismissed ones do
//     not, and their events count one by one as usual.
//   * The events behind an incident count only through it. An incident is worth
//     at least its strongest event.
//   * The result is the higher of the score with and without incidents, so
//     linking events can never lower a score.
//   * A user is only given an incident the engine tied to them.
//   * Off until an administrator turns it on (risk settings, `incidents.enabled`).
// This is the only UEBA file that may read the central engine's tables, and it
// only reads them (docs/CENTRAL_UEBA_INTEGRATION.md; enforced by centralUeba.test.js).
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

// One joined read: incident <- link <- group -> evidence -> event.
const COLUMNS = `group_id,
  link:canonical_incident_links!inner(incident_id,severity,strength,incident:incidents!inner(id,status,summary)),
  group:canonical_correlation_groups!inner(endpoint_id,user_id,identity_status,window_end,
    evidence:canonical_correlation_evidence(event:canonical_security_events(event_id,source_module,source_event_id,endpoint_id,event_timestamp)))`
  .replace(/\s+/g, '');
const NONE = Object.freeze({ incidents: [], truncated: false });

// Incidents with a correlated group that ended after `from`, newest first.
// setting: resolved settings group `incidents`; off means nothing is read.
// scope: {} for all, { userId } or { endpointId }. Only groups of open incidents
// use up MAX_GROUPS; `truncated` says there were more. An engine that is not
// deployed means none; any other read error is thrown, so a failed read cannot
// lower a score.
async function loadIncidents(client, setting, from, scope = {}) {
  if (!setting?.enabled) return NONE;
  let q = client.from('canonical_incident_groups').select(COLUMNS)
    .in('link.incident.status', COUNTED).gte('group.window_end', from);
  if (scope.userId) q = q.eq('group.user_id', scope.userId);
  if (scope.endpointId) q = q.eq('group.endpoint_id', scope.endpointId);
  const { data, error } = await q.order('group(window_end)', { ascending: false }).limit(MAX_GROUPS + 1);
  if (missingTable(error)) return NONE;
  if (error) throw Object.assign(new Error(`canonical_incident_groups: ${error.message}`), { code: error.code });
  const truncated = data.length > MAX_GROUPS;
  if (truncated) console.warn(`[risk-incidents] more than ${MAX_GROUPS} groups belong to open incidents; only the newest ${MAX_GROUPS} are used`);
  const incidents = new Map();
  for (const { link, group: { evidence, ...group } } of data.slice(0, MAX_GROUPS)) {
    if (!incidents.has(link.incident_id)) {
      incidents.set(link.incident_id, { ...link.incident, severity: link.severity, strength: link.strength, groups: [] });
    }
    incidents.get(link.incident_id).groups.push({ ...group, events: evidence.map((e) => e.event).filter(Boolean) });
  }
  return { incidents: [...incidents.values()], truncated };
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

// importance (devices only): { multiplier, apply(result) }. The central engine
// already raised the severity of an incident on an important device, so the
// multiplier is used on the single events and never on the incident.
function scoreWithIncidents(input, incidents, config, options, importance = { multiplier: 1, apply: (r) => r }) {
  const without = importance.apply(computeCompositeRisk(input, config, options));
  if (!incidents.length) return { ...without, incidents: [] };
  const all = { ...input, incidents };
  const plain = computeCompositeRisk(all, config, options);
  const withThem = importance.multiplier === 1 ? plain
    : computeCompositeRisk(all, config, { ...options, eventMultiplier: importance.multiplier });
  const counted = withThem.incident_part !== null && (without.score === null || withThem.score >= without.score);
  const now = Date.parse(options.asOf);
  const chosen = counted ? { ...without, ...withThem, ...('base_score' in without ? { base_score: plain.score } : {}) } : without;
  return { ...chosen, incidents: incidents
    .filter((i) => Date.parse(i.occurredAt) <= now && now - Date.parse(i.occurredAt) < config.windowDays * 86400000)
    .map(({ eventKeys, ...i }) => ({ ...i, events: eventKeys.length, counted })) };
}

const entitiesOf = (incidents, kind) => [...new Set(incidents.flatMap((i) => i.groups)
  .filter((g) => (kind === 'devices' ? g.endpoint_id : g.user_id && TIED.includes(g.identity_status)))
  .map((g) => (kind === 'devices' ? g.endpoint_id : g.user_id)))];

module.exports = { loadIncidents, incidentInputs, scoreWithIncidents, entitiesOf };
