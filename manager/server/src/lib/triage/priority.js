// Which open incidents should an analyst look at first? A fixed points rule,
// so the order can always be explained. It only sorts the list: nothing is
// stored, and no severity or risk score is changed.

const DAY = 86400000;
const CORRELATED = { critical: 60, high: 45, medium: 25, low: 10, informational: 5 };
const ALERT = { critical: 40, warning: 20, info: 5 };
const DEVICE = { critical: 15, high: 10 };
const BANDS = [[60, 'first'], [35, 'soon'], [0, 'later']];
const BAND_LABEL = { first: 'Look at first', soon: 'Look at soon', later: 'Can wait' };

const groupKey = (i) => (i.source === 'correlation' ? i.id : `${i.endpoint_id}|${i.source}`);
const strongest = (list, table) => list.filter((v) => table[v]).sort((a, b) => table[b] - table[a])[0] || null;

// incidents: open and investigating. alerts: [{incident_id, severity}],
// links: [{incident_id, severity}], assets: [{endpoint_id, criticality}],
// closed: [{endpoint_id, source, status}] of the last 30 days.
// -> one item per kind of incident on a device, most urgent first.
function rank({ incidents, alerts = [], links = [], assets = [], closed = [], now = Date.now() }) {
  const linkOf = new Map(links.map((l) => [l.incident_id, l.severity]));
  const criticality = new Map(assets.map((a) => [a.endpoint_id, a.criticality]));
  const alertsOf = new Map();
  for (const a of alerts) alertsOf.set(a.incident_id, [...(alertsOf.get(a.incident_id) || []), a.severity]);
  const decided = new Map();
  for (const c of closed) {
    const k = `${c.endpoint_id}|${c.source}`; const d = decided.get(k) || { n: 0, wrong: 0 };
    d.n += 1; if (c.status === 'false_positive') d.wrong += 1;
    decided.set(k, d);
  }
  const kinds = new Map(); // device -> kinds of incident in the last day
  for (const i of incidents) {
    if (now - new Date(i.created_at) < DAY && i.source !== 'correlation') kinds.set(i.endpoint_id, (kinds.get(i.endpoint_id) || new Set()).add(i.source));
  }
  const groups = new Map();
  for (const i of incidents) groups.set(groupKey(i), [...(groups.get(groupKey(i)) || []), i]);

  return [...groups.values()].map((members) => {
    const scored = members.map((i) => {
      const reasons = []; let score = 0;
      const add = (points, text) => { score += points; reasons.push(text); };
      const link = linkOf.get(i.id); const alert = strongest(alertsOf.get(i.id) || [], ALERT);
      if (link) add(CORRELATED[link] || 0, `rated ${link} from several linked events`);
      else if (alert) add(ALERT[alert], `its alert is marked ${alert}`);
      if (i.source !== 'correlation' && i.action_taken !== 'blocked') add(20, 'the action was not blocked');
      if (now - new Date(i.created_at) < DAY) add(5, 'raised in the last 24 hours');
      if (i.status === 'investigating') add(-15, 'somebody is already looking at it');
      return { incident: i, score, reasons };
    }).sort((a, b) => b.score - a.score || new Date(b.incident.created_at) - new Date(a.incident.created_at));
    const top = scored[0]; const { incident } = top; const reasons = [...top.reasons]; let { score } = top;
    const add = (points, text) => { score += points; reasons.push(text); };
    const crit = criticality.get(incident.endpoint_id);
    if (DEVICE[crit]) add(DEVICE[crit], `the device is marked ${crit} importance`);
    if (members.length >= 3) add(10, `${members.length} open incidents of this kind on this device`);
    const k = kinds.get(incident.endpoint_id)?.size || 0;
    if (k >= 3) add(10, `${k} different kinds of incident on this device in 24 hours`);
    const past = decided.get(`${incident.endpoint_id}|${incident.source}`);
    if (past && incident.source !== 'correlation' && past.n >= 3 && past.wrong / past.n >= 0.8) add(-15, `${past.wrong} of the last ${past.n} like this were false positives`);
    score = Math.max(0, Math.min(100, score));
    return { incident, score, band: BANDS.find(([min]) => score >= min)[1], reasons, similar: members.length - 1 };
  }).sort((a, b) => b.score - a.score || new Date(b.incident.created_at) - new Date(a.incident.created_at));
}

module.exports = { rank, BAND_LABEL };
