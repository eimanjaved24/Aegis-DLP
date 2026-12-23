// What the assistant can look up. Reads only; both the built-in answers and
// the AI layer use exactly these functions.
//
// A lookup returns { title, looked_at, lines, incidents, notes }. Every line is
// { masked, text }: `masked` uses stand-ins (aliases.js) and leaves out file
// names, summaries and other free text; only that version may go to the AI
// layer. `text` is what the console shows; `more` marks lines it folds away.

const { rank, BAND_LABEL } = require('./priority');
const { normalizeUserId } = require('../ueba/identity');

const DAY = 86400000;
const MAX_OPEN = 500;
const NAMES_TTL = 60_000;
const SOURCE_LABEL = {
  usb: 'USB', file_copy: 'file copy', clipboard: 'clipboard', printing: 'printing', browser_upload: 'browser upload', phishing_url: 'phishing link',
  phishing_email: 'phishing email', pii_discovery: 'sensitive data', screen_text: 'screen text', bluetooth: 'Bluetooth', network: 'network',
  screenshot: 'screenshot', email_dlp: 'email', correlation: 'correlated activity', webcam: 'webcam',
};
const STATUS_LABEL = { open: 'open', investigating: 'under investigation', resolved: 'resolved', false_positive: 'false positive' };
const ACTION_LABEL = { blocked: 'blocked', logged: 'recorded, not blocked', allowed: 'allowed' };
const VERB = {
  'endpoint.rename': 'renamed', 'endpoint.context_update': 'updated', 'endpoint.remove': 'removed', 'group.create': 'created', 'group.rename': 'renamed', 'group.remove': 'removed',
  'policy.create': 'created', 'policy.update': 'changed', 'policy.delete': 'deleted', 'user.role_change': 'changed the role of',
  'enrollment_code.generate': 'generated', 'incident.update': 'updated', 'alert.acknowledge': 'acknowledged',
};
const SAFE_VALUES = new Set(['status', 'role', 'severity', 'enabled', 'type', 'target_type', 'action', 'action_taken']);
const NOISE = new Set(['id', 'created_at', 'updated_at', 'updated_by', 'resolved_by', 'acknowledged_by', 'acknowledged_at', 'version', 'policy_hash']);

const words = (v) => String(v).replaceAll('_', ' ').replaceAll('.', ' ');
const label = (table, v) => table[v] || words(v);
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const when = (v) => `${new Date(v).toISOString().slice(0, 16)}Z`; // the console shows it in local time
const clip = (v, n = 160) => (String(v).length > n ? `${String(v).slice(0, n)}…` : String(v));
const period = (days) => (days === 1 ? 'the last 24 hours' : `the last ${days} days`);
const tally = (items) => [...items.reduce((m, k) => m.set(k, (m.get(k) || 0) + 1), new Map())].sort((a, b) => b[1] - a[1]);

class NotFound extends Error {}

function createRecords({ db, explainer, logger = console, clock = Date.now }) {
  const since = (days) => new Date(clock() - days * DAY).toISOString();

  async function read(name, query) {
    const { data, error } = await query;
    if (error) throw new Error(`${name}: ${error.message}`);
    return data || [];
  }
  // An extra that cannot be read is named in the answer instead of failing it.
  async function extra(name, notes, fn) {
    try { return await fn(); } catch (err) {
      logger.error(`[triage] ${name} not available: ${err.message}`);
      notes.push(`Not taken into account, because it could not be read: ${name}.`);
      return [];
    }
  }
  // Ids go into the URL, so long lists are read in parts.
  async function byIds(table, columns, column, ids) {
    const parts = [];
    for (let i = 0; i < ids.length; i += 100) parts.push(read(table, db.from(table).select(columns).in(column, ids.slice(i, i + 100))));
    return (await Promise.all(parts)).flat();
  }

  // Names that may appear in a question, and device names for answers.
  let names = null;
  async function known() {
    if (names && clock() - names.at < NAMES_TTL) return names.value;
    const all = async (table, columns, order) => {
      const rows = [];
      for (let page = 0; page < 5; page += 1) {
        // eslint-disable-next-line no-await-in-loop
        const part = await read(table, db.from(table).select(columns).order(order, { ascending: true }).range(page * 1000, page * 1000 + 999));
        rows.push(...part);
        if (part.length < 1000) break;
      }
      return rows;
    };
    const [devices, profiles, policies, people] = await Promise.all([
      all('endpoints', 'id, hostname, display_name, logged_in_user, status, last_seen_at', 'id'),
      all('profiles', 'id, email', 'id'), all('policies', 'id, name', 'id'),
      extra('behaviour risk (UEBA)', [], () => all('ueba_user_risk_state', 'user_id', 'user_id')),
    ]);
    const users = new Map();
    for (const u of [...devices.map((d) => d.logged_in_user), ...people.map((p) => p.user_id)]) if (u && !users.has(u.toLowerCase())) users.set(u.toLowerCase(), u);
    const value = { devices, users: [...users.values()], admins: profiles.map((p) => p.email).filter(Boolean), policies: policies.map((p) => p.name).filter(Boolean),
      device: new Map(devices.map((d) => [d.id, d])) };
    names = { at: clock(), value };
    return value;
  }

  async function openIncidents(notes) {
    const incidents = await read('incidents', db.from('incidents').select('*').in('status', ['open', 'investigating']).order('created_at', { ascending: false }).limit(MAX_OPEN));
    if (incidents.length === MAX_OPEN) notes.push(`Only the newest ${MAX_OPEN} open incidents were looked at. There may be older ones.`);
    return incidents;
  }

  async function ranked() {
    const notes = [];
    const incidents = await openIncidents(notes);
    const ids = incidents.map((i) => i.id);
    const [alerts, links, assets, closed] = await Promise.all([
      extra('alert severity', notes, () => byIds('alerts', 'incident_id, severity', 'incident_id', ids)),
      extra('severity of correlated incidents', notes, () => byIds('canonical_incident_links', 'incident_id, severity', 'incident_id', incidents.filter((i) => i.source === 'correlation').map((i) => i.id))),
      extra('importance of the devices', notes, () => byIds('endpoint_asset_context', 'endpoint_id, criticality', 'endpoint_id', [...new Set(incidents.map((i) => i.endpoint_id))])),
      extra('earlier decisions', notes, () => read('incidents', db.from('incidents').select('endpoint_id, source, status').in('status', ['resolved', 'false_positive'])
        .gte('created_at', since(30)).order('created_at', { ascending: false }).limit(1000))),
    ]);
    return { items: rank({ incidents, alerts, links, assets, closed, now: clock() }), total: incidents.length, notes };
  }

  // One conversation's view: `names` are its stand-ins.
  function forConversation(aliases) {
    const line = (masked, text = null) => ({ masked, text: text ?? aliases.unmask(masked) });
    const device = async (id) => {
      const d = (await known()).device.get(id);
      return d ? aliases.device(d) : 'an unknown device';
    };
    const describe = async (i) => `${aliases.incident(i)}: ${label(SOURCE_LABEL, i.source)} on ${await device(i.endpoint_id)}, ${when(i.created_at)}, ${label(STATUS_LABEL, i.status)}, ${label(ACTION_LABEL, i.action_taken)}`;
    const incidentOf = (token) => {
      const x = aliases.get(token);
      if (!x?.row) throw new NotFound(`${token} is not an incident in this conversation.`);
      return x.row;
    };
    const deviceOf = async (token) => {
      const x = aliases.get(token); const d = x?.id && (await known()).device.get(x.id);
      if (!d) throw new NotFound(`${token} is not a device in this conversation.`);
      return d;
    };
    const auditLine = async (a) => {
      const who = a.actor_email ? aliases.admin(a.actor_email) : 'An unknown account';
      const [kind] = a.action.split('.'); const before = a.old_value || {}; const after = a.new_value || {};
      const named = after.name || before.name || null;
      let target = `a ${words(a.target_type || kind)}`; let targetText = null;
      if (kind === 'incident' && (after.id || before.id)) target = aliases.pastIncident({ ...before, ...after });
      else if (kind === 'endpoint') target = (await known()).device.has(a.target_id) ? await device(a.target_id) : 'a device';
      else if (kind === 'policy' && named) target = `policy ${aliases.policy(named)}`;
      else if (kind === 'user' && (after.email || before.email)) target = aliases.admin(after.email || before.email);
      else if (kind === 'group' && named) targetText = `group "${clip(named, 80)}"`;
      const masked = []; const text = [];
      if (a.old_value && a.new_value) {
        const show = (v) => (v === null || v === undefined || v === '' ? 'empty' : words(v));
        const short = (v) => v === null || v === undefined || ['string', 'number', 'boolean'].includes(typeof v);
        const quote = (v) => (v === null || v === undefined || v === '' ? 'empty' : `"${clip(v, 80)}"`);
        const changed = Object.keys(after).filter((k) => !NOISE.has(k) && JSON.stringify(before[k] ?? null) !== JSON.stringify(after[k] ?? null))
          .map((k) => ({ k, open: SAFE_VALUES.has(k) && [before[k], after[k]].every(short), short: [before[k], after[k]].every(short) }))
          .sort((x, y) => Number(y.open) - Number(x.open) || Number(y.short) - Number(x.short)); // the telling ones first
        for (const c of changed) {
          const plain = `${words(c.k)} changed`; const values = `${words(c.k)} from ${show(before[c.k])} to ${show(after[c.k])}`;
          masked.push(c.open ? values : plain);
          text.push(c.open ? values : c.short ? `${words(c.k)} from ${quote(before[c.k])} to ${quote(after[c.k])}` : plain);
        }
      }
      const verb = VERB[a.action] || `did "${words(a.action)}" on`;
      const end = (l) => (l.length ? ` (${l.slice(0, 6).join('; ')}${l.length > 6 ? '; more' : ''})` : '');
      const at = when(a.created_at);
      return line(`${at}: ${who} ${verb} ${target}${end(masked)}`, `${at}: ${aliases.unmask(who)} ${verb} ${targetText || aliases.unmask(target)}${end(text)}`);
    };

    const api = {
      async triage_queue({ limit = 5, source } = {}) {
        const { items, total, notes } = await ranked();
        const list = items.filter((x) => !source || x.incident.source === source);
        const top = list.slice(0, limit); const lines = [];
        for (const x of top) {
          // eslint-disable-next-line no-await-in-loop
          const where = await device(x.incident.endpoint_id);
          lines.push(line(`${aliases.incident(x.incident)}: ${label(SOURCE_LABEL, x.incident.source)} on ${where}. ${BAND_LABEL[x.band]} (${x.score} points): ${x.reasons.join('; ') || 'nothing stands out'}.`
            + `${x.similar ? ` ${plural(x.similar, 'similar incident')} on the same device.` : ''}`));
        }
        return {
          title: top.length ? `${top.length === 1 ? 'The incident' : `The ${top.length} incidents`} to look at first${source ? ` (${label(SOURCE_LABEL, source)})` : ''}` : `There are no open${source ? ` ${label(SOURCE_LABEL, source)}` : ''} incidents`,
          looked_at: `${plural(total, 'open incident')}, with alerts, device importance and earlier decisions`,
          lines, incidents: top.map((x) => aliases.incident(x.incident)), notes,
        };
      },

      async list_incidents({ status, source, device: deviceToken, days = 7, limit = 10 } = {}) {
        let query = db.from('incidents').select('*').gte('created_at', since(days)).order('created_at', { ascending: false }).limit(200);
        if (status) query = query.eq('status', status);
        if (source) query = query.eq('source', source);
        if (deviceToken) query = query.eq('endpoint_id', (await deviceOf(deviceToken)).id);
        const rows = await read('incidents', query);
        const what = [status && label(STATUS_LABEL, status), source && label(SOURCE_LABEL, source)].filter(Boolean).join(' ');
        const n = rows.length === 200 ? 'At least 200' : rows.length || 'No';
        const shown = rows.slice(0, limit); const lines = [];
        for (const i of shown) lines.push(line(await describe(i))); // eslint-disable-line no-await-in-loop
        const title = `${n} ${what ? `${what} ` : ''}${rows.length === 1 ? 'incident' : 'incidents'} in ${period(days)}${deviceToken ? ` on ${deviceToken}` : ''}`;
        return { title: aliases.unmask(title), masked_title: title, looked_at: `Incidents of ${period(days)}`, lines, incidents: shown.map((i) => aliases.incident(i)),
          notes: rows.length > shown.length ? [`Only the newest ${shown.length} are listed.`] : [] };
      },

      async explain_incident({ incident: token }) {
        const incident = await explainer.getIncident(incidentOf(token).id);
        if (!incident) throw new NotFound(`${token} no longer exists.`);
        aliases.incident(incident); // keep the current status
        const notes = [];
        const [{ facts, view }, history] = await Promise.all([
          explainer.explain(incident),
          extra('the audit log', notes, () => read('audit_logs', db.from('audit_logs').select('*').eq('action', 'incident.update').eq('target_id', incident.id).order('created_at', { ascending: false }).limit(5))),
        ]);
        const first = line(await describe(incident)); let reasons = 0;
        const lines = [{ ...first, text: first.text.replace(`${token}: `, '').replace(/^./, (c) => c.toUpperCase()) }];
        for (const f of facts) {
          if (f.section === 'why') reasons += 1;
          lines.push({ masked: f.ai || null, text: f.text, more: f.section === 'why' ? reasons > 2 : ['who', 'unknown'].includes(f.section) });
        }
        for (const a of history) lines.push(await auditLine(a)); // eslint-disable-line no-await-in-loop
        for (const c of view.checks) lines.push({ masked: `To check: ${c}`, text: `To check: ${c}` });
        return { title: `${token}: ${view.headline}`, masked_title: `${token} in detail`, looked_at: `The stored record behind ${token} and its audit history`, lines, incidents: [token], notes };
      },

      async search_audit_log({ area, action, actor, days = 7, limit = 15 } = {}) {
        let query = db.from('audit_logs').select('*').gte('created_at', since(days)).order('created_at', { ascending: false }).limit(200);
        if (action) query = query.eq('action', action);
        let actorName = null;
        if (actor) {
          actorName = aliases.get(actor)?.name;
          if (!actorName || !actor.toUpperCase().startsWith('ADMIN-')) throw new NotFound(`${actor} is not a console account in this conversation.`);
          query = query.eq('actor_email', actorName);
        }
        let rows = await read('audit_logs', query);
        const full = rows.length === 200;
        if (area) rows = rows.filter((a) => a.action.startsWith(`${area}.`));
        const shown = rows.slice(0, limit); const lines = [];
        for (const a of shown) lines.push(await auditLine(a)); // eslint-disable-line no-await-in-loop
        const title = `${rows.length || 'No'} audit log ${rows.length === 1 ? 'entry' : 'entries'}${area ? ` about ${words(area)} changes` : ''}${actor ? ` by ${actor}` : ''} in ${period(days)}`;
        return { title: aliases.unmask(title), masked_title: title, looked_at: `The audit log of ${period(days)}`, lines, incidents: [],
          notes: [...(rows.length > shown.length ? [`Only the newest ${shown.length} are listed. The Audit Log page shows all of them.`] : []), ...(full ? ['Only the newest 200 entries of that time were searched.'] : [])] };
      },

      async list_alerts({ unacknowledged = true, severity, days = 7, limit = 10 } = {}) {
        let query = db.from('alerts').select('*').gte('created_at', since(days)).order('created_at', { ascending: false }).limit(500);
        if (unacknowledged) query = query.is('acknowledged_at', null);
        if (severity) query = query.eq('severity', severity);
        const rows = await read('alerts', query);
        const order = { critical: 0, warning: 1, info: 2 };
        const shown = [...rows].sort((a, b) => order[a.severity] - order[b.severity]).slice(0, limit);
        const linked = new Map((await byIds('incidents', '*', 'id', [...new Set(shown.map((a) => a.incident_id).filter(Boolean))])).map((i) => [i.id, i]));
        const lines = shown.map((a) => {
          const token = linked.has(a.incident_id) ? ` (${aliases.incident(linked.get(a.incident_id))})` : '';
          return { masked: `${when(a.created_at)}: ${a.severity} alert, ${words(a.type)}${token}`, text: `${when(a.created_at)}: ${a.severity} – ${clip(a.message, 200)}${token}` };
        });
        const by = tally(rows.map((r) => r.severity)).map(([k, n]) => `${n} ${k}`).join(', ');
        return { title: `${rows.length === 500 ? 'At least 500' : rows.length || 'No'} ${unacknowledged ? 'unacknowledged ' : ''}${severity ? `${severity} ` : ''}${rows.length === 1 ? 'alert' : 'alerts'} in ${period(days)}${by && !severity ? ` (${by})` : ''}`,
          looked_at: `Alerts of ${period(days)}`, lines, incidents: aliases.incidentsIn(lines.map((l) => l.masked).join(' ')),
          notes: rows.length > shown.length ? [`Only ${shown.length} are listed, the most severe first.`] : [] };
      },

      async device_summary({ device: token }) {
        const d = await deviceOf(token); const notes = [];
        const [rows, asset, { items }] = await Promise.all([
          read('incidents', db.from('incidents').select('*').eq('endpoint_id', d.id).gte('created_at', since(30)).order('created_at', { ascending: false }).limit(500)),
          extra('importance of the device', notes, () => read('endpoint_asset_context', db.from('endpoint_asset_context').select('criticality').eq('endpoint_id', d.id))),
          ranked(),
        ]);
        const top = items.filter((x) => x.incident.endpoint_id === d.id);
        const lines = [line(`${token} is ${d.status}${d.last_seen_at ? `, last seen ${when(d.last_seen_at)}` : ''}.`)];
        if (asset[0]?.criticality) lines.push(line(`It is marked ${asset[0].criticality} importance.`));
        if (d.logged_in_user) lines.push(line(`Signed in at the last contact: ${aliases.user(d.logged_in_user)}.`));
        lines.push(line(rows.length ? `${rows.length === 500 ? 'At least 500' : plural(rows.length, 'incident')} in the last 30 days: ${tally(rows.map((r) => label(SOURCE_LABEL, r.source))).map(([k, n]) => `${n} ${k}`).join(', ')}.` : 'No incidents in the last 30 days.'));
        for (const x of top.slice(0, 5)) lines.push(line(`${aliases.incident(x.incident)}: ${label(SOURCE_LABEL, x.incident.source)}, ${BAND_LABEL[x.band].toLowerCase()} (${x.score} points): ${x.reasons.join('; ') || 'nothing stands out'}.`));
        return { title: `About ${aliases.unmask(token)}`, masked_title: `About ${token}`, looked_at: 'The device record and its incidents of the last 30 days', lines, incidents: top.slice(0, 5).map((x) => aliases.incident(x.incident)), notes };
      },

      async person_summary({ user: token }) {
        const name = aliases.get(token)?.name;
        if (!name || !token.toUpperCase().startsWith('USER-')) throw new NotFound(`${token} is not a person in this conversation.`);
        const notes = []; const { userId } = normalizeUserId(name);
        const devices = (await known()).devices.filter((d) => d.logged_in_user && d.logged_in_user.toLowerCase() === name.toLowerCase());
        const [risk, { items }] = await Promise.all([
          userId ? extra('behaviour risk (UEBA)', notes, () => read('ueba_user_risk_state', db.from('ueba_user_risk_state').select('risk_level, score, as_of').eq('user_id', userId))) : [],
          ranked(),
        ]);
        const r = risk[0]; const lines = [];
        lines.push(line(r?.risk_level ? `Behaviour risk (UEBA): ${r.risk_level}, ${r.score} of 100, as of ${when(r.as_of)}.` : 'There is no behaviour risk score (UEBA) for this person.'));
        lines.push(line(devices.length ? `Signed in at the last contact on: ${devices.slice(0, 5).map((d) => aliases.device(d)).join(', ')}.` : 'Not signed in on any device at its last contact.'));
        const ids = new Set(devices.map((d) => d.id)); const top = items.filter((x) => ids.has(x.incident.endpoint_id)).slice(0, 5);
        for (const x of top) lines.push(line(`${aliases.incident(x.incident)}: ${label(SOURCE_LABEL, x.incident.source)} on ${await device(x.incident.endpoint_id)}, ${BAND_LABEL[x.band].toLowerCase()}.`)); // eslint-disable-line no-await-in-loop
        if (top.length) lines.push(line('These incidents are on the device. That is not proof that this person caused them.'));
        return { title: `About ${aliases.unmask(token)}`, masked_title: `About ${token}`, looked_at: 'Behaviour risk, devices and their open incidents', lines, incidents: top.map((x) => aliases.incident(x.incident)), notes };
      },

      async overview() {
        const [{ items, total, notes }, alerts] = await Promise.all([ranked(),
          read('alerts', db.from('alerts').select('severity').is('acknowledged_at', null).gte('created_at', since(7)).order('created_at', { ascending: false }).limit(1000))]);
        const bands = tally(items.map((x) => x.band)); const n = (b) => bands.find(([k]) => k === b)?.[1] || 0;
        const all = items.flatMap((x) => Array(x.similar + 1).fill(label(SOURCE_LABEL, x.incident.source)));
        const lines = [line(`${total === MAX_OPEN ? `At least ${total} incidents are` : total === 1 ? '1 incident is' : `${total} incidents are`} open or under investigation${total ? `: ${tally(all).map(([k, c]) => `${c} ${k}`).join(', ')}` : ''}.`)];
        if (total) lines.push(line(`Grouped by device and kind, ${n('first')} should be looked at first, ${n('soon')} soon and ${n('later')} can wait.`));
        lines.push(line(`${alerts.length === 1000 ? 'At least 1000' : alerts.length} ${alerts.length === 1 ? 'alert' : 'alerts'} of the last 7 days ${alerts.length === 1 ? 'is' : 'are'} not acknowledged${alerts.length ? ` (${tally(alerts.map((a) => a.severity)).map(([k, c]) => `${c} ${k}`).join(', ')})` : ''}.`));
        return { title: 'The situation now', looked_at: 'Open incidents and unacknowledged alerts', lines, incidents: [], notes };
      },
    };
    return api;
  }

  async function queueForConsole(limit) {
    const [{ items, total, notes }, { device }] = await Promise.all([ranked(), known()]);
    return {
      total, notes,
      items: items.slice(0, limit).map((x) => ({ id: x.incident.id, source: x.incident.source, summary: x.incident.summary, status: x.incident.status, created_at: x.incident.created_at,
        device: device.get(x.incident.endpoint_id)?.display_name || device.get(x.incident.endpoint_id)?.hostname || 'Unknown device', band: x.band, score: x.score, reasons: x.reasons, similar: x.similar })),
    };
  }
  async function incidentForConsole(id) {
    const incident = await explainer.getIncident(id);
    if (!incident) return null;
    const d = (await known()).device.get(incident.endpoint_id);
    return { ...incident, endpoints: d ? { hostname: d.hostname, display_name: d.display_name } : null };
  }
  return { known, forConversation, queueForConsole, incidentForConsole };
}

module.exports = { createRecords, NotFound, SOURCE_LABEL, STATUS_LABEL };
