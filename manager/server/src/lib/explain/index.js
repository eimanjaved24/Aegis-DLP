// Builds the explanation of one incident: the record behind it (evidence.js),
// the plain-language facts (narrative.js), and who the user is (directory.js).
// Reads only. A missing extra (policy, risk level, directory) never fails the
// explanation; it is left out.

const { findEvidence } = require('./evidence');
const { describeIncident, describeCorrelated, whoFacts } = require('./narrative');
const { normalizeUserId } = require('../ueba/identity');

const WEEK_MS = 7 * 86400000;
const SECTIONS = ['what', 'why', 'response', 'who', 'unknown'];

function createExplainer({ db, directory, logger = console }) {
  // An extra that cannot be read is logged and treated as absent.
  async function optional(label, fn, fallback = null) {
    try {
      const { data, error, count } = await fn();
      if (error) throw new Error(error.message);
      return { data, count };
    } catch (err) {
      logger.error(`[explain] ${label} not available: ${err.message}`);
      return { data: fallback, count: 0 };
    }
  }

  async function getIncident(id) {
    const { data, error } = await db.from('incidents').select('*').eq('id', id).maybeSingle();
    if (error) throw new Error(`incidents: ${error.message}`);
    return data;
  }

  async function person(u) {
    const { userId } = normalizeUserId(u.name);
    const [dir, risk] = await Promise.all([
      directory.lookupUser(u.name, u.sid),
      userId
        ? optional('user risk', () => db.from('ueba_user_risk_state').select('risk_level').eq('user_id', userId).maybeSingle())
        : { data: null },
    ]);
    return { name: u.name, basis: u.basis, directory: dir, risk_level: risk.data?.risk_level || null };
  }

  async function explain(incident) {
    const before = new Date(incident.created_at).getTime();
    const [asset, recent, policy] = await Promise.all([
      optional('device context', () => db.from('endpoint_asset_context').select('criticality').eq('endpoint_id', incident.endpoint_id).maybeSingle()),
      optional('recent incidents', () => db.from('incidents').select('id', { count: 'exact', head: true }).eq('endpoint_id', incident.endpoint_id)
        .eq('source', incident.source).gte('created_at', new Date(before - WEEK_MS).toISOString()).lt('created_at', new Date(before).toISOString())),
      incident.policy_id
        ? optional('policy', () => db.from('policies').select('name, type').eq('id', incident.policy_id).maybeSingle())
        : { data: null },
    ]);

    let d;
    if (incident.source === 'correlation') {
      const { data } = await optional('correlated evidence', () => db.rpc('canonical_soc_incident', { p_incident_id: incident.id }));
      d = data ? describeCorrelated(incident, data) : describeIncident(incident, null, policy.data);
    } else {
      let found = null;
      try { found = await findEvidence(db, incident); } catch (err) { logger.error(`[explain] evidence not available: ${err.message}`); }
      d = describeIncident(incident, found, policy.data);
    }

    const users = await Promise.all(d.users.map(person));
    let n = Math.max(0, ...SECTIONS.flatMap((s) => d[s] || []).map((f) => Number(f.id.slice(1))));
    const who = whoFacts(users, { criticality: asset.data?.criticality || null, recent: recent.count || 0 })
      .map((f) => { n += 1; return { id: `F${n}`, ...f }; });
    const all = { ...d, who };
    const facts = SECTIONS.flatMap((section) => all[section].map((f) => ({ ...f, section })));
    const forConsole = (section) => all[section].map(({ id, text, about }) => ({ id, text, ...(about && { about }) }));
    return {
      facts, // server side only: holds the versions meant for the AI layer
      view: {
        incident_id: incident.id, source: incident.source, headline: d.headline,
        what: forConsole('what'), why: forConsole('why'), response: forConsole('response'), who: forConsole('who'), unknown: forConsole('unknown'),
        checks: d.checks, users,
      },
    };
  }
  return { getIncident, explain };
}

module.exports = { createExplainer };
