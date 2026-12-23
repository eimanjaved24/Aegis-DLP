// Central engine, Phase 6: decides which correlation groups become incidents.
//
// The policy is here (pure, tested); the database function
// canonical_incident_apply does the writes atomically and at most once per
// (group, revision), so repeating a run never creates a second incident or
// resends a notification.
//
// It uses the EXISTING incidents and alerts tables. The per-source triggers
// that create incidents and alerts today are not touched, and the existing
// notifier delivers any alert written here.
//
// Opt-in, separately:
//   CENTRAL_INCIDENTS_ENABLED=true  create and update incidents (migration 0079)
//   CENTRAL_INCIDENT_ALERTS=true    also write an alert (and so notify) on
//                                   creation, escalation and reopening
//   CENTRAL_INCIDENT_CONFIG         JSON: {"minStrength":"moderate","notifyMinSeverity":"medium",
//                                   "rules":{"critical_device_activity":false}}

const SEV = ['informational', 'low', 'medium', 'high', 'critical'];
const STR = ['weak', 'moderate', 'strong'];
const rank = (s) => SEV.indexOf(s);
// Existing alerts.severity vocabulary.
const ALERT_SEVERITY = { informational: 'info', low: 'info', medium: 'warning', high: 'critical', critical: 'critical' };
// A sensitive file moving is at least medium, whatever the individual events were rated.
const SEVERITY_FLOOR = { sensitive_file_to_usb: 'medium', sensitive_file_to_browser_upload: 'medium' };

function loadIncidentConfig(env = process.env, logger = console) {
  const cfg = {
    enabled: env.CENTRAL_INCIDENTS_ENABLED === 'true',
    alerts: env.CENTRAL_INCIDENT_ALERTS === 'true',
    minStrength: 'moderate', notifyMinSeverity: 'medium', rules: {},
  };
  if (!env.CENTRAL_INCIDENT_CONFIG) return cfg;
  let o;
  try { o = JSON.parse(env.CENTRAL_INCIDENT_CONFIG); } catch (_) { logger.warn('[central-incidents] CENTRAL_INCIDENT_CONFIG is not valid JSON; using defaults'); return cfg; }
  if (o && STR.includes(o.minStrength)) cfg.minStrength = o.minStrength; else if (o && o.minStrength) logger.warn('[central-incidents] minStrength ignored');
  if (o && SEV.includes(o.notifyMinSeverity)) cfg.notifyMinSeverity = o.notifyMinSeverity; else if (o && o.notifyMinSeverity) logger.warn('[central-incidents] notifyMinSeverity ignored');
  if (o && o.rules && typeof o.rules === 'object') for (const [k, v] of Object.entries(o.rules)) if (typeof v === 'boolean') cfg.rules[k] = v;
  return cfg;
}

// Pure. g is a row from canonical_incident_pending.
function decideGroup(g, cfg) {
  const base = { group_id: g.group_id, revision: g.revision };
  if (cfg.rules[g.rule_id] === false) return { ...base, action: 'skip', reason: 'rule_not_enabled_for_incidents' };
  if (STR.indexOf(g.strength) < STR.indexOf(cfg.minStrength)) return { ...base, action: 'skip', reason: 'below_minimum_strength' };

  const reasons = [];
  let sev = SEV.includes(g.max_event_severity) && g.max_event_severity !== 'informational' ? g.max_event_severity : 'low';
  reasons.push({ factor: 'strongest_event', severity: sev, detail: g.max_event_severity ? `the most severe related event is ${g.max_event_severity}` : 'no severity on the related events, so low is used' });
  const floor = SEVERITY_FLOOR[g.rule_id];
  if (floor && rank(floor) > rank(sev)) {
    sev = floor;
    reasons.push({ factor: 'sensitive_data_movement', severity: sev, detail: 'a file found sensitive was moved, so at least ' + floor });
  }
  if (g.strength === 'strong' && rank(sev) < rank('critical')) {
    sev = SEV[rank(sev) + 1];
    reasons.push({ factor: 'strong_correlation', severity: sev, detail: 'the evidence is strong, so one level higher' });
  }
  reasons.push({ factor: 'result', severity: sev, detail: 'identity is not used; the severity never goes down once raised' });

  // No names, paths or hashes: every signed-in role can read alerts and incidents.
  const text = `${g.title || g.rule_id}, ${g.events_total} related events from ${(g.sources || []).length} source(s) (${g.strength} confidence)`;
  return {
    ...base, action: 'apply', severity: sev, reasons, title: g.title || g.rule_id,
    alert: { enabled: cfg.alerts, min_severity: cfg.notifyMinSeverity, severity: ALERT_SEVERITY[sev], text },
    detail: { rule: g.rule_id, strength: g.strength, score: g.confidence_score },
  };
}

// Never throws: { created, attached, updated, escalated, reopened, skipped, notified, error? }.
async function decideIncidents(options = {}) {
  const o = { limit: 100, maxBatches: 5, logger: console, ...options };
  const out = { created: 0, attached: 0, updated: 0, escalated: 0, reopened: 0, skipped: 0, notified: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    const db = o.client || require('../supabaseClient').supabase;
    const cfg = o.config || loadIncidentConfig(process.env, o.logger);
    for (let i = 0; i < o.maxBatches; i += 1) {
      const { data, error } = await db.rpc('canonical_incident_pending', { p_min_strength: cfg.minStrength, p_limit: o.limit });
      if (error) throw new Error(`canonical_incident_pending failed: ${error.message}`);
      if (!Array.isArray(data) || data.length === 0) break;
      let progressed = 0;
      for (const g of data) {
        const decision = decideGroup(g, cfg);
        const res = await db.rpc('canonical_incident_apply', { p: decision });
        if (res.error) throw new Error(`canonical_incident_apply failed: ${res.error.message}`);
        const r = res.data || {};
        if (r.kind) { out[r.kind === 'skipped' ? 'skipped' : r.kind] += 1; progressed += 1; }
        if (r.notified) out.notified += 1;
      }
      // Stale or already-processed rows make no progress; stop rather than loop.
      if (progressed === 0 || data.length < o.limit) break;
    }
  } catch (err) {
    out.error = err.message;
    o.logger.error(`[central-incidents] failed: ${err.message}`);
  }
  return out;
}

module.exports = { decideIncidents, decideGroup, loadIncidentConfig, ALERT_SEVERITY };
