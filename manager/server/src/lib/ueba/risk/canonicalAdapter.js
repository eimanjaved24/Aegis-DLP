// Adapter for a central security event engine. The canonical event shape below is the
// contract in UNIFIED_RISK_ENGINE_ARCHITECTURE.md. Not used in production: events are
// scored at ingest from the source rows, and the engine that now exists feeds risk
// through its correlated incidents (incidentInput.js). It maps canonical fields to
// the risk engine input and never invents missing ones.
'use strict';
const { SOURCES } = require('./eventRisk');

const SEVERITY = { info: 'informational', informational: 'informational', low: 'low', medium: 'medium', high: 'high', critical: 'critical' };

function fromCanonicalEvent(ev) {
  if (!ev || typeof ev !== 'object') throw new TypeError('canonical event must be an object');
  if (!ev.event_id || !SOURCES.includes(ev.source)) throw new TypeError('canonical event needs event_id and a known source');
  if (Number.isNaN(Date.parse(ev.occurred_at))) throw new TypeError('canonical event needs a valid occurred_at');
  const severity = ev.severity === undefined ? undefined : SEVERITY[String(ev.severity).toLowerCase()];
  if (ev.severity !== undefined && !severity) throw new TypeError(`unknown severity ${ev.severity}`);
  const flag = (v) => (typeof v === 'boolean' ? v : undefined); // absent stays absent
  return {
    id: String(ev.event_id), source: ev.source, deviceId: ev.device_id, userId: ev.user_id || null,
    occurredAt: new Date(ev.occurred_at).toISOString(), severity,
    sourceScore: Number.isFinite(ev.risk_score) ? ev.risk_score : undefined,
    sensitivity: ev.sensitivity, confidence: ev.confidence, policyViolation: flag(ev.policy_violation),
    criticalDevice: flag(ev.device_critical), threatIntel: flag(ev.threat_intel),
    groupKey: ev.correlation_key || null, windowsSessionId: Number.isInteger(ev.windows_session_id) ? ev.windows_session_id : null,
    incidentIds: Array.isArray(ev.incident_ids) ? ev.incident_ids.map(String) : [],
  };
}
module.exports = { fromCanonicalEvent };
