// Stored event row -> event risk input. Severity rules agreed by the team.
// Confidence stays unknown unless the row records one. No policyViolation
// bonus: the severity already reflects the block decision.
'use strict';
const { canonicalJson, sha256 } = require('./riskConfig');
const { fromBluetoothRow } = require('./eventRisk');

const printSeverity = (r) => {
  if (r.outcome === 'blocked') return r.decision_reason === 'sensitive_content' ? 'high' : 'medium';
  return r.outcome === 'attempted' ? 'low' : 'informational';
};
const fileSeverity = (r) => {
  if (!['create', 'modify', 'move'].includes(r.event_type)) return 'informational';
  return { usb: 'medium', network_drive: 'low' }[r.location_type] || 'informational';
};
const usbSeverity = (r) => (r.decision === 'block' ? 'high' : r.would_block === true ? 'medium' : 'informational');

const RULES = {
  print: (r) => ({ severity: printSeverity(r) }),
  file: (r) => ({ severity: fileSeverity(r) }),
  usb: (r) => ({ severity: usbSeverity(r) }),
  browser_upload: (r) => ({ severity: 'medium', confidence: r.confidence }),
};

// Rows without an event_id (file events, older agents) get a content-derived id.
function toRiskEvent(source, row) {
  const id = row.event_id || sha256(canonicalJson(JSON.parse(JSON.stringify(row))));
  if (source === 'bluetooth') return fromBluetoothRow({ ...row, id });
  return { id, source, deviceId: row.endpoint_id, occurredAt: row.occurred_at, ...RULES[source](row) };
}
module.exports = { toRiskEvent };
