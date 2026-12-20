// Stored event row -> event risk input. Severity rules agreed by the team.
// Confidence stays unknown unless the row records one or proves enforcement. No policyViolation
// bonus: the severity already reflects the block decision.
'use strict';
const { canonicalJson, sha256 } = require('./riskConfig');
const { fromBluetoothRow } = require('./eventRisk');

// A block the agent carried out: severity of the attempt, confirmed. A block
// that failed ranks higher, because the data or device got through.
function printRule(r) {
  const sensitive = r.decision_reason === 'sensitive_content';
  if (r.outcome === 'blocked') return { severity: sensitive ? 'high' : 'medium', confidence: 'confirmed' };
  if (r.outcome === 'attempted') return { severity: sensitive ? 'critical' : 'high', confidence: 'confirmed' };
  return { severity: 'informational' };
}
const fileSeverity = (r) => {
  if (!['create', 'modify', 'move'].includes(r.event_type)) return 'informational';
  return { usb: 'medium', network_drive: 'low' }[r.location_type] || 'informational';
};
const USB_ENFORCED = ['disabled_confirmed', 'already_disabled', 'legacy_driver_disabled'];
const USB_FAILED = ['disable_failed', 'disable_unconfirmed', 'unsupported', 'legacy_not_covered'];
function usbRule(r) {
  if (r.decision !== 'block') return { severity: r.would_block === true ? 'medium' : 'informational' };
  if (r.would_block !== true && USB_ENFORCED.includes(r.enforcement_status)) return { severity: 'medium', confidence: 'confirmed' };
  if (r.would_block !== true && USB_FAILED.includes(r.enforcement_status)) return { severity: 'high', confidence: 'confirmed' };
  return { severity: r.would_block === true ? 'medium' : 'high' };
}

// A phone or camera in view of the webcam. Medium: it can photograph the
// screen, but nothing shows that it did. The model's score only sets the
// confidence, with bands as broad as an uncalibrated score deserves.
const webcamRule = (r) => ({ severity: 'medium', confidence: r.confidence >= 0.8 ? 'high' : r.confidence >= 0.5 ? 'medium' : 'low' });

const RULES = {
  print: printRule,
  file: (r) => ({ severity: fileSeverity(r) }),
  usb: usbRule,
  browser_upload: (r) => ({ severity: 'medium', confidence: r.confidence }),
  webcam: webcamRule,
};

// Rows without an event_id (file events, older agents) get a content-derived id.
function toRiskEvent(source, row) {
  const id = row.event_id || sha256(canonicalJson(JSON.parse(JSON.stringify(row))));
  if (source === 'bluetooth') return fromBluetoothRow({ ...row, id });
  return { id, source, deviceId: row.endpoint_id, occurredAt: row.occurred_at, ...RULES[source](row) };
}
module.exports = { toRiskEvent };
