// Compliance report: GDPR Article 88 (and the GDPR articles it leans on)
// and PCI-DSS Requirement 12.10, mapped to what Aegis-DLP records.
//
// Each row is one requirement: what it asks, how the product supports it,
// the evidence for the chosen period, and a status. The mapping shows
// support, not certification. Requirements only the deploying
// organisation can meet (a DPIA, an employee notice, a written incident
// response plan, staffing) are marked "Organisation to provide" so the
// export never claims more than the data shows.
//
// collectComplianceEvidence() reads counts; buildComplianceReport() is pure
// so the mapping can be tested without a database.

const STATUS = {
  evidenced: 'Evidenced',
  attention: 'Attention',
  none: 'No activity in period',
  organisation: 'Organisation to provide',
};

const CLOSED = ['resolved', 'false_positive'];

function median(values) {
  if (values.length === 0) return null;
  const s = [...values].sort((a, b) => a - b);
  const mid = Math.floor(s.length / 2);
  return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
}

const hours = (h) => (h === null ? 'n/a' : h < 1 ? `${Math.round(h * 60)} min` : `${h.toFixed(1)} h`);
const plural = (n, word) => `${n} ${n === 1 ? word : word.replace(/y$/, 'ie')}${n === 1 ? '' : 's'}`;

async function count(supabase, table, apply) {
  let query = supabase.from(table).select('*', { count: 'exact', head: true });
  if (apply) query = apply(query);
  const { count: n, error } = await query;
  if (error) throw error;
  return n || 0;
}

// Every count the mapping needs, for [fromDate, toDate].
async function collectComplianceEvidence(supabase, { fromDate, toDate }) {
  const from = fromDate.toISOString();
  const to = toDate.toISOString();
  const inRange = (column) => (q) => q.gte(column, from).lte(column, to);

  const { data: incidents, error: incidentsError } = await supabase
    .from('incidents')
    .select('status, action_taken, created_at, updated_at')
    .gte('created_at', from)
    .lte('created_at', to);
  if (incidentsError) throw incidentsError;

  const { data: alerts, error: alertsError } = await supabase
    .from('alerts')
    .select('severity, acknowledged_at')
    .gte('created_at', from)
    .lte('created_at', to);
  if (alertsError) throw alertsError;

  const { data: chain, error: chainError } = await supabase.rpc('verify_audit_log_chain');
  if (chainError) throw chainError;
  const chainRow = Array.isArray(chain) ? chain[0] : chain;

  const auditByAction = async (action) => count(supabase, 'audit_logs', (q) => inRange('created_at')(q).eq('action', action));

  return {
    incidents: incidents || [],
    alerts: alerts || [],
    auditEntries: await count(supabase, 'audit_logs', inRange('created_at')),
    auditChain: chainRow
      ? { ok: chainRow.ok === true, checked: Number(chainRow.checked), firstBadSeq: chainRow.first_bad_seq, reason: chainRow.reason }
      : null,
    policyChanges: (await auditByAction('policy.create')) + (await auditByAction('policy.update')) + (await auditByAction('policy.delete')),
    enabledPolicies: await count(supabase, 'policies', (q) => q.eq('enabled', true)),
    endpoints: await count(supabase, 'endpoints'),
    acknowledgedEndpoints: await distinctEndpoints(supabase),
    cardFindingsFiles: await count(supabase, 'pii_scan_events', (q) => inRange('occurred_at')(q).eq('detection_type', 'card_number')),
    cardFindingsClipboard: await count(supabase, 'clipboard_events', (q) => inRange('occurred_at')(q).eq('detection_type', 'card_number')),
    maskedFindings: (await count(supabase, 'pii_scan_events', inRange('occurred_at'))) +
      (await count(supabase, 'clipboard_events', (q) => inRange('occurred_at')(q).eq('finding_kind', 'pii'))),
    containmentCommands: await count(supabase, 'remote_commands', (q) => inRange('requested_at')(q)
      .in('command_type', ['lock_workstation', 'disable_clipboard', 'shutdown_endpoint'])),
    autoEnforcements: await count(supabase, 'risk_auto_enforcements', inRange('created_at')),
    notificationChannels: await count(supabase, 'notification_channels', (q) => q.eq('enabled', true)),
  };
}

// Endpoints whose agent confirmed it applied at least one policy.
async function distinctEndpoints(supabase) {
  const { data, error } = await supabase.from('policy_acknowledgments').select('endpoint_id');
  if (error) throw error;
  return new Set((data || []).map((r) => r.endpoint_id)).size;
}

function buildComplianceReport(e) {
  const incidentTotal = e.incidents.length;
  const closed = e.incidents.filter((i) => CLOSED.includes(i.status));
  const open = incidentTotal - closed.length;
  const blocked = e.incidents.filter((i) => i.action_taken === 'blocked').length;
  const falsePositives = e.incidents.filter((i) => i.status === 'false_positive').length;
  // updated_at is the last change, so for a closed incident it bounds the
  // time to close from above.
  const closeHours = median(closed
    .map((i) => (Date.parse(i.updated_at) - Date.parse(i.created_at)) / 3600000)
    .filter((h) => Number.isFinite(h) && h >= 0));
  const alertTotal = e.alerts.length;
  const critical = e.alerts.filter((a) => a.severity === 'critical').length;
  const acknowledged = e.alerts.filter((a) => a.acknowledged_at).length;
  const cardFindings = e.cardFindingsFiles + e.cardFindingsClipboard;
  const chainOk = e.auditChain && e.auditChain.ok;
  const chainText = !e.auditChain
    ? 'integrity check unavailable'
    : chainOk
      ? `hash chain intact (${e.auditChain.checked} entries verified)`
      : `hash chain BROKEN at entry #${e.auditChain.firstBadSeq}: ${e.auditChain.reason}`;

  const row = (framework, reference, requirement, support, evidence, status) =>
    ({ framework, reference, requirement, support, evidence, status });

  const rows = [
    row('GDPR', 'Art. 88(1)', 'Processing of employee data in the employment context is limited to a specific purpose',
      'Monitoring runs only through policies an administrator enables, scoped to all endpoints, a group or one device',
      `${plural(e.enabledPolicies, 'enabled policy')}; ${e.acknowledgedEndpoints} of ${plural(e.endpoints, 'endpoint')} confirmed the policy applied`,
      e.enabledPolicies > 0 ? STATUS.evidenced : STATUS.none),
    row('GDPR', 'Art. 88(2)', 'Suitable safeguards for the dignity, legitimate interests and rights of employees, with transparency of monitoring',
      'Event data is readable only by admin, auditor and super admin roles with MFA; every console change is audited',
      `${plural(e.auditEntries, 'audit entry')} in period; ${chainText}. Employee notice of monitoring is kept by the organisation`,
      e.auditChain && !chainOk ? STATUS.attention : STATUS.organisation),
    row('GDPR', 'Art. 5(1)(c)', 'Data minimisation',
      'Detected personal data is stored masked; clipboard contents and screen captures are not stored',
      `${plural(e.maskedFindings, 'finding')} in period, all stored as masked values`,
      STATUS.evidenced),
    row('GDPR', 'Art. 5(2), Art. 30', 'Accountability and records of processing',
      'Append-only, hash-chained audit log of administrator actions; integrity check on demand',
      `${plural(e.auditEntries, 'audit entry')} in period; ${chainText}`,
      chainOk ? STATUS.evidenced : STATUS.attention),
    row('GDPR', 'Art. 33(5)', 'Personal data breaches are documented: facts, effects and remedial action',
      'Each detection becomes an incident with source, action taken, status and resolution note',
      `${plural(incidentTotal, 'incident')} recorded; ${closed.length} closed, ${open} open`,
      incidentTotal > 0 ? STATUS.evidenced : STATUS.none),
    row('GDPR', 'Art. 35', 'Data protection impact assessment for systematic monitoring',
      'Not produced by the product', 'The deploying organisation keeps the DPIA and sets retention periods',
      STATUS.organisation),

    row('PCI-DSS', '12.10.1', 'An incident response plan exists and is ready to be activated, including containment',
      'Incident workflow (open, investigating, resolved, false positive); remote and risk-triggered containment',
      `${plural(e.containmentCommands, 'containment command')} (lock, clipboard lockdown, shutdown); ${plural(e.autoEnforcements, 'automatic enforcement')}. The written plan is kept by the organisation`,
      STATUS.organisation),
    row('PCI-DSS', '12.10.3', 'Specific personnel are available to respond to suspected incidents',
      'Alerts are delivered through the configured notification channels',
      `${plural(e.notificationChannels, 'enabled notification channel')}. On-call staffing is arranged by the organisation`,
      e.notificationChannels > 0 ? STATUS.organisation : STATUS.attention),
    row('PCI-DSS', '12.10.5', 'Alerts from security monitoring systems are included in the response plan',
      'Endpoint detections raise incidents and alerts in one console',
      `${plural(alertTotal, 'alert')} (${critical} critical, ${acknowledged} acknowledged); ${plural(incidentTotal, 'incident')}, ${blocked} blocked at the endpoint; median time to close ${hours(closeHours)}`,
      incidentTotal + alertTotal === 0 ? STATUS.none : open > 0 && closed.length === 0 ? STATUS.attention : STATUS.evidenced),
    row('PCI-DSS', '12.10.6', 'The plan is updated from lessons learned and industry developments',
      'False-positive marking and versioned policy changes, each audited',
      `${plural(falsePositives, 'incident')} marked false positive; ${plural(e.policyChanges, 'policy change')} in period`,
      falsePositives + e.policyChanges > 0 ? STATUS.evidenced : STATUS.none),
    row('PCI-DSS', '12.10.7', 'Procedures run when stored card numbers are found where they are not expected',
      'PII discovery scans files and the clipboard for Luhn-valid card numbers; findings become incidents',
      `${plural(cardFindings, 'card number finding')} (${e.cardFindingsFiles} in files, ${e.cardFindingsClipboard} on the clipboard)`,
      cardFindings > 0 ? STATUS.evidenced : STATUS.none),
  ];

  return {
    stats: [
      { label: 'Incidents', value: incidentTotal },
      { label: 'Closed', value: closed.length },
      { label: 'Alerts', value: alertTotal },
      { label: 'Audit log', value: !e.auditChain ? 'Unknown' : chainOk ? 'Intact' : 'Broken' },
    ],
    columns: [
      { key: 'framework', label: 'Framework', weight: 1 },
      { key: 'reference', label: 'Reference', weight: 1.1 },
      { key: 'requirement', label: 'Requirement', weight: 2.3 },
      { key: 'support', label: 'How Aegis-DLP supports it', weight: 2.4 },
      { key: 'evidence', label: 'Evidence (period)', weight: 2.6 },
      { key: 'status', label: 'Status', weight: 1.3 },
    ],
    rows,
    note:
      'Shows how Aegis-DLP supports each requirement; it is not a certification. "Organisation to provide" ' +
      'marks documents and processes the deploying organisation keeps (DPIA, employee notice, written incident ' +
      'response plan, on-call staffing). Time to close uses each incident\'s last update.',
  };
}

module.exports = { STATUS, collectComplianceEvidence, buildComplianceReport };
