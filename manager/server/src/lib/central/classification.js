// Central engine, Phase 4: one classification and severity model for every
// source. Pure functions: an event (plus the device criticality, when known)
// in, a decision and its reasons out. Nothing here reads or writes data.
//
// What it does NOT do (see docs/CENTRAL_CLASSIFICATION_AND_SEVERITY.md):
//   * it does not replace source rules: their band, decision and indicators
//     are inputs, and the result is never lower than what the source said;
//   * it does not compute user or device risk, and risk_contribution is not
//     meant to be summed per user (that stays with UEBA);
//   * it does not use who the user is to raise severity.
//
// Opt-in: CENTRAL_CLASSIFICATION_ENABLED=true (migration 0078).

const RULES_VERSION = 1;
const ORDER = ['informational', 'low', 'medium', 'high', 'critical'];
const rank = (s) => ORDER.indexOf(s);
// Used only when the source gave no score: what each severity contributes.
const SEVERITY_FLOOR_SCORE = Object.freeze({ informational: 0, low: 10, medium: 30, high: 60, critical: 85 });

const SENSITIVITY_RANK = { restricted: 4, confidential: 3, internal: 2, public: 1 };

function bandFromScore(score) {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 30) return 'medium';
  return 'informational';
}

// module / event type -> { category, threat }. Data-movement events are the
// ones where data sensitivity decides severity.
const WEBCAM_DETECTIONS = Object.freeze({
  'webcam.phone_detected': 'phone_at_screen', 'webcam.camera_device_detected': 'camera_at_screen',
});

function categorise(e, sensitive) {
  const m = e.source_module;
  const t = String(e.event_type || '');
  if (t === 'other.unknown') return { category: 'unclassified', threat: 'unknown_event_type' };
  switch (m) {
    case 'file_activity': return { category: 'endpoint_activity', threat: 'file_change' };
    case 'file_classification': return { category: 'sensitive_data_exposure', threat: 'file_classified' };
    case 'pii_discovery': return { category: 'sensitive_data_exposure', threat: 'pii_detected' };
    case 'screen_text': return { category: 'sensitive_data_exposure', threat: 'sensitive_text_on_screen' };
    case 'clipboard': return { category: 'data_exfiltration', threat: 'clipboard_transfer' };
    case 'print': return { category: 'data_exfiltration', threat: 'print_job' };
    case 'browser_upload': return { category: 'data_exfiltration', threat: 'browser_upload' };
    case 'screenshot':
      return { category: sensitive ? 'data_exfiltration' : 'endpoint_activity', threat: 'screen_capture' };
    case 'usb': return { category: 'device_control', threat: 'removable_media' };
    case 'bluetooth': return { category: 'device_control', threat: 'bluetooth_device' };
    case 'phishing_url': return { category: 'phishing', threat: 'phishing_url' };
    case 'phishing_email': return { category: 'phishing', threat: 'phishing_email' };
    case 'network': return { category: 'network_threat', threat: 'network_connection' };
    case 'user_activity':
      return { category: 'endpoint_activity', threat: t.startsWith('session.') ? 'session_activity' : 'application_usage' };
    case 'webcam':
      return Object.hasOwn(WEBCAM_DETECTIONS, t)
        ? { category: 'sensitive_data_exposure', threat: WEBCAM_DETECTIONS[t] }
        : { category: 'endpoint_activity', threat: 'webcam_monitoring' };
    case 'email_dlp':
      // Released = every recipient is trusted, so nothing left the organisation's circle.
      return t === 'email.released'
        ? { category: 'endpoint_activity', threat: 'trusted_email' }
        : { category: 'data_exfiltration', threat: 'outbound_email' };
    default: return { category: 'unclassified', threat: 'unknown_source' };
  }
}

function classifyEvent(e, ctx = {}) {
  const indicators = Array.isArray(e.risk_indicators) ? e.risk_indicators : [];
  const has = (token) => indicators.includes(token);
  const hasPrefix = (prefix) => indicators.some((x) => x.startsWith(prefix));
  const steps = [];
  let severity = 'informational';
  const raise = (level, factor, detail) => {
    steps.push({ factor, severity: level, detail });
    if (rank(level) > rank(severity)) severity = level;
  };
  const note = (factor, detail) => steps.push({ factor, detail });

  // 1. Data sensitivity: the source's own rating, else a sensitive finding.
  const rated = e.classification && SENSITIVITY_RANK[e.classification] ? e.classification : null;
  const sensitiveFinding = hasPrefix('pii:') || hasPrefix('sensitive:') || has('pii_content')
    || has('sensitive_findings') || hasPrefix('finding:') || hasPrefix('detection:');
  const sensitivity = rated || (sensitiveFinding ? 'sensitive_unrated' : 'none_reported');

  let { category, threat } = categorise(e, rated === 'confidential' || rated === 'restricted' || sensitiveFinding);
  const networkSignal = hasPrefix('rule:') || rank(e.source_risk_band || 'informational') >= rank('medium')
    || e.source_decision === 'block' || e.source_decision === 'alert' || has('source_alert');
  if (e.source_module === 'network' && !networkSignal) category = 'endpoint_activity';
  const movement = category === 'data_exfiltration';
  const exposure = category === 'sensitive_data_exposure';

  // 2. What the source itself concluded (never lowered, only carried over).
  const score = Number.isInteger(e.source_risk_score) ? e.source_risk_score : null;
  if (e.source_risk_band) {
    if (e.source_risk_band === 'low') note('source_risk_band', 'the source rated this low risk');
    else raise(e.source_risk_band, 'source_risk_band', `the source rated this ${e.source_risk_band} risk`);
  } else if (score !== null) {
    const level = bandFromScore(score);
    if (level === 'informational') note('source_risk_score', `source score ${score} is below 30`);
    else raise(level, 'source_risk_score', `source score ${score}; engine thresholds 30 medium, 60 high, 80 critical`);
  }

  // 3. Policy outcome.
  let policy = 'none';
  if (has('enforcement_failed') || has('enforcement_incomplete') || has('possible_leakage')) {
    policy = 'control_failed';
    raise('high', 'control_failed', 'a control did not hold, so data may have left or the device was not blocked');
  } else if (e.source_decision === 'block' || has('blocked')) {
    policy = 'blocked';
    raise('medium', 'policy_blocked', 'a policy blocked the action, which means a violation was attempted');
  } else if (e.source_decision === 'alert' || has('source_alert') || has('alert')) {
    policy = 'alert';
    raise('medium', 'policy_alert', 'the source raised an alert');
  } else if (has('would_block')) {
    policy = 'would_block';
    raise('low', 'would_block', 'a policy in monitor mode would have blocked this');
  }

  // 4. Data sensitivity decides severity only where data can move or is exposed.
  if (movement || exposure) {
    const moveMap = { restricted: 'high', confidential: 'medium', internal: 'low', sensitive_unrated: 'medium' };
    const exposeMap = { restricted: 'medium', confidential: 'low', sensitive_unrated: 'medium' };
    const level = (movement ? moveMap : exposeMap)[sensitivity];
    if (level) raise(level, 'data_sensitivity', `${sensitivity.replace('_', ' ')} data ${movement ? 'involved in a transfer' : 'found'}`);
    else note('data_sensitivity', 'no sensitivity reported by the source');
  }

  // 5. Source-specific signals that have no band of their own.
  if (e.source_module === 'phishing_url' || e.source_module === 'phishing_email') {
    if (has('phishing:blocklist')) raise('high', 'phishing_blocklist', 'the address is on a phishing blocklist');
    else if (has('phishing:ml_suspicious')) raise('low', 'phishing_suspicious', 'the phishing classifier is unsure about this address');
    else raise('medium', 'phishing_detection', 'the phishing detector flagged this');
  }
  if (e.source_module === 'browser_upload') raise('low', 'browser_upload', 'a file was selected for upload in a browser');
  if (e.source_module === 'network' && hasPrefix('rule:')) {
    raise('medium', 'network_rule', 'a network detection rule matched');
  }
  if (e.source_module === 'usb' && has('class:mass_storage') && String(e.event_type).endsWith('connected')) {
    raise('low', 'removable_storage', 'a removable storage device was connected');
  }
  if (e.source_module === 'webcam') {
    // An opportunity to photograph the screen, not proof that data left.
    if (exposure) raise('medium', 'webcam_detection', 'a phone or camera was seen in front of the screen');
    else if (e.event_type === 'webcam.unavailable' || e.event_type === 'webcam.detection_error') {
      raise('low', 'webcam_not_monitoring', 'webcam monitoring was not working at this time');
    }
  }
  if (category === 'unclassified') note('unknown_type', 'the event type is not known to the engine, so no severity is assumed');

  // 6. Device criticality: one step up for real activity, never from nothing.
  if ((ctx.criticality === 'high' || ctx.criticality === 'critical') && rank(severity) >= rank('low') && rank(severity) < rank('critical')) {
    const before = severity;
    severity = ORDER[rank(severity) + 1];
    steps.push({ factor: 'device_criticality', severity, detail: `device marked ${ctx.criticality}; raised from ${before}` });
  } else if (ctx.criticality) {
    note('device_criticality', `device marked ${ctx.criticality}; no change`);
  }

  // 7. How much evidence there is, and how sure the decision is.
  const evidenceCount = [e.source_risk_band || score !== null, e.source_decision, e.classification, indicators.length > 0]
    .filter(Boolean).length;
  const evidence = evidenceCount >= 3 ? 'strong' : evidenceCount === 2 ? 'moderate' : 'limited';
  let confidence = { strong: 'high', moderate: 'medium', limited: 'low' }[evidence];
  if (category === 'endpoint_activity' && severity === 'informational') confidence = 'high';
  if (category === 'unclassified') confidence = 'low';
  const weakIdentity = e.user_attribution === 'unresolved' || e.user_attribution === 'device_level';
  if (weakIdentity && rank(severity) >= rank('medium') && confidence !== 'low') {
    confidence = confidence === 'high' ? 'medium' : 'low';
    note('user_not_confirmed', 'severity is not changed by identity, but the user is not confirmed, so confidence is lowered');
  }

  const floor = SEVERITY_FLOOR_SCORE[severity];
  const risk = Math.max(score ?? 0, floor);
  steps.push({
    factor: 'result', severity,
    detail: `highest applicable level wins; risk contribution ${risk} (${score !== null && score >= floor ? 'source score' : 'severity default'})`,
  });

  return {
    rules_version: RULES_VERSION,
    security_category: category,
    threat_type: threat,
    data_sensitivity: sensitivity,
    policy_violation: policy,
    confidence,
    evidence_quality: evidence,
    severity,
    risk_contribution: risk,
    explanation: steps,
  };
}

// Never throws: { classified, error? }.
async function classifyPending({ client, batchSize = 500, maxBatches = 10, requireEnrichment = false, logger = console } = {}) {
  const result = { classified: 0 };
  try {
    // Loaded lazily: requiring the default client throws without Supabase env vars.
    const db = client || require('../supabaseClient').supabase;
    for (let i = 0; i < maxBatches; i += 1) {
      const { data, error } = await db.rpc('canonical_classify_pending', { p_limit: batchSize, p_require_enrichment: requireEnrichment });
      if (error) throw new Error(error.message);
      if (!Array.isArray(data) || data.length === 0) break;
      const rows = data.map((e) => ({ event_id: e.event_id, ...classifyEvent(e, { criticality: e.device_criticality }) }));
      const stored = await db.rpc('canonical_classification_store', { p_rows: rows });
      if (stored.error) throw new Error(stored.error.message);
      result.classified += rows.length;
      if (rows.length < batchSize) break;
    }
  } catch (err) {
    result.error = err.message;
    logger.error(`[central-classify] failed: ${err.message}`);
  }
  return result;
}

module.exports = { classifyEvent, classifyPending, RULES_VERSION, SEVERITY_FLOOR_SCORE };
