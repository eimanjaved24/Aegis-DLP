// Central Security Event Processing Engine, Phase 1: source row -> canonical event.
//
// Pure and deterministic: the same row (and the same `now`) always gives the
// same event, and nothing here touches the database. Input is a FULL source
// row as stored (select *); output carries only the privacy-minimised
// canonical projection (no file paths/names, URLs, masked values, document
// names, window titles, subjects, raw serials/addresses).
//
// Contract (same as lib/ueba/normalize.js): normalizeSourceRow() never
// throws. It returns
//   { ok: true,  event }
//   { ok: false, reason, sourceTable, sourceRowId }
// A rejected row is counted and recorded by the service, never dropped
// silently. Unknown event types are NOT rejected: they are kept under
// 'other.unknown' with the raw type (tokenised) in metadata, and flagged.
//
// Each mapper returns only the source-specific part:
//   { module?, eventType, unknownType?, sourceEventId?,
//     occurred, ingested,
//     identity: { basis, userName?, userSid?, sessionId? },
//     process?: { id, name }, file?: {...}, net?: {...},
//     classification?, risk?: { score, band }, decision?,
//     indicators?: string[], metadata?: {} }
// and the shared assembler below does time, identity, flags and id.

const {
  SCHEMA_VERSION, NORMALIZER_VERSION, SOURCE_TABLES, ATTRIBUTION_BASES, CLASSIFICATIONS, RISK_BANDS,
  QUALITY_FLAGS, MAX_INDICATORS,
} = require('./constants');
const {
  UUID_RE, str, num, int, token, processBaseName, fileExtension, hostName, ipAddress, sha256Hex,
  hashFilePath, canonicalEventId, cleanMetadata, indicator,
} = require('./util');
const { normalizeUserId, normalizeDeviceId, normalizeSid } = require('../ueba/identity');
const { resolveOccurredAt, parseInstant } = require('../ueba/timestamps');
const { MIN_PLAUSIBLE_TIME_MS, MAX_FUTURE_SKEW_MS } = require('../ueba/constants');

// -- field helpers -----------------------------------------------------------

const uuidOrNull = (v) => (typeof v === 'string' && UUID_RE.test(v) ? v.toLowerCase() : null);
const score = (v) => int(v, 0, 100);
const band = (v) => { const t = token(v, 16); return t && RISK_BANDS.includes(t) ? t : null; };
const classification = (v) => { const t = token(v, 16); return t && CLASSIFICATIONS.includes(t) ? t : null; };
const clean = (arr) => [...new Set((arr || []).filter(Boolean))].slice(0, MAX_INDICATORS);

// Attribution input from a source's user fields. `basis` is what the source
// can honestly claim when it names a user; `userName` null means it did not.
const NO_USER = Object.freeze({ basis: 'none' });
const identityFromName = (basis, userName, userSid, sessionId) => (
  str(userName, 300) ? { basis, userName, userSid, sessionId } : { basis: 'not_reported' }
);

// browser_upload_events / phishing_url_events (migration 0058): the account of
// the BROWSER PROCESS's own token. NULL = a row from before 0058 (no user
// concept at all); 'unresolved' = the agent could not read the token.
function processTokenIdentity(row) {
  if (row.user_attribution === 'process_token') {
    return identityFromName('process_token', row.user_name, row.user_sid, row.windows_session_id);
  }
  if (row.user_attribution === 'unresolved') return { basis: 'not_reported' };
  return NO_USER;
}

// -- per-source mappers ------------------------------------------------------

const FILE_EVENT_TYPES = new Set(['create', 'delete', 'rename', 'modify', 'move', 'copy']);

function mapFileEvent(row) {
  const type = token(row.event_type);
  const known = type && FILE_EVENT_TYPES.has(type);
  return {
    eventType: known ? `file.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    occurred: row.occurred_at, ingested: row.synced_at,
    // The agent's console user at event time: "attribution, not proof of who
    // acted" (migration 0023), so inferred and low confidence.
    identity: identityFromName('console_user_at_event_time', row.user_name),
    file: {
      contentHash: sha256Hex(row.file_hash), pathHash: hashFilePath(row.file_path),
      extension: fileExtension(row.extension), locationType: token(row.location_type, 32),
    },
    metadata: {
      size_bytes: num(row.file_size_bytes), detected_file_type: token(row.detected_file_type, 64),
      hash_skip_reason: token(row.hash_skip_reason, 32),
      // Hashes only: lets a copy/move be linked to the file it came from.
      source_path_hash: hashFilePath(row.source_path), old_path_hash: hashFilePath(row.old_path),
    },
  };
}

function mapFileClassification(row) {
  const cls = classification(row.classification);
  return {
    eventType: 'file.classified',
    occurred: row.classified_at, ingested: row.received_at,
    identity: NO_USER,
    file: { pathHash: hashFilePath(row.file_path), extension: fileExtension(row.extension), locationType: token(row.location_type, 32) },
    classification: cls,
    risk: { score: score(row.max_risk_score) },
    indicators: [num(row.finding_count) > 0 ? 'sensitive_findings' : null],
    metadata: {
      finding_count: int(row.finding_count, 0, 1e9), bulk: typeof row.bulk === 'boolean' ? row.bulk : null,
      scan_trigger: token(row.scan_trigger, 32), content_source: token(row.content_source, 32),
    },
  };
}

function mapPiiScan(row) {
  return {
    eventType: 'pii.detected', sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.created_at,
    identity: NO_USER, // no user on the source table
    file: { pathHash: hashFilePath(row.file_path), extension: fileExtension(row.extension), locationType: token(row.location_type, 32) },
    risk: { score: score(row.risk_score) },
    indicators: [indicator('pii', row.detection_type)],
    // masked_value is deliberately NOT carried.
    metadata: {
      detection_type: token(row.detection_type, 32), confidence: num(row.confidence),
      has_checksum: typeof row.has_checksum === 'boolean' ? row.has_checksum : null,
      checksum_valid: typeof row.checksum_valid === 'boolean' ? row.checksum_valid : null,
      scan_trigger: token(row.scan_trigger, 32), content_source: token(row.content_source, 32),
    },
  };
}

const CLIPBOARD_EVENT_TYPES = new Set(['copy', 'paste', 'paste_blocked']);

function findingIndicators(row) {
  return [
    indicator('finding', row.finding_kind), indicator('detection', row.detection_type),
    indicator('match', row.match_type), indicator('brand', row.matched_brand),
  ];
}

function mapClipboard(row) {
  const type = token(row.event_type);
  const known = type && CLIPBOARD_EVENT_TYPES.has(type);
  return {
    eventType: known ? `clipboard.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.created_at,
    identity: identityFromName('event_user_name', row.user_name, null, row.windows_session_id),
    process: { name: row.destination_process },
    classification: classification(row.sensitivity),
    risk: { score: score(row.risk_score), band: band(row.risk_band) },
    decision: token(row.decision, 32),
    indicators: [...findingIndicators(row), type === 'paste_blocked' ? 'blocked' : null],
    // masked_value, file_name, rule_name and the findings payload are not carried.
    metadata: {
      finding_kind: token(row.finding_kind, 16), content_kind: token(row.content_kind, 16),
      text_type: token(row.text_type, 32), destination_category: token(row.destination_category, 32),
      paste_method: token(row.paste_method, 32),
    },
  };
}

function mapScreenText(row) {
  return {
    eventType: 'screen_text.detected',
    occurred: row.occurred_at, ingested: row.created_at,
    identity: identityFromName('event_user_name', row.user_name, null, row.windows_session_id),
    process: { name: row.foreground_process },
    risk: { score: score(row.risk_score) },
    indicators: findingIndicators(row),
    metadata: { finding_kind: token(row.finding_kind, 16) },
  };
}

const PRINT_OUTCOMES = new Set(['allowed', 'blocked', 'attempted']);

function mapPrint(row) {
  const outcome = token(row.outcome);
  const known = outcome && PRINT_OUTCOMES.has(outcome);
  return {
    eventType: known ? `print.${outcome}` : 'other.unknown',
    unknownType: known ? null : outcome || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.synced_at,
    identity: identityFromName('event_user_name', row.user_name),
    risk: { score: score(row.risk_score), band: band(row.risk_band) },
    decision: token(row.decision, 32),
    indicators: [
      outcome === 'blocked' ? 'blocked' : null,
      // 'attempted': detection fired but the pause/delete failed at least
      // partly, so the job may have printed (migration 0012).
      outcome === 'attempted' ? 'enforcement_incomplete' : null,
      row.possible_leakage === true ? 'possible_leakage' : null,
      row.would_block === true ? 'would_block' : null,
      indicator('verdict', row.verdict),
    ],
    // document_name and printer_name are deliberately NOT carried (a printer
    // can carry a personal label, and no Phase 1 use needs it).
    metadata: {
      page_count: int(row.page_count, 0, 1e7),
      destination_type: token(row.destination_type, 32), inspection_status: token(row.inspection_status, 32),
      enforcement_result: token(row.enforcement_result, 32),
    },
  };
}

const USB_EVENT_TYPES = new Set(['discovered', 'connected', 'removed', 'metadata_updated', 'policy_applied']);

function mapUsb(row) {
  const type = token(row.event_type);
  const known = type && USB_EVENT_TYPES.has(type);
  // Attribution (0058): a USB device is plugged in physically, so the only
  // honest user is the one on the ACTIVE, UNLOCKED CONSOLE session -- and that
  // is an inference. NULL = a row from before 0058 (no user concept).
  let identity = NO_USER;
  if (row.user_attribution === 'console_session') {
    identity = identityFromName('console_session', row.attributed_user_name, row.attributed_user_sid, row.attributed_session_id);
  } else if (row.user_attribution) {
    identity = { basis: 'not_reported' }; // no_console_user / console_locked / unavailable
  }
  const decision = token(row.decision, 16);
  return {
    eventType: known ? `usb.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.received_at,
    identity,
    decision,
    indicators: [
      decision === 'block' ? 'blocked' : decision === 'alert' ? 'alert' : null,
      row.would_block === true ? 'would_block' : null,
      row.essential === true ? 'essential_device' : null,
      indicator('class', row.device_class),
    ],
    // friendly_name / manufacturer / raw serial are not carried; the serial
    // arrives already hashed by the agent.
    metadata: {
      device_class: token(row.device_class, 32), vendor_id: token(row.vendor_id, 8), product_id: token(row.product_id, 8),
      device_serial_hash: str(row.serial_hash, 64), enforcement_status: token(row.enforcement_status, 48),
      attribution_state: token(row.user_attribution, 32),
      source_keys: { device_key: row.device_key, connection_id: row.connection_id },
    },
  };
}

const BT_EVENT_TYPES = new Set(['discovered', 'paired', 'removed', 'connected', 'disconnected', 'metadata_updated', 'policy_applied']);

function mapBluetooth(row) {
  const type = token(row.event_type);
  const known = type && BT_EVENT_TYPES.has(type);
  const decision = token(row.decision, 16);
  return {
    eventType: known ? `bluetooth.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.received_at,
    identity: NO_USER, // a radio device is not tied to a user by the source
    risk: { score: score(row.risk_score), band: band(row.risk_band) },
    decision,
    indicators: [
      row.alert === true ? 'source_alert' : null,
      decision === 'block' ? 'blocked' : null,
      row.would_block === true ? 'would_block' : null,
      ...(Array.isArray(row.categories) ? row.categories.slice(0, 4).map((c) => indicator('category', c)) : []),
    ],
    // name / address suffix are not carried.
    metadata: {
      transport: token(row.transport, 16), identity_status: token(row.identity_status, 16),
      paired: token(row.paired, 8), connected: token(row.connected, 8),
      protected: typeof row.protected === 'boolean' ? row.protected : null,
      enforcement_status: token(row.enforcement_status, 48),
      source_keys: { device_key: row.device_key },
    },
  };
}

const SCREENSHOT_EVENT_TYPES = new Set([
  'shortcut_detected', 'shortcut_blocked', 'application_detected', 'clipboard_image_detected',
  'screenshot_suspected', 'screenshot_detected', 'clipboard_image_cleared', 'enforcement_failed',
]);

function mapScreenshot(row) {
  const type = token(row.event_type, 40);
  const known = type && SCREENSHOT_EVENT_TYPES.has(type);
  const failed = type === 'enforcement_failed' || token(row.enforcement_status, 32) === 'failed';
  return {
    eventType: known ? `screenshot.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.received_at,
    identity: identityFromName('event_user_name', row.user_name, null, row.session_id),
    process: { name: row.process_name || row.foreground_process },
    decision: token(row.decision, 16),
    indicators: [
      row.alert === true ? 'source_alert' : null,
      failed ? 'enforcement_failed' : null,
      ...(Array.isArray(row.signals) ? row.signals.slice(0, 6).map((s) => indicator('signal', s)) : []),
      ...(Array.isArray(row.sensitive_categories) ? row.sensitive_categories.slice(0, 4).map((c) => indicator('sensitive', c)) : []),
    ],
    // app binary name/hash fields describe the screenshot TOOL, not a file the
    // user handled, so they are not carried as file identity.
    metadata: {
      detection_source: token(row.detection_source, 32), detection_status: token(row.detection_status, 32),
      confidence: token(row.confidence, 16), enforcement_action: token(row.enforcement_action, 32),
      enforcement_status: token(row.enforcement_status, 32), shortcut: token(row.shortcut, 32),
      app_key: token(row.app_key, 32),
      source_keys: { screenshot_correlation_id: row.correlation_id },
    },
  };
}

const NETWORK_EVENT_TYPES = new Set([
  'connection_observed', 'connection_state_changed', 'connection_closed', 'udp_endpoint_observed', 'udp_endpoint_closed', 'dns_query',
]);

function mapNetwork(row, ctx) {
  const type = token(row.event_type, 40);
  const known = type && NETWORK_EVENT_TYPES.has(type);
  const local = ipAddress(row.local_ip);
  const remote = ipAddress(row.remote_ip);
  const rawHadAddress = (row.local_ip !== null && row.local_ip !== undefined) || (row.remote_ip !== null && row.remote_ip !== undefined);
  if (rawHadAddress && ((row.local_ip && !local) || (row.remote_ip && !remote))) ctx.flag(QUALITY_FLAGS.SOURCE_VALUE_DROPPED);

  // Orientation: for an inbound connection the remote peer is the source.
  const inbound = token(row.direction, 16) === 'inbound';
  const src = inbound ? { ip: remote, port: row.remote_port } : { ip: local, port: row.local_port };
  const dst = inbound ? { ip: local, port: row.local_port } : { ip: remote, port: row.remote_port };

  // The Windows account of the PROCESS TOKEN (0057): confirmed when resolved.
  let identity = NO_USER;
  if (str(row.process_user_status, 32)) {
    identity = row.process_user_status === 'resolved'
      ? identityFromName('process_token', row.process_user) : { basis: 'not_reported' };
  }
  const detections = Array.isArray(row.detections) ? row.detections : [];
  return {
    eventType: known ? `network.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.observed_at, ingested: row.received_at,
    identity,
    process: { id: row.process_id, name: row.process_name },
    net: {
      srcIp: src.ip, srcPort: int(src.port, 0, 65535), dstIp: dst.ip, dstPort: int(dst.port, 0, 65535),
      // A DNS lookup's domain is the destination of intent; otherwise the
      // domain attributed to the remote address.
      dstHost: hostName(type === 'dns_query' ? row.dns_query_name : row.remote_domain),
    },
    risk: { score: score(row.risk_score), band: band(row.risk_band) },
    decision: token(row.policy_decision, 16),
    indicators: [
      row.alert === true ? 'source_alert' : null,
      ...detections.slice(0, 8).map((d) => indicator('rule', d && d.rule_id)),
    ],
    metadata: {
      protocol: token(row.protocol, 8), direction: token(row.direction, 16), remote_scope: token(row.remote_scope, 16),
      app_protocol: token(row.app_protocol, 24), tls_status: token(row.tls_status, 24),
      telemetry_confidence: token(row.telemetry_confidence, 16), process_status: token(row.process_status, 24),
      remote_domain_basis: token(row.remote_domain_basis, 24), remote_domain_confidence: token(row.remote_domain_confidence, 16),
      flow_status: token(row.flow_status, 24),
      bytes_sent_delta: num(row.bytes_sent_delta), bytes_received_delta: num(row.bytes_received_delta),
      source_keys: { connection_key: row.connection_key },
    },
  };
}

function mapBrowserUpload(row) {
  const decision = token(row.policy_decision, 16);
  const dest = hostName(row.destination_host) || hostName(row.corroborating_domain);
  const destSource = hostName(row.destination_host) ? token(row.destination_source, 32) : (dest ? 'corroborating_domain' : null);
  return {
    eventType: 'browser.upload_selected', sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.synced_at,
    identity: processTokenIdentity(row),
    process: { id: row.browser_process_id, name: row.browser_process_name },
    file: {
      contentHash: sha256Hex(row.sha256), pathHash: hashFilePath(row.selected_file_path),
      extension: fileExtension(row.selected_file_extension), locationType: token(row.file_location, 32),
    },
    net: { dstHost: dest },
    classification: classification(row.classification), // 'unknown' -> null
    risk: { score: score(row.risk_score), band: band(row.risk_band) },
    decision,
    indicators: [
      row.alert === true ? 'source_alert' : null,
      decision === 'block' ? 'blocked' : null,
      num(row.pii_total) > 0 ? 'pii_content' : null,
      row.extension_mismatch === true ? 'extension_mismatch' : null,
      indicator('outcome', row.outcome),
    ],
    // selected_file_name/path, per-finding detail and the page URL are not carried.
    metadata: {
      confidence: token(row.confidence, 16), upload_state: token(row.upload_state, 24), outcome: token(row.outcome, 24),
      mechanism: token(row.mechanism, 32), hash_status: token(row.hash_status, 24),
      content_scan_status: token(row.content_scan_status, 24), file_size_bytes: num(row.file_size),
      file_category: token(row.file_category, 32), browser_family: token(row.browser_family, 24),
      destination_source: destSource, destination_category: token(row.destination_category, 32),
      // The agent's own path hash (algorithm not defined server-side): kept for
      // later phases, NOT comparable with file_path_hash.
      agent_path_hash: str(row.path_hash, 40),
      source_keys: { attempt_id: row.attempt_id },
    },
  };
}

function mapPhishing(row) {
  const email = row.source === 'email';
  return {
    module: email ? 'phishing_email' : 'phishing_url',
    eventType: email ? 'phishing.email_detected' : 'phishing.url_detected',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at,
    ingested: row.received_at ?? null, // column added by migration 0076
    // The .eml drop-folder scan is a device-level observation; a browser
    // detection carries the browser process token's account (0058).
    identity: email ? NO_USER : processTokenIdentity(row),
    process: email ? null : { id: row.browser_process_id, name: row.browser_process_name },
    net: { dstHost: hostName(row.host) },
    risk: { score: score(row.risk_score), band: band(row.risk_band) },
    indicators: [indicator('phishing', row.match_type), indicator('brand', row.matched_brand)],
    // url, e-mail subject, attachment names and the message hash are not carried.
    metadata: {
      match_type: token(row.match_type, 16), blocklist_source: token(row.blocklist_source, 24),
      model_version: token(row.model_version, 32),
      email_sender_domain: email ? hostName(row.email_sender_domain) : null,
      email_url_count: email ? int(row.email_url_count, 0, 1e6) : null,
    },
  };
}

const SESSION_TYPES = new Set([
  'session.logon', 'session.logoff', 'session.lock', 'session.unlock', 'session.disconnect', 'session.reconnect',
  'session.observed', 'session.end_unobserved', 'activity.idle', 'activity.active', 'app.usage',
]);

function mapUserActivity(row) {
  const type = typeof row.event_type === 'string' ? row.event_type.trim().toLowerCase() : '';
  const known = SESSION_TYPES.has(type);
  let identity = { basis: 'not_reported' };
  if (row.user_resolution === 'session_token') {
    identity = identityFromName('session_token', row.user_name, row.user_sid, row.windows_session_id);
  } else if (row.user_resolution === 'session_query') {
    // The OS's own answer for the session, but a name only: no SID to pin it.
    identity = identityFromName('session_query', row.user_name, null, row.windows_session_id);
  }
  return {
    eventType: known ? type : 'other.unknown',
    unknownType: known ? null : token(type, 40) || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.received_at,
    identity,
    process: type === 'app.usage' ? { id: row.process_id, name: row.process_name } : null,
    indicators: [],
    // executable_path is not carried (it can contain a user name).
    metadata: {
      session_kind: token(row.session_kind, 16), source_confidence: token(row.confidence, 16), account_scope: token(row.account_scope, 16),
      foreground_seconds: int(row.foreground_seconds, 0, 1e7), activations: int(row.activations, 0, 1e7),
      idle_seconds: int(row.idle_seconds, 0, 1e7), duration_seconds: int(row.duration_seconds, 0, 1e9),
      end_reason: token(row.end_reason, 32), publisher: str(row.publisher, 128),
      source_keys: { session_key: row.session_key },
    },
  };
}

// Webcam events (migration 0067) -> 'webcam.<...>'. The console user is who
// was signed in at the time, not necessarily who held the phone.
const WEBCAM_EVENT_TYPES = Object.freeze({
  phone_detected: 'phone_detected',
  camera_device_detected: 'camera_device_detected',
  webcam_monitoring_started: 'monitoring_started',
  webcam_monitoring_stopped: 'monitoring_stopped',
  webcam_unavailable: 'unavailable',
  webcam_detection_error: 'detection_error',
});

function mapWebcam(row) {
  const type = token(row.event_type, 40);
  const known = type && Object.hasOwn(WEBCAM_EVENT_TYPES, type);
  return {
    eventType: known ? `webcam.${WEBCAM_EVENT_TYPES[type]}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.received_at,
    identity: row.user_attribution === 'console_session'
      ? identityFromName('console_session', row.user_name, row.user_sid, row.windows_session_id)
      : { basis: 'not_reported' },
    indicators: [
      // The database links an incident only when the policy raises them.
      row.incident_id ? 'source_alert' : null,
      // Set only where the screen blackout is installed; absent otherwise.
      row.screen_blackout === true ? 'blocked' : null,
      indicator('detected', row.detection_class),
    ],
    metadata: {
      detection_class: token(row.detection_class, 16), model_confidence: num(row.confidence),
      model_name: str(row.model_name, 64), model_version: str(row.model_version, 64),
      recurrence_count: int(row.recurrence_count, 1, 1000000), webcam_device_id: str(row.webcam_device_id, 16),
      status_reason: token(row.status_reason, 40), mode: token(row.mode, 16),
      screen_blackout: typeof row.screen_blackout === 'boolean' ? row.screen_blackout : null,
    },
  };
}

const EMAIL_DECISIONS = Object.freeze({ quarantined: 'block', blocked: 'block', alerted: 'alert', released: 'allow' });

function mapEmailDlp(row) {
  const type = token(row.decision, 16);
  const known = type && Object.hasOwn(EMAIL_DECISIONS, type);
  const decision = known ? EMAIL_DECISIONS[type] : null;
  const untrusted = Array.isArray(row.untrusted_domains) ? row.untrusted_domains : [];
  return {
    eventType: known ? `email.${type}` : 'other.unknown',
    unknownType: known ? null : type || '(missing)',
    sourceEventId: uuidOrNull(row.event_id),
    occurred: row.occurred_at, ingested: row.received_at,
    // Gmail checks carry the browser user's account (0090); mail from the
    // pickup folder is known only to the device.
    identity: processTokenIdentity(row),
    // One destination only when there is exactly one; otherwise just the count.
    net: { dstHost: untrusted.length === 1 ? hostName(untrusted[0]) : null },
    decision,
    indicators: [
      row.incident_id ? 'source_alert' : null,
      decision === 'block' ? 'blocked' : null,
      ...(Array.isArray(row.detection_types) ? row.detection_types : []).map((t) => indicator('pii', t)),
    ],
    // Addresses, subject, masked samples, the message hash and the quarantine
    // file name are not carried.
    metadata: {
      channel: token(row.channel, 16), sender_domain: hostName(row.sender_domain),
      recipient_count: int(row.recipient_count, 0, 1000), untrusted_domain_count: untrusted.length,
      finding_count: int(row.finding_count, 0, 100000), attachment_count: int(row.attachment_count, 0, 50),
    },
  };
}

const MAPPERS = Object.freeze({
  file_events: mapFileEvent,
  file_classifications: mapFileClassification,
  pii_scan_events: mapPiiScan,
  clipboard_events: mapClipboard,
  screen_text_events: mapScreenText,
  print_events: mapPrint,
  usb_device_events: mapUsb,
  bluetooth_device_events: mapBluetooth,
  browser_upload_events: mapBrowserUpload,
  phishing_url_events: mapPhishing,
  screenshot_events: mapScreenshot,
  network_events: mapNetwork,
  user_activity_events: mapUserActivity,
  webcam_events: mapWebcam,
  email_dlp_events: mapEmailDlp,
});

// -- assembler ---------------------------------------------------------------

function resolveIdentity(identity, flags) {
  const basis = ATTRIBUTION_BASES[identity.basis] ? identity.basis : 'not_reported';
  const claimed = ATTRIBUTION_BASES[basis].attribution;
  const none = (b) => ({ userId: null, userSid: null, sessionId: null, basis: b });

  if (claimed === 'device_level') return none('none');
  if (claimed === 'unresolved') {
    flags.add(QUALITY_FLAGS.USER_UNRESOLVED);
    return none(basis);
  }

  const sid = normalizeSid(identity.userSid);
  const user = normalizeUserId(identity.userName);
  if (sid.service || user.flags.includes(QUALITY_FLAGS.SERVICE_ACCOUNT)) {
    // SYSTEM / a service: the machine, not a person, whatever else it says.
    flags.add(QUALITY_FLAGS.USER_UNRESOLVED);
    flags.add(QUALITY_FLAGS.SERVICE_ACCOUNT);
    return none('service_account');
  }
  if (!user.userId) {
    flags.add(QUALITY_FLAGS.USER_UNRESOLVED);
    return none('invalid_identity');
  }
  if (claimed === 'inferred') flags.add(QUALITY_FLAGS.IDENTITY_INFERRED);
  return { userId: user.userId, userSid: sid.sid, sessionId: int(identity.sessionId, 0, 65535), basis };
}

// ctx: { now?: Date }  (injectable for tests)
function normalizeSourceRow(sourceTable, row, ctx = {}) {
  const now = ctx.now || new Date();
  const fail = (reason, sourceRowId = null) => ({ ok: false, reason, sourceTable: sourceTable || null, sourceRowId });

  if (typeof sourceTable !== 'string' || !Object.hasOwn(SOURCE_TABLES, sourceTable)) return fail('unknown_source');
  if (!row || typeof row !== 'object' || Array.isArray(row)) return fail('row_not_object');
  const sourceRowId = uuidOrNull(row.id === undefined || row.id === null ? null : String(row.id));
  if (!sourceRowId) return fail('missing_source_row_id');
  const device = normalizeDeviceId(row.endpoint_id);
  if (!device.deviceId) return fail('missing_endpoint_id', sourceRowId);

  const flags = new Set();
  let mapped;
  try {
    mapped = MAPPERS[sourceTable](row, { flag: (f) => flags.add(f) });
  } catch (err) {
    // A mapper bug must not take the batch down or lose the row silently.
    return fail(`mapper_error:${token(err && err.name, 24) || 'error'}`, sourceRowId);
  }

  // Time. The event clock is the source's own; the receipt time is the
  // fallback. Neither is invented.
  const time = resolveOccurredAt(mapped.occurred, mapped.ingested, now);
  time.flags.forEach((f) => flags.add(f));
  if (!time.occurredAt) return fail('no_usable_timestamp', sourceRowId);

  const ingest = parseInstant(mapped.ingested);
  const usableIngest = ingest && ingest.getTime() >= MIN_PLAUSIBLE_TIME_MS && ingest.getTime() <= now.getTime() + MAX_FUTURE_SKEW_MS
    ? ingest.toISOString() : null;
  if (!usableIngest) flags.add(QUALITY_FLAGS.INGESTION_TIME_UNKNOWN);

  const id = resolveIdentity(mapped.identity || NO_USER, flags);
  const attrib = ATTRIBUTION_BASES[id.basis];

  if (mapped.unknownType !== undefined && mapped.unknownType !== null) flags.add(QUALITY_FLAGS.UNKNOWN_EVENT_TYPE);

  const file = mapped.file || {};
  const netw = mapped.net || {};
  const proc = mapped.process || {};
  const risk = mapped.risk || {};
  const metadata = { ...(mapped.metadata || {}) };
  if (mapped.unknownType) metadata.source_event_type = mapped.unknownType;
  if (time.originalOccurredAt) metadata.original_event_timestamp = time.originalOccurredAt;

  return {
    ok: true,
    event: {
      event_id: canonicalEventId(sourceTable, sourceRowId),
      schema_version: SCHEMA_VERSION,
      normalizer_version: NORMALIZER_VERSION,
      source_module: mapped.module || SOURCE_TABLES[sourceTable],
      source_table: sourceTable,
      source_row_id: sourceRowId,
      source_event_id: mapped.sourceEventId || null,
      event_type: mapped.eventType,
      event_timestamp: time.occurredAt,
      ingestion_timestamp: usableIngest,
      endpoint_id: device.deviceId,
      user_id: id.userId,
      user_sid: id.userSid,
      windows_session_id: id.sessionId,
      user_attribution: attrib.attribution,
      attribution_basis: id.basis,
      attribution_confidence: attrib.confidence,
      process_id: int(proc.id, 0, 2147483647),
      process_name: processBaseName(proc.name),
      file_content_hash: file.contentHash || null,
      file_path_hash: file.pathHash || null,
      file_extension: file.extension || null,
      file_location_type: file.locationType || null,
      source_address: netw.srcIp || null,
      source_port: netw.srcPort === undefined ? null : netw.srcPort,
      destination_address: netw.dstIp || null,
      destination_port: netw.dstPort === undefined ? null : netw.dstPort,
      destination_host: netw.dstHost || null,
      classification: mapped.classification || null,
      source_risk_score: risk.score === undefined ? null : risk.score,
      source_risk_band: risk.band || null,
      source_decision: mapped.decision || null,
      risk_indicators: clean(mapped.indicators),
      severity: null, // Phase 4
      severity_basis: null,
      correlation_id: null, // Phase 5
      quality_flags: [...flags].sort(),
      metadata: cleanMetadata(metadata),
    },
  };
}

// Normalizes a batch; returns { events, rejected: [{ sourceTable, sourceRowId, reason }] }.
function normalizeBatch(sourceTable, rows, ctx = {}) {
  const events = [];
  const rejected = [];
  for (const row of Array.isArray(rows) ? rows : []) {
    const r = normalizeSourceRow(sourceTable, row, ctx);
    if (r.ok) events.push(r.event);
    else rejected.push({ sourceTable: r.sourceTable, sourceRowId: r.sourceRowId, reason: r.reason });
  }
  return { events, rejected };
}

module.exports = { normalizeSourceRow, normalizeBatch, MAPPERS };
