// Central Security Event Processing Engine, Phase 1: shared vocabulary.
//
// Every list here mirrors a CHECK constraint on canonical_security_events
// (migration 0075; webcam was added by 0085, email_dlp by 0090); test/centralSchema.test.js fails if the two
// drift apart, so validation, the normalizers and the database cannot
// disagree about what is acceptable.

const SCHEMA_VERSION = 1;
const NORMALIZER_VERSION = 1;

// source table -> canonical source_module. null = decided per row
// (phishing_url_events carries both browser URL and e-mail detections).
const SOURCE_TABLES = Object.freeze({
  file_events: 'file_activity',
  file_classifications: 'file_classification',
  pii_scan_events: 'pii_discovery',
  clipboard_events: 'clipboard',
  screen_text_events: 'screen_text',
  print_events: 'print',
  usb_device_events: 'usb',
  bluetooth_device_events: 'bluetooth',
  browser_upload_events: 'browser_upload',
  phishing_url_events: null,
  screenshot_events: 'screenshot',
  network_events: 'network',
  user_activity_events: 'user_activity',
  webcam_events: 'webcam',
  email_dlp_events: 'email_dlp',
});

const SOURCE_MODULES = Object.freeze([
  'file_activity', 'file_classification', 'pii_discovery', 'clipboard', 'screen_text',
  'print', 'usb', 'bluetooth', 'browser_upload', 'phishing_url', 'phishing_email',
  'screenshot', 'network', 'user_activity', 'webcam', 'email_dlp',
]);

// Which modules a source table may produce (mirrors canonical_events_table_module).
const MODULES_FOR_TABLE = Object.freeze({
  file_events: ['file_activity'],
  file_classifications: ['file_classification'],
  pii_scan_events: ['pii_discovery'],
  clipboard_events: ['clipboard'],
  screen_text_events: ['screen_text'],
  print_events: ['print'],
  usb_device_events: ['usb'],
  bluetooth_device_events: ['bluetooth'],
  browser_upload_events: ['browser_upload'],
  phishing_url_events: ['phishing_url', 'phishing_email'],
  screenshot_events: ['screenshot'],
  network_events: ['network'],
  user_activity_events: ['user_activity'],
  webcam_events: ['webcam'],
  email_dlp_events: ['email_dlp'],
});

const ATTRIBUTIONS = Object.freeze(['confirmed', 'inferred', 'device_level', 'unresolved']);

// basis -> { attribution, confidence }. The confidence is the initial,
// deliberately conservative model (documented in CENTRAL_SECURITY_EVENT_SCHEMA.md):
//   high   - the OS named the account from a token the user cannot forge
//   medium - the OS or the source's own helper named it, but without the
//            token/SID that would make it certain
//   low    - console user at the time; "attribution, not proof of who acted"
const ATTRIBUTION_BASES = Object.freeze({
  session_token: { attribution: 'confirmed', confidence: 'high' },
  process_token: { attribution: 'confirmed', confidence: 'high' },
  session_query: { attribution: 'confirmed', confidence: 'medium' },
  console_session: { attribution: 'inferred', confidence: 'medium' },
  event_user_name: { attribution: 'inferred', confidence: 'medium' },
  console_user_at_event_time: { attribution: 'inferred', confidence: 'low' },
  none: { attribution: 'device_level', confidence: 'none' },
  not_reported: { attribution: 'unresolved', confidence: 'none' },
  service_account: { attribution: 'unresolved', confidence: 'none' },
  invalid_identity: { attribution: 'unresolved', confidence: 'none' },
});

const CLASSIFICATIONS = Object.freeze(['public', 'internal', 'confidential', 'restricted']);
const SEVERITIES = Object.freeze(['informational', 'low', 'medium', 'high', 'critical']);
const RISK_BANDS = Object.freeze(['low', 'medium', 'high', 'critical']);

// Quality flags (a row records every judgement made about it; nothing is
// corrected silently). The first group is shared with the UEBA normalizer.
const QUALITY_FLAGS = Object.freeze({
  USER_UNRESOLVED: 'user_unresolved',
  SERVICE_ACCOUNT: 'service_account',
  DEVICE_UNKNOWN: 'device_unknown',
  TIMESTAMP_MISSING: 'timestamp_missing',
  TIMESTAMP_FUTURE: 'timestamp_future',
  TIMESTAMP_IMPLAUSIBLE: 'timestamp_implausible',
  UNKNOWN_EVENT_TYPE: 'unknown_event_type',
  IDENTITY_INFERRED: 'identity_inferred',
  // Phase 1 additions.
  INGESTION_TIME_UNKNOWN: 'ingestion_time_unknown',
  SOURCE_VALUE_DROPPED: 'source_value_dropped',
});

// Metadata keys that must never appear (mirrors the CHECK in 0075).
const FORBIDDEN_METADATA_KEYS = Object.freeze([
  'file_path', 'file_name', 'old_path', 'source_path', 'selected_file_path', 'selected_file_name',
  'url', 'masked_value', 'document_name', 'email_subject', 'subject', 'window_title', 'title',
  'password', 'secret', 'token', 'serial', 'serial_number', 'address', 'content', 'text',
]);

// Every column an event object may carry, in table order. Anything else is
// rejected by validateCanonicalEvent.
const EVENT_FIELDS = Object.freeze([
  'event_id', 'schema_version', 'normalizer_version',
  'source_module', 'source_table', 'source_row_id', 'source_event_id',
  'event_type', 'event_timestamp', 'ingestion_timestamp', 'endpoint_id',
  'user_id', 'user_sid', 'windows_session_id', 'user_attribution', 'attribution_basis', 'attribution_confidence',
  'process_id', 'process_name',
  'file_content_hash', 'file_path_hash', 'file_extension', 'file_location_type',
  'source_address', 'source_port', 'destination_address', 'destination_port', 'destination_host',
  'classification', 'source_risk_score', 'source_risk_band', 'source_decision', 'risk_indicators',
  'severity', 'severity_basis', 'correlation_id', 'quality_flags', 'metadata',
]);

const MAX_METADATA_BYTES = 4096;
const MAX_INDICATORS = 16;
const MAX_FLAGS = 16;
const MAX_BATCH = 500; // below the SQL function's 1000 cap

// Namespace for the deterministic event ids (UUIDv5). Never change it:
// every canonical event id derives from it.
const EVENT_ID_NAMESPACE = '5d0f0c52-7a1e-4c6b-9a73-0e6a5d1c2b84';

module.exports = {
  SCHEMA_VERSION, NORMALIZER_VERSION, SOURCE_TABLES, SOURCE_MODULES, MODULES_FOR_TABLE,
  ATTRIBUTIONS, ATTRIBUTION_BASES, CLASSIFICATIONS, SEVERITIES, RISK_BANDS, QUALITY_FLAGS,
  FORBIDDEN_METADATA_KEYS, EVENT_FIELDS, MAX_METADATA_BYTES, MAX_INDICATORS, MAX_FLAGS, MAX_BATCH,
  EVENT_ID_NAMESPACE,
};
