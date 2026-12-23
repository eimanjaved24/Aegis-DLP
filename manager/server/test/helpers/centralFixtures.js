// Real source rows for the central-engine tests: one or more rows in each of
// the 15 source tables of the migrated PGlite schema, built the way the
// manager builds them (lib toXRow builders where the table is constraint-heavy)
// so the REAL check constraints apply. SYNTHETIC test data only.
//
// The set tells one story on one device, for one user (the "exfiltration"
// scenario the assignment names): a USB stick is connected, a sensitive file is
// accessed and copied to it, uploaded through a browser, and a related outbound
// connection is seen. Phase 1 only stores and normalizes these; correlating
// them is Phase 5.
//
// Not a *.test.js file, so the test glob doesn't run it on its own.

const crypto = require('node:crypto');
const { toUsbRow, serialHash } = require('../../src/lib/usbSecurity');
const { toBluetoothRow, deviceKeyForAddress } = require('../../src/lib/bluetoothSecurity');
const { toScreenshotRow } = require('../../src/lib/screenshotSecurity');
const { toWebcamRow } = require('../../src/lib/webcamSecurity');
const { toEmailDlpRow } = require('../../src/lib/emailDlp');
const { toNetworkRow } = require('../../src/lib/networkMonitoring');
const { toBrowserUploadRow } = require('../../src/lib/browserUploadSecurity');
const { processAttributionColumns, usbAttributionColumns } = require('../../src/lib/userActivity');
const { seed } = require('./uebaDb');

const T0 = '2026-12-01T09:00:00.000Z';
const at = (sec) => new Date(Date.parse(T0) + sec * 1000).toISOString();
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
const USER = 'ACME\\Alice';
const SHA = 'c'.repeat(64);
const SECRET_PATH = 'C:\\Users\\alice\\Desktop\\Q4-merger-plan.docx';

// Strings that must never reach the canonical store.
const SENSITIVE_MARKERS = [
  'Q4-merger-plan', 'merger', 'Payroll', 'secret-plan', 'HP LaserJet', '4111********1111', 'cards.txt', 'evil.example/login',
  'token=abc', '4C530001230101117493',
];

const uuid = () => crypto.randomUUID();

async function insertRow(db, table, row) {
  const cols = Object.keys(row);
  const res = await db.query(
    `insert into public.${table} (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')}) returning id`,
    cols.map((c) => row[c]),
  );
  return res.rows[0].id;
}

function usbEvent(o = {}) {
  return {
    event_id: uuid(), event_type: 'connected', device_key: 'dev-0123456789abcdef01234567', connection_id: uuid(), occurred_at: at(0),
    device: {
      vendor_id: '0781', product_id: '5581', revision: '0100', serial_status: 'device_reported',
      serial_hash: serialHash('0781', '5581', '4C530001230101117493'), serial_suffix: '…7493', device_class: 'mass_storage',
      classes: ['mass_storage'],
      interfaces: [{ number: null, class: 'mass_storage', class_code: '08', subclass_code: '06', protocol_code: '50', service: 'USBSTOR', essential: false }],
      is_composite: false, is_hub: false, parent_device_key: 'dev-fedcba9876543210fedcba98', friendly_name: 'USB Mass Storage Device',
      manufacturer: 'Compatible USB storage device', service: 'USBSTOR', setup_class: 'USB', storage_driver: 'usbstor',
      is_system_disk: false, essential: false, essential_reasons: [], problem_code: 0, metadata_source: 'windows_device_record',
      descriptor_access: 'not_attempted', metadata_status: 'complete', metadata_errors: [],
    },
    decision: 'allow', decision_reason: 'default_allow', matched_rule: null, would_block: false, policy_source: 'monitor_usb_devices',
    policy_hash: 'hash-1', policy_id: null, enforcement_status: 'not_requested', enforcement_detail: null, enforcement_scope: 'none',
    mount_prevention: 'none', charging_status: 'not_affected', ...o,
  };
}

function btEvent(o = {}) {
  return {
    event_id: uuid(), event_type: 'paired', device_key: deviceKeyForAddress('D0B1C2D3E4F5'), occurred_at: at(5), reconciled: false, seen_before: false,
    device: {
      identity_status: 'address', address_suffix: '…:E4:F5', transport: 'classic', name: 'Phone', vendor_id: '004c',
      vendor_id_source: 'bluetooth_sig', product_id: '7111', manufacturer: 'Bluetooth SIG vendor 004c', class_of_device: '5a020c',
      categories: ['file_transfer', 'network', 'phone'],
      capabilities: [{ category: 'phone', evidence: 'class_of_device' }, { category: 'file_transfer', evidence: 'service:1105' }],
      service_uuids: ['00001105-0000-1000-8000-00805f9b34fb'], paired: 'yes', connected: 'no', protected: false,
      first_seen_at: at(5), last_seen_at: at(5), last_changed_at: at(5), metadata_sources: ['bluetooth_api', 'device_tree'],
      metadata_status: 'complete', metadata_errors: [],
    },
    previous_state: null, decision: 'allow', decision_reason: 'default_allow', matched_rule: null, would_block: false,
    policy_source: 'monitor_bluetooth_devices', policy_hash: 'h1', policy_id: null, enforcement_stage: 'none', remediation_action: 'none',
    enforcement_status: 'not_requested', enforcement_detail: null, risk_score: 15, risk_band: 'low',
    risk_factors: [{ code: 'capability:file_transfer', points: 10, description: 'x' }, { code: 'capability:network_or_serial', points: 5, description: 'y' }],
    alert: false, ...o,
  };
}

function ssEvent(o = {}) {
  return {
    event_id: uuid(), event_type: 'screenshot_detected', occurred_at: at(200), session_id: 2, user_name: USER,
    detection_source: 'correlation', detection_status: 'confirmed', confidence: 'high', correlation_id: uuid(),
    signals: ['clipboard_image', 'shortcut:print_screen'], correlation_window_seconds: 5,
    shortcut: 'print_screen', input_injected: null, foreground_process: null,
    app_key: null, app_name: null, app_match_basis: null, process_name: null, original_filename: null, product_name: null,
    company_name: null, file_version: null, sha256: null, signature_status: null, signer: null, already_running: null,
    image_format: 'dib', image_width: 1920, image_height: 1080, image_bits_per_pixel: 32, clipboard_owner_process: 'unknown',
    sensitive_status: 'not_requested', sensitive_categories: null, sensitive_confidence: null, sensitive_source: null,
    policy_id: uuid(), policy_type: 'monitor_screenshots', policy_hash: 'a'.repeat(64), decision: 'alert', decision_reason: 'screenshot_activity',
    enforcement_mode: 'alert', enforcement_action: 'none', enforcement_status: 'not_requested', failure_reason: null, alert: true, ...o,
  };
}

function webcamEvent(o = {}) {
  return {
    event_id: uuid(), schema_version: 1, event_type: 'phone_detected', occurred_at: at(210), windows_session_id: 2, user_name: USER, user_sid: SID,
    user_attribution: 'console_session', webcam_device_id: 'camera-0', detection_class: 'phone', confidence: 0.61,
    model_name: 'webcam-detector-pretrained', model_version: 'pretrained-6ac2849833dc', supported_classes: null, detection_source: 'webcam_model',
    status_reason: null, recurrence_count: 1, first_seen_at: at(210), last_seen_at: at(210), mode: 'log_only', ...o,
  };
}

// What the agent sends for a Gmail message it stopped before sending.
function emailEvent(o = {}) {
  return {
    event_id: uuid(), occurred_at: at(220), decision: 'blocked', decision_reason: 'untrusted_recipient', sender_domain: null,
    recipient_count: 1, recipient_domains: ['mail.test'], untrusted_domains: ['mail.test'],
    findings: [{ type: 'card_number', count: 1, sample: '4111********1111' }], attachment_count: 0, message_hash: SHA,
    quarantine_id: null, sender_notified: false, policy_id: null, channel: 'gmail_web',
    user_attribution: 'process_token', user_name: USER, user_sid: SID, windows_session_id: 2, ...o,
  };
}
const emailRow = (endpointId, o) => {
  const r = toEmailDlpRow(endpointId, emailEvent(o));
  return { ...r, findings: JSON.stringify(r.findings) };
};

function netEvent(o = {}) {
  return {
    event_id: uuid(), schema_version: 2, event_type: 'connection_observed', source_type: 'connection_table', observed_at: at(180),
    connection_key: `nc-${'a1'.repeat(12)}`, protocol: 'tcp', address_family: 'ipv4', local_ip: '10.0.0.5', local_port: 50000, local_scope: 'private',
    remote_ip: '203.0.113.9', remote_port: 443, remote_scope: 'public', tcp_state: 'established', direction: 'outbound',
    first_seen_at: at(180), last_seen_at: at(180), observation_count: 1, sources: ['connection_table'], process_id: 4242, process_name: 'chrome.exe',
    process_start_time: at(-3600), process_status: 'resolved', telemetry_confidence: 'high',
    policy_decision: 'alert', detections: [{ rule_id: 'NET-BLOCKED-IP', severity: 'high', reason: 'blocked', evidence: '203.0.113.9' }],
    risk_score: 50, risk_band: 'high', risk_factors: [{ code: 'rule:blocked_ip', points: 50, description: 'destination on the blocked IP list' }],
    alert: true, process_user: USER, process_user_status: 'resolved', ...o,
  };
}

function browserEvent(o = {}) {
  return {
    browser_process_name: 'msedge', browser_process_id: 4242, selected_file_path: null, selected_file_name: 'Q4-merger-plan.docx',
    selected_file_extension: 'docx', confidence: 'high', notes: 'A file was selected in a browser file-picker dialog.',
    occurred_at: at(150), corroborating_domain: 'files.example.com',
    event_id: uuid(), schema_version: 2, browser_family: 'edge',
    evidence: ['observed_file_selection', 'browser_page_observed', 'destination_inferred'], upload_status: 'unknown',
    destination_host: 'files.example.com', destination_source: 'address_bar', destination_confidence: 'medium',
    destination_category: 'known_upload_service', path_hash: `p-${'b'.repeat(32)}`, file_location: 'removable', file_size: 101,
    file_modified_at: at(100), detected_format: 'docx', file_category: 'text', file_category_source: 'content',
    extension_mismatch: false, monitored_extension: true, is_link: false, metadata_status: 'complete', hash_algorithm: 'sha256',
    sha256: SHA, hash_status: 'completed', hash_skip_reason: null, content_scan_status: 'completed', content_scan_detail: null,
    content_source: 'text', scan_attempts: 1, scanned_at: at(151), classification: 'confidential',
    classification_basis: 'content', classification_evidence: ['extension:docx', 'pii:email:2', 'scan:completed'],
    pii_scan_status: 'completed', pii_findings: [{ type: 'email', count: 2, max_confidence: 0.85 }], pii_total: 2,
    policy_source: 'monitor_browser_uploads', policy_id: null, policy_version: '2026-12-01T00:00:00Z', policy_hash: 'h1',
    configured_action: 'block', policy_decision: 'block', decision_reason: 'sensitive_content', matched_rule: 'classification:confidential',
    effective_action: 'warn', enforcement_status: 'block_not_supported', evaluated_at: at(151), risk_score: 35, risk_band: 'medium',
    risk_factors: [
      { code: 'content:confidential', points: 25, description: 'personal or sensitive data found in the file' },
      { code: 'destination:upload_service', points: 10, description: 'the page is a known file-sharing / upload service' },
    ],
    alert: true, ...o,
  };
}

// Inserts the whole scenario for one endpoint. Returns { ids: {table: [ids]}, rows: {table: [rows]} },
// the rows read back exactly as stored (select *), i.e. what Phase 2's sync will hand the normalizers.
async function seedScenario(db, endpointId) {
  const ids = {};
  const add = (t, id) => { (ids[t] = ids[t] || []).push(id); return id; };

  // Rows the existing UEBA helper already knows how to build: print, pii, phishing, clipboard, screen text,
  // legacy browser upload, file create. (Their sentinel text is listed in SENSITIVE_MARKERS.)
  const s = await seed(db, endpointId, { user: USER, at: at(300) });
  add('file_events', s.file); add('print_events', s.print); add('pii_scan_events', s.pii);
  add('phishing_url_events', s.phishing); add('clipboard_events', s.clipboard); add('screen_text_events', s.screen);
  add('browser_upload_events', s.browser);

  // 1. USB stick connected (physical, console session -> inferred user)
  const usbRow = (payload) => ({ ...toUsbRow(endpointId, payload), ...usbAttributionColumns(payload) });
  add('usb_device_events', await insertRow(db, 'usb_device_events', usbRow(usbEvent({
    user_attribution: 'console_session', attributed_user_name: USER, attributed_user_sid: SID, attributed_session_id: 2 }))));
  // Removal while nobody was at the console: the source tried and found no user -> unresolved.
  add('usb_device_events', await insertRow(db, 'usb_device_events', usbRow(usbEvent({
    event_type: 'removed', occurred_at: at(400), user_attribution: 'no_console_user' }))));

  // 2. Sensitive file classified, accessed, and copied onto the USB volume
  add('file_classifications', await insertRow(db, 'file_classifications', {
    endpoint_id: endpointId, file_path: SECRET_PATH, file_name: 'Q4-merger-plan.docx', extension: 'docx', location_type: 'desktop',
    classification: 'restricted', finding_count: 3, max_risk_score: 80, scan_trigger: 'on_change', classified_at: at(20) }));
  add('file_events', await insertRow(db, 'file_events', {
    endpoint_id: endpointId, event_type: 'modify', file_path: SECRET_PATH, file_name: 'Q4-merger-plan.docx', extension: 'docx',
    location_type: 'desktop', occurred_at: at(30), user_name: USER, file_hash: SHA }));
  add('file_events', await insertRow(db, 'file_events', {
    endpoint_id: endpointId, event_type: 'create', file_path: 'E:\\Q4-merger-plan.docx', file_name: 'Q4-merger-plan.docx', extension: 'docx',
    location_type: 'usb', occurred_at: at(60), user_name: USER, file_hash: SHA }));

  // 3. Browser upload of the same bytes, 4. related outbound connection by the same process
  add('browser_upload_events', await insertRow(db, 'browser_upload_events', {
    ...toBrowserUploadRow(endpointId, browserEvent()),
    ...processAttributionColumns({ user_attribution: 'process_token', user_name: USER, user_sid: SID, windows_session_id: 2 }),
  }));
  add('network_events', await insertRow(db, 'network_events', toNetworkRow(endpointId, JSON.parse(JSON.stringify(netEvent())))));
  add('network_events', await insertRow(db, 'network_events', toNetworkRow(endpointId, JSON.parse(JSON.stringify({
    event_id: uuid(), schema_version: 2, event_type: 'dns_query', source_type: 'etw_dns_client', observed_at: at(170), process_id: 4242,
    process_name: 'msedge.exe', process_status: 'resolved', dns_query_name: 'files.example.com', dns_query_type: 'A', dns_status: 0,
    dns_response_addresses: ['203.0.113.9'], telemetry_confidence: 'medium', policy_decision: 'allow', detections: [], risk_score: 0,
    risk_band: 'low', risk_factors: [], alert: false, process_user: null, process_user_status: 'access_denied' })))));

  // Other device-level / session sources
  add('bluetooth_device_events', await insertRow(db, 'bluetooth_device_events', toBluetoothRow(endpointId, btEvent())));
  add('screenshot_events', await insertRow(db, 'screenshot_events', toScreenshotRow(endpointId, ssEvent())));
  add('webcam_events', await insertRow(db, 'webcam_events', toWebcamRow(endpointId, webcamEvent())));
  add('email_dlp_events', await insertRow(db, 'email_dlp_events', emailRow(endpointId)));
  add('user_activity_events', await insertRow(db, 'user_activity_events', {
    endpoint_id: endpointId, event_id: uuid(), schema_version: 1, event_type: 'session.logon', occurred_at: at(-600), session_key: uuid(),
    windows_session_id: 2, user_sid: SID, user_name: USER, user_resolution: 'session_token', account_scope: 'domain', session_kind: 'console',
    source: 'scm', confidence: 'confirmed' }));
  add('user_activity_events', await insertRow(db, 'user_activity_events', {
    endpoint_id: endpointId, event_id: uuid(), schema_version: 1, event_type: 'app.usage', occurred_at: at(500), session_key: uuid(),
    windows_session_id: 2, user_sid: SID, user_name: USER, user_resolution: 'session_token', account_scope: 'domain', session_kind: 'console',
    source: 'helper', confidence: 'confirmed', process_name: 'excel.exe', foreground_seconds: 120, activations: 3,
    started_at: at(380), ended_at: at(500) }));

  // Read every row back as the sync will see it.
  const rows = {};
  for (const [table, list] of Object.entries(ids)) {
    rows[table] = (await db.query(`select * from public.${table} where id = any($1::uuid[]) order by occurred_at nulls last, id`.replace('occurred_at', table === 'file_classifications' ? 'classified_at' : table === 'network_events' ? 'observed_at' : 'id'), [list])).rows;
  }
  return { ids, rows, SHA, SID, USER, SECRET_PATH };
}

module.exports = { seedScenario, insertRow, SENSITIVE_MARKERS, SHA, SID, USER, SECRET_PATH, at, T0, usbEvent, btEvent, ssEvent, webcamEvent, emailEvent, emailRow, netEvent, browserEvent };
