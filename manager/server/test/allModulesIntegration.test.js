// Every module together: one enrolled endpoint, the real routes, the real
// migrated schema (PGlite) and one user. Each module has its own detailed
// tests; this one checks the joints between them:
//
//   enrol -> admin creates every policy type -> agent fetches and acks them
//   -> every module's events are ingested (and re-sent) -> incidents + alerts
//   -> UEBA sync -> unified event risk -> console list routes
//
// Synthetic data only; nothing touches a real database.
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createMigratedDb } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { syncAll } = require('../src/lib/ueba/sync');
const { SOURCES } = require('../src/lib/ueba/constants');

const uuid = () => crypto.randomUUID();
const NOW = new Date();
const AT = new Date(NOW.getTime() - 60_000).toISOString();
const USER = 'CORP\\alice';
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
const SESSION = 2;

const POLICIES = {
  block_usb_storage: {}, block_file_copy: { extensions: ['docx'] }, block_printing: {},
  pii_discovery: { discovery_config: { location_types: ['documents'], detectors: ['card_number'], trigger: 'on_change' } },
  detect_phishing_url: {}, monitor_clipboard: {}, block_sensitive_clipboard: {}, detect_screen_text: {},
  monitor_printing: {}, block_sensitive_printing: {}, monitor_usb_devices: {}, block_usb_devices: {},
  monitor_bluetooth_devices: {}, block_bluetooth_devices: {}, monitor_browser_uploads: {}, monitor_network: {},
  monitor_screenshots: {}, block_screenshots: {}, monitor_user_activity: {}, monitor_webcam: {}, email_dlp: {},
};

// One event per module, in the shape the agent sends. `policy` is the policy
// type that produced it; `incident` is the incident source it must raise
// (null: the module records but does not raise incidents by itself).
const MODULES = [
  { name: 'file', path: 'file-events', table: 'file_events', incident: null, risk: 'file', event: () => ({
    event_type: 'create', file_path: 'E:\\plan.docx', file_name: 'plan.docx', extension: 'docx', location_type: 'usb',
    occurred_at: AT, user_name: USER, file_size_bytes: 10 }) },
  { name: 'print', path: 'print-events', table: 'print_events', policy: 'block_sensitive_printing', incident: 'printing', risk: 'print', event: () => ({
    outcome: 'blocked', document_name: 'Customer form.docx', printer_name: 'Office Laser', user_name: USER, page_count: 2, occurred_at: AT,
    event_id: uuid(), job_key: 'office laser|7|1', job_id: 7, lifecycle: 'gone', decision: 'block', decision_reason: 'sensitive_content',
    would_block: false, policy_source: 'block_sensitive_printing', policy_hash: 'h1', enforcement_result: 'succeeded',
    enforcement_detail: 'paused on arrival, then deleted', possible_leakage: false, hold_result: 'deleted',
    destination_type: 'local_physical', destination_confidence: 'high', destination_evidence: 'local device port (USB001)',
    printer_meta: { printer_id: 'office laser', server_name: null, share_name: null, port_name: 'USB001', port_monitor: 'USB Monitor',
      driver_name: 'PCL 6', datatype: 'RAW', is_network: false, is_shared: false, is_local: true, starts_after_last_page: false,
      metadata_status: 'complete', metadata_error: null },
    document_meta: { size_bytes: 4096, total_pages: 2, pages_printed: null, copies: 1, datatype: 'NT EMF 1.008', spool_format: 'xps',
      source_path_status: 'not_provided_by_spooler', title_available: true },
    user_context: { user_name: USER, submitting_machine: 'WS-042', session_id: SESSION, session_attribution: 'matched_single_session',
      application: null, application_attribution: 'unavailable: the print spooler does not report the submitting process' },
    inspection_status: 'inspected', inspection_detail: null,
    findings: [{ detector: 'card_number', category: 'financial', confidence: 0.95, masked_value: '**** **** **** 0366', count: 1, reason: 'Luhn-valid card number' }],
    verdict: 'sensitive', confidence: 0.95, risk_score: 54, risk_band: 'high',
    risk_reasons: [{ code: 'content:card_number', points: 54, description: 'payment card number found' }], submitted_at: AT, observed_at: AT }) },
  { name: 'usb', path: 'usb-events', table: 'usb_device_events', policy: 'block_usb_devices', incident: 'usb', risk: 'usb', event: () => ({
    event_id: uuid(), event_type: 'connected', device_key: 'dev-0123456789abcdef01234567', connection_id: uuid(), occurred_at: AT,
    device: { vendor_id: '0781', product_id: '5581', revision: '0100', serial_status: 'not_reported', serial_hash: null, serial_suffix: null,
      device_class: 'mass_storage', classes: ['mass_storage'],
      interfaces: [{ number: null, class: 'mass_storage', class_code: '08', subclass_code: '06', protocol_code: '50', service: 'USBSTOR', essential: false }],
      is_composite: false, is_hub: false, parent_device_key: null, friendly_name: 'USB Mass Storage Device', manufacturer: 'x', service: 'USBSTOR',
      setup_class: 'USB', storage_driver: 'usbstor', is_system_disk: false, essential: false, essential_reasons: [], problem_code: 0,
      metadata_source: 'windows_device_record', descriptor_access: 'not_attempted', metadata_status: 'complete', metadata_errors: [] },
    decision: 'block', decision_reason: 'blocked_class', matched_rule: 'class:mass_storage', would_block: false, policy_source: 'block_usb_devices',
    policy_hash: 'h1', enforcement_status: 'disabled_confirmed', enforcement_detail: 'device node', enforcement_scope: 'device',
    mount_prevention: 'disabled_after_arrival_volume_may_have_mounted_briefly', charging_status: 'data_disabled_port_power_unchanged_charging_not_guaranteed' }) },
  { name: 'bluetooth', path: 'bluetooth-events', table: 'bluetooth_device_events', policy: 'block_bluetooth_devices', incident: 'bluetooth', risk: 'bluetooth', event: () => ({
    event_id: uuid(), event_type: 'paired', device_key: 'bt-0123456789abcdef01234567', occurred_at: AT, reconciled: false, seen_before: false,
    device: { identity_status: 'address', address_suffix: '…:E4:F5', transport: 'classic', name: 'Phone', vendor_id: '004c', vendor_id_source: 'bluetooth_sig',
      product_id: '7111', manufacturer: 'Bluetooth SIG vendor 004c', class_of_device: '5a020c', categories: ['file_transfer', 'network', 'phone'],
      capabilities: [{ category: 'phone', evidence: 'class_of_device' }], service_uuids: ['00001105-0000-1000-8000-00805f9b34fb'],
      paired: 'yes', connected: 'no', protected: false, first_seen_at: AT, last_seen_at: AT, last_changed_at: AT,
      metadata_sources: ['bluetooth_api'], metadata_status: 'complete', metadata_errors: [] },
    previous_state: null, decision: 'block', decision_reason: 'blocked_device_rule', matched_rule: 'bt-0123456789abcdef01234567', would_block: false,
    policy_source: 'block_bluetooth_devices', policy_hash: 'h1', enforcement_stage: 'post_pairing_remediation', remediation_action: 'disable_device',
    enforcement_status: 'remediated_confirmed', enforcement_detail: 'device node disabled', risk_score: 75, risk_band: 'critical',
    risk_factors: [{ code: 'rule:blocked_device', points: 60, description: 'a' }, { code: 'capability:file_transfer', points: 10, description: 'b' },
      { code: 'capability:network_or_serial', points: 5, description: 'c' }], alert: true }) },
  { name: 'browser upload', path: 'browser-upload-events', table: 'browser_upload_events', policy: 'monitor_browser_uploads', incident: 'browser_upload', risk: 'browser_upload', event: () => ({
    browser_process_name: 'msedge', browser_process_id: 4242, selected_file_path: null, selected_file_name: 'payroll.csv', selected_file_extension: 'csv',
    confidence: 'high', notes: 'A file was selected in a browser file-picker dialog.', occurred_at: AT, corroborating_domain: 'drive.google.com',
    event_id: uuid(), schema_version: 2, browser_family: 'edge', evidence: ['observed_file_selection', 'browser_page_observed', 'destination_inferred'],
    upload_status: 'unknown', destination_host: 'drive.google.com', destination_source: 'address_bar', destination_confidence: 'medium',
    destination_category: 'known_upload_service', path_hash: `p-${'b'.repeat(32)}`, file_location: 'user_profile', file_size: 101, file_modified_at: AT,
    detected_format: 'csv', file_category: 'text', file_category_source: 'content', extension_mismatch: false, monitored_extension: true, is_link: false,
    metadata_status: 'complete', hash_algorithm: 'sha256', sha256: 'a'.repeat(64), hash_status: 'completed', hash_skip_reason: null,
    content_scan_status: 'completed', content_scan_detail: null, content_source: 'text', scan_attempts: 1, scanned_at: AT, classification: 'confidential',
    classification_basis: 'content', classification_evidence: ['extension:csv', 'format:csv', 'pii:email:2', 'scan:completed'], pii_scan_status: 'completed',
    pii_findings: [{ type: 'email', count: 2, max_confidence: 0.85 }], pii_total: 2, policy_source: 'monitor_browser_uploads', policy_version: AT,
    policy_hash: 'h1', configured_action: 'block', policy_decision: 'block', decision_reason: 'sensitive_content', matched_rule: 'classification:confidential',
    effective_action: 'warn', enforcement_status: 'block_not_supported', evaluated_at: AT, risk_score: 35, risk_band: 'medium',
    risk_factors: [{ code: 'content:confidential', points: 25, description: 'a' }, { code: 'destination:upload_service', points: 10, description: 'b' }],
    alert: true }) },
  { name: 'PII discovery', path: 'pii-scan-events', table: 'pii_scan_events', policy: 'pii_discovery', incident: 'pii_discovery', risk: 'pii', event: () => ({
    detection_type: 'card_number', masked_value: '**** **** **** 0366', confidence: 0.95, risk_score: 95, has_checksum: true, checksum_valid: true,
    file_path: 'C:\\Users\\alice\\Documents\\record.txt', file_name: 'record.txt', extension: 'txt', location_type: 'documents', occurred_at: AT,
    content_source: 'text', scan_trigger: 'on_change', event_id: uuid() }) },
  { name: 'phishing URL', path: 'phishing-url-events', table: 'phishing_url_events', policy: 'detect_phishing_url', incident: 'phishing_url', risk: 'phishing', event: () => ({
    url: 'https://paypa1-login.example/signin', host: 'paypa1-login.example', browser_process_name: 'msedge', browser_process_id: 4242,
    match_type: 'blocklist', blocklist_source: 'phishtank', matched_brand: null, notes: 'listed', occurred_at: AT, confidence: 0.99, risk_score: 83,
    risk_band: 'critical', ml_score: 0.97, model_version: 'm', feature_version: 'lexical-v1', evidence: [{ code: 'threat_feed:phishtank', weight: 0.99 }],
    event_id: uuid() }) },
  { name: 'phishing email', path: 'phishing-url-events', table: 'phishing_url_events', policy: 'detect_phishing_url', incident: 'phishing_email', risk: 'phishing', event: () => ({
    source: 'email', url: 'http://198.51.100.23/login', host: '198.51.100.23', match_type: 'email_model', blocklist_source: null, matched_brand: 'paypal',
    notes: 'Email looks like phishing.', occurred_at: AT, confidence: 0.99, risk_score: 95, risk_band: 'critical', ml_score: 0.98, model_version: 'm',
    feature_version: 'email-v1', evidence: [{ code: 'email_model', weight: 0.88 }], event_id: uuid(), email_sender_domain: 'paypa1-support.example',
    email_subject: 'URGENT', email_message_hash: 'c'.repeat(64), email_model_score: 0.99, email_model_version: 'email-lr-test', email_url_count: 1,
    email_attachments: [] }) },
  { name: 'clipboard', path: 'clipboard-events', table: 'clipboard_events', policy: 'block_sensitive_clipboard', incident: 'clipboard', risk: 'clipboard', event: () => ({
    event_id: uuid(), event_type: 'paste_blocked', content_kind: 'text', finding_kind: 'clipboard', detection_type: null, rule_name: null, masked_value: null,
    confidence: 0.95, risk_score: 49, has_checksum: false, checksum_valid: false, host: null, match_type: null, blocklist_source: null, matched_brand: null,
    file_name: null, destination_process: 'slack.exe', destination_label: 'Slack', windows_session_id: SESSION, user_name: USER, occurred_at: AT,
    text_type: 'card', sensitivity: 'restricted', primary_detector: 'card_number',
    findings: [{ detector: 'card_number', category: 'financial', confidence: 0.95, masked_value: '**** **** **** 0366', reason: 'Luhn-valid card number' }],
    risk_band: 'medium', risk_reasons: [{ code: 'content:card_number', points: 49 }], decision: 'blocked', decision_reason: 'blocked_app',
    destination_category: 'messaging', paste_method: 'keyboard', policy_hash: 'h1',
    content_meta: { size_chars: 24, truncated: false, text_source: 'unicode', extraction_status: 'ok', format_count: 3, has_html: false, has_rtf: false,
      file_count: 0, file_extensions: null, file_names: null, image_format: null, image_width: null, image_height: null, image_bytes: null } }) },
  { name: 'screen text', path: 'screen-text-events', table: 'screen_text_events', policy: 'detect_screen_text', incident: 'screen_text', event: () => ({
    finding_kind: 'pii', detection_type: 'card_number', masked_value: '**** **** **** 0366', confidence: 0.95, risk_score: 90, has_checksum: true,
    checksum_valid: true, windows_session_id: SESSION, user_name: USER, occurred_at: AT }) },
  { name: 'screenshot', path: 'screenshot-events', table: 'screenshot_events', policy: 'monitor_screenshots', incident: 'screenshot', risk: 'screenshot', event: () => ({
    event_id: uuid(), event_type: 'screenshot_detected', occurred_at: AT, session_id: SESSION, user_name: USER, detection_source: 'correlation',
    detection_status: 'confirmed', confidence: 'high', correlation_id: uuid(), signals: ['clipboard_image', 'shortcut:print_screen'],
    correlation_window_seconds: 5, shortcut: 'print_screen', image_format: 'dib', image_width: 1920, image_height: 1080, image_bits_per_pixel: 32,
    clipboard_owner_process: 'unknown', sensitive_status: 'not_requested', policy_type: 'monitor_screenshots', policy_hash: 'a'.repeat(64),
    decision: 'alert', decision_reason: 'screenshot_activity', enforcement_mode: 'alert', enforcement_action: 'none',
    enforcement_status: 'not_requested', failure_reason: null, alert: true }) },
  { name: 'webcam', path: 'webcam-events', table: 'webcam_events', policy: 'monitor_webcam', incident: 'webcam', risk: 'webcam', event: () => ({
    event_id: uuid(), schema_version: 1, event_type: 'phone_detected', occurred_at: AT, windows_session_id: SESSION, user_name: USER, user_sid: SID,
    user_attribution: 'console_session', webcam_device_id: 'camera-0', detection_class: 'phone', confidence: 0.61, model_name: 'webcam-detector-pretrained',
    model_version: 'pretrained-6ac2849833dc', supported_classes: null, detection_source: 'webcam_model', status_reason: null, recurrence_count: 1,
    first_seen_at: AT, last_seen_at: AT, mode: 'log_only' }) },
  // Not risk-scored (yet): it raises incidents only.
  { name: 'email dlp', path: 'email-dlp-events', table: 'email_dlp_events', policy: 'email_dlp', incident: 'email_dlp', risk: null, event: () => ({
    event_id: uuid(), occurred_at: AT, decision: 'quarantined', decision_reason: 'untrusted_recipient', sender_domain: 'corp.example',
    recipient_count: 1, recipient_domains: ['mail.test'], untrusted_domains: ['mail.test'], findings: [{ type: 'card_number', count: 1, sample: '****1111' }],
    attachment_count: 0, message_hash: 'b'.repeat(64), quarantine_id: 'q-1.eml', sender_notified: false }) },
  { name: 'network', path: 'network-events', table: 'network_events', policy: 'monitor_network', incident: 'network', risk: 'network', event: () => ({
    event_id: uuid(), schema_version: 1, event_type: 'connection_observed', source_type: 'connection_table', observed_at: AT,
    connection_key: `nc-${'a1'.repeat(12)}`, protocol: 'tcp', address_family: 'ipv4', local_ip: '10.0.0.5', local_port: 50000, local_scope: 'private',
    remote_ip: '203.0.113.9', remote_port: 4444, remote_scope: 'public', tcp_state: 'established', direction: 'outbound', first_seen_at: AT,
    last_seen_at: AT, observation_count: 1, sources: ['connection_table'], process_id: 4242, process_name: 'chrome.exe', process_start_time: AT,
    process_status: 'resolved', telemetry_confidence: 'high', policy_decision: 'alert', alert: true, risk_score: 80, risk_band: 'critical',
    detections: [{ rule_id: 'NET-BLOCKED-IP', severity: 'high', reason: 'blocked', evidence: '203.0.113.9 in 203.0.113.0/24' },
      { rule_id: 'NET-SUSPICIOUS-PORT', severity: 'medium', reason: 'port', evidence: '203.0.113.9:4444' }],
    risk_factors: [{ code: 'rule:blocked_ip', points: 50, description: 'a' }, { code: 'port:suspicious', points: 20, description: 'b' },
      { code: 'correlation:multiple', points: 10, description: 'c' }] }) },
  { name: 'user activity', path: 'user-activity-events', table: 'user_activity_events', incident: null, event: () => ({
    event_id: uuid(), schema_version: 1, event_type: 'session.logon', occurred_at: AT, session_key: uuid(), windows_session_id: SESSION, user_sid: SID,
    user_name: USER, user_resolution: 'session_token', account_scope: 'domain', session_kind: 'console', source: 'scm', confidence: 'confirmed' }) },
];
const NO_POLICY_FIELD = new Set(['file', 'user activity']);

describe('all modules together', () => {
  let db; let server; let base; let token; let endpointId; let admin;
  const policyIds = {};
  const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
  const q = async (sql, p) => (await db.query(sql, p)).rows;
  const call = async (method, path, body, bearer) => {
    const res = await fetch(`${base}${path}`, { method, signal: AbortSignal.timeout(15000), headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };

  before(async () => {
    ({ db } = await createMigratedDb());
    const userId = (await q("insert into auth.users (email) values ('admin@example.test') returning id"))[0].id;
    await q(`insert into public.profiles (id, email, role) values ($1, 'admin@example.test', 'super_admin')
             on conflict (id) do update set role = 'super_admin'`, [userId]);
    admin = jwt.sign({ sub: userId, aal: 'aal2' }, 'test');
    const client = postgrestOverDb(db);
    supabase.from = client.from;
    supabase.rpc = makeRpcClient(db).rpc;
    supabase.auth.getUser = async () => ({ data: { user: { id: userId, email: 'admin@example.test' } }, error: null });

    const app = express();
    app.use(express.json({ limit: '2mb' }));
    app.use('/api/agents', agents.router || agents);
    for (const r of ['policies', 'incidents', 'alerts', 'uebaRisk', 'fileEvents', 'printEvents', 'usbDevices', 'bluetoothDevices',
      'browserUploadEvents', 'piiScanEvents', 'screenshotEvents', 'webcamEvents', 'networkMonitoring', 'enforcement']) {
      const m = require(`../src/routes/${r}`); // eslint-disable-line global-require
      app.use('/api', m.router || m);
    }
    server = app.listen(0);
    base = `http://127.0.0.1:${server.address().port}`;
  });
  after(async () => {
    supabase.from = original.from; supabase.rpc = original.rpc; supabase.auth.getUser = original.getUser;
    server?.closeAllConnections();
    server?.close();
    await db?.close();
  });

  test('an endpoint enrols and sends a heartbeat', async () => {
    await q("insert into public.enrollment_codes (code) values ('TEST-CODE')");
    const r = await call('POST', '/api/agents/register', { hostname: 'WS-042', os_version: 'Windows 10', agent_version: '1.0.0', device_guid: uuid(), enrollment_code: 'TEST-CODE' });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    token = r.body.token; endpointId = r.body.endpoint_id;
    assert.ok(token && endpointId);
    assert.equal((await call('POST', '/api/agents/heartbeat', { hostname: 'WS-042', logged_in_user: USER }, token)).status, 200);
  });

  test('every policy type can be created, reaches the agent together and is acknowledged', async () => {
    // The database's own list: a new policy type must be added to this test.
    const [{ def }] = await q("select pg_get_constraintdef(oid) as def from pg_constraint where conname = 'policies_type_check'");
    assert.deepEqual(Object.keys(POLICIES).sort(), [...def.matchAll(/'([a-z_]+)'/g)].map((x) => x[1]).sort());
    for (const [type, extra] of Object.entries(POLICIES)) {
      const r = await call('POST', '/api/policies', { name: type, type, enabled: true, target_type: 'all', target_id: null, ...extra }, admin);
      assert.equal(r.status, 201, `${type}: ${JSON.stringify(r.body)}`);
      policyIds[type] = r.body.id;
    }
    const p = await call('GET', '/api/agents/policy', undefined, token);
    assert.equal(p.status, 200);
    assert.deepEqual(p.body.policies.map((x) => x.type).sort(), Object.keys(POLICIES).sort());
    for (const x of p.body.policies) assert.ok(x.version === 1 && /^[0-9a-f]{64}$/.test(x.content_hash), x.type);
    const ack = await call('POST', '/api/agents/policy/ack', { policy_ids: p.body.policies.map((x) => x.id), resolved_hash: p.body.resolved_hash }, token);
    assert.equal(ack.status, 200, JSON.stringify(ack.body));
    assert.equal(ack.body.acknowledged, Object.keys(POLICIES).length);
  });

  for (const m of MODULES) {
    test(`${m.name}: ingested once, incident raised and linked to its policy`, async () => {
      const event = m.event();
      if (m.policy && !NO_POLICY_FIELD.has(m.name)) event.policy_id = policyIds[m.policy];
      const count = async () => (await q(`select count(*)::int as n from public.${m.table} where endpoint_id = $1`, [endpointId]))[0].n;
      const incidents = async () => q('select id, policy_id from public.incidents where endpoint_id = $1 and source = $2', [endpointId, m.incident]);
      const before_ = await count(); const incBefore = (await incidents()).length;
      const r = await call('POST', `/api/agents/${m.path}`, { events: [event] }, token);
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.equal(await count(), before_ + 1);
      if (event.event_id) { // a re-sent batch changes nothing
        assert.equal((await call('POST', `/api/agents/${m.path}`, { events: [event] }, token)).status, 200);
        assert.equal(await count(), before_ + 1, 're-sent batch must not duplicate');
      }
      if (m.incident) {
        const inc = await incidents();
        assert.equal(inc.length, incBefore + 1, `one ${m.incident} incident`);
        assert.ok(inc.some((i) => i.policy_id === policyIds[m.policy]), 'incident names the policy');
        const alerts = await q('select a.id from public.alerts a join public.incidents i on i.id = a.incident_id where i.source = $1', [m.incident]);
        assert.ok(alerts.length >= 1, 'incident raised an alert');
      }
    });
  }

  test('the enforcement engine reports on the same endpoint', async () => {
    const r = await call('POST', '/api/agents/enforcement-results', { results: [{ result_id: uuid(), request_id: uuid(), origin: 'local_policy', source_module: 'usb',
      action: 'disable_device', target_type: 'usb_device_node', target_id: 'USB\\X', status: 'succeeded', attempted: true, verified: true,
      result_code: 'disabled_confirmed', explanation: 'disabled', policy_id: policyIds.block_usb_devices, requested_at: AT, completed_at: AT, duration_ms: 5 }] }, token);
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(r.body.inserted, 1);
  });

  test('UEBA sync reads every module source without rejecting a row', async () => {
    await syncAll({ client: makeRpcClient(db), now: NOW });
    const rows = await q('select source, count(*)::int as n from public.ueba_events group by source');
    assert.deepEqual(rows.map((r) => r.source).sort(), [...SOURCES].sort());
    const state = await q('select * from public.ueba_sync_state');
    for (const s of state) assert.equal(Number(s.rejected_total ?? s.rejected ?? 0), 0, JSON.stringify(s));
  });

  test('one person: events that name their user resolve to the same UEBA identity', async () => {
    const rows = await q(`select distinct source, user_id from public.ueba_events
      where source in ('file_events', 'print_events', 'clipboard_events', 'screen_text_events', 'user_activity_events')`);
    assert.equal(rows.length, 5);
    assert.deepEqual([...new Set(rows.map((r) => r.user_id))], ['corp\\alice']);
  });

  test('unified event risk holds one score per scored module, and the ranking reads them', async () => {
    const rows = await q('select source, score, jsonb_typeof(factors) as f from public.event_risk_scores where endpoint_id = $1', [endpointId]);
    assert.deepEqual(rows.map((r) => r.source).sort(), MODULES.filter((m) => m.risk).map((m) => m.risk).sort());
    assert.ok(rows.every((r) => r.f === 'array'));
    const devices = await call('GET', '/api/ueba/risk/ranking?kind=devices', undefined, admin);
    assert.equal(devices.status, 200, JSON.stringify(devices.body));
    assert.deepEqual(devices.body.items.map((i) => [i.id, i.events]), [[endpointId, rows.length]]);
    const users = await call('GET', '/api/ueba/risk/ranking?kind=users', undefined, admin);
    assert.deepEqual(users.body.items.map((i) => i.id), ['corp\\alice']);
    const e = await call('POST', '/api/ueba/risk/escalations/evaluate', {}, admin);
    assert.equal(e.status, 200, JSON.stringify(e.body));
    const d = await call('GET', `/api/ueba/risk/devices/${endpointId}`, undefined, admin);
    assert.equal(d.status, 200, JSON.stringify(d.body));
  });

  test('the console can list every module', async () => {
    const bad = [];
    for (const p of ['policies', 'incidents', 'alerts', 'file-events', 'print-events', 'usb-devices', 'usb-device-events', 'bluetooth-devices',
      'bluetooth-device-events', 'browser-upload-events', 'pii-scan-events', 'screenshot-events', 'webcam-events', 'network-events', 'network-connections', 'enforcement/results']) {
      const r = await call('GET', `/api/${p}`, undefined, admin);
      const rows = Array.isArray(r.body) ? r.body : Object.values(r.body).find(Array.isArray);
      if (r.status !== 200 || !rows?.length) bad.push(`${p}: ${r.status} ${JSON.stringify(r.body).slice(0, 160)}`);
    }
    assert.deepEqual(bad, []);
  });
});
