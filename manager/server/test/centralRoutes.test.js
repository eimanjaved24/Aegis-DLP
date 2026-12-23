// Central engine, Phase 2: a POST to each live agent route, on the real
// migrated schema, ends as a canonical event. SYNTHETIC test data: this is
// not validation against a real Windows agent or hosted Supabase.
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');

process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test-key';

const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabase } = require('../src/lib/supabaseClient');
const { router } = require('../src/routes/agents');
const { SOURCE_TABLES } = require('../src/lib/central/constants');
const { syncAll } = require('../src/lib/central/sync');

const AT = new Date(Date.now() - 60000).toISOString();
const id = () => crypto.randomUUID();
const hex = (c, n) => c.repeat(n);
const quiet = { warn() {}, error() {}, log() {} };

const usbDevice = {
  vendor_id: '0781', product_id: '5581', revision: '0100', serial_status: 'device_reported', serial_hash: hex('a', 32),
  serial_suffix: '…7493', device_class: 'mass_storage', classes: ['mass_storage'], interfaces: [], is_composite: false, is_hub: false,
  parent_device_key: `dev-${hex('f', 24)}`, friendly_name: 'USB Mass Storage Device', manufacturer: 'Generic', service: 'USBSTOR',
  setup_class: 'USB', storage_driver: 'usbstor', is_system_disk: false, essential: false, essential_reasons: [], problem_code: 0,
  metadata_source: 'windows_device_record', descriptor_access: 'not_attempted', metadata_status: 'complete', metadata_errors: [],
};
const btDevice = {
  identity_status: 'address', address_suffix: '…:E4:F5', transport: 'classic', name: 'Phone', vendor_id: '004c',
  vendor_id_source: 'bluetooth_sig', product_id: '7111', manufacturer: 'Vendor', class_of_device: '5a020c', categories: ['phone'],
  capabilities: [{ category: 'phone', evidence: 'class_of_device' }], service_uuids: [], paired: 'yes', connected: 'no',
  protected: false, first_seen_at: AT, last_seen_at: AT, last_changed_at: AT, metadata_sources: ['bluetooth_api'],
  metadata_status: 'complete', metadata_errors: [],
};

// route path -> [source table, request body]
const CASES = {
  '/file-events': ['file_events', { events: [{ event_type: 'create', file_path: 'E:\\plan.docx', file_name: 'plan.docx', extension: 'docx', location_type: 'desktop', occurred_at: AT, user_name: 'CORP\\alice' }] }],
  '/file-classifications': ['file_classifications', { classifications: [{ file_path: 'C:\\x\\a.txt', file_name: 'a.txt', extension: 'txt', location_type: 'desktop', classification: 'public', finding_count: 0, max_risk_score: null, scan_trigger: 'on_change', classified_at: AT }] }],
  '/pii-scan-events': ['pii_scan_events', { events: [{ detection_type: 'card_number', masked_value: '4111********1111', confidence: 0.9, risk_score: 80, file_path: 'C:\\x\\c.txt', file_name: 'c.txt', extension: 'txt', location_type: 'desktop', occurred_at: AT }] }],
  '/print-events': ['print_events', { events: [{ outcome: 'blocked', document_name: 'old.docx', printer_name: 'Office Laser', user_name: 'bob', page_count: 1, occurred_at: AT }] }],
  '/usb-events': ['usb_device_events', { events: [{ event_id: id(), event_type: 'connected', device_key: `dev-${hex('1', 24)}`, connection_id: id(), occurred_at: AT, device: usbDevice, decision: 'allow', decision_reason: 'default_allow', matched_rule: null, would_block: false, policy_source: 'monitor_usb_devices', policy_hash: 'h1', policy_id: null, enforcement_status: 'not_requested', enforcement_detail: null, enforcement_scope: 'none', mount_prevention: 'none', charging_status: 'not_affected' }] }],
  '/bluetooth-events': ['bluetooth_device_events', { events: [{ event_id: id(), event_type: 'paired', device_key: `bt-${hex('2', 24)}`, occurred_at: AT, reconciled: false, seen_before: false, device: btDevice, previous_state: null, decision: 'allow', decision_reason: 'default_allow', matched_rule: null, would_block: false, policy_source: 'monitor_bluetooth_devices', policy_hash: 'h1', policy_id: null, enforcement_stage: 'none', remediation_action: 'none', enforcement_status: 'not_requested', enforcement_detail: null, risk_score: 0, risk_band: 'low', risk_factors: [], alert: false }] }],
  '/screenshot-events': ['screenshot_events', { events: [{ event_id: id(), event_type: 'screenshot_detected', occurred_at: AT, session_id: 2, user_name: 'CORP\\alice', detection_source: 'correlation', detection_status: 'confirmed', confidence: 'high', correlation_id: id(), signals: ['clipboard_image'], correlation_window_seconds: 5, shortcut: 'print_screen', input_injected: null, foreground_process: null, app_key: null, app_name: null, app_match_basis: null, process_name: null, original_filename: null, product_name: null, company_name: null, file_version: null, sha256: null, signature_status: null, signer: null, already_running: null, image_format: 'dib', image_width: 100, image_height: 100, image_bits_per_pixel: 32, clipboard_owner_process: 'unknown', sensitive_status: 'not_requested', sensitive_categories: null, sensitive_confidence: null, sensitive_source: null, policy_id: id(), policy_type: 'monitor_screenshots', policy_hash: hex('c', 64), decision: 'alert', decision_reason: 'screenshot_activity', enforcement_mode: 'alert', enforcement_action: 'none', enforcement_status: 'not_requested', failure_reason: null, alert: true }] }],
  '/network-events': ['network_events', { events: [{ event_id: id(), schema_version: 1, event_type: 'connection_observed', source_type: 'connection_table', observed_at: AT, connection_key: `nc-${hex('3', 24)}`, protocol: 'tcp', address_family: 'ipv4', local_ip: '10.0.0.5', local_port: 50000, local_scope: 'private', remote_ip: '93.184.216.34', remote_port: 443, remote_scope: 'public', tcp_state: 'established', direction: 'outbound', first_seen_at: AT, last_seen_at: AT, observation_count: 1, sources: ['connection_table'], process_id: 4242, process_name: 'chrome.exe', process_start_time: AT, process_status: 'resolved', telemetry_confidence: 'high', policy_decision: 'allow', detections: [], risk_score: 0, risk_band: 'low', risk_factors: [], alert: false }] }],
  '/user-activity-events': ['user_activity_events', { events: [{ event_id: id(), schema_version: 1, event_type: 'session.logon', occurred_at: AT, session_key: id(), windows_session_id: 2, user_resolution: 'session_token', user_sid: 'S-1-5-21-1111111111-2222222222-3333333333-1001', user_name: 'CORP\\alice', account_scope: 'domain', session_kind: 'console', source: 'scm', confidence: 'confirmed' }] }],
  '/browser-upload-events': ['browser_upload_events', { events: [{ browser_process_name: 'chrome.exe', browser_process_id: 100, confidence: 'medium', notes: 'synthetic', occurred_at: AT, selected_file_name: 'a.xlsx', selected_file_path: 'C:\\x\\a.xlsx', selected_file_extension: 'xlsx' }] }],
  '/phishing-url-events': ['phishing_url_events', { events: [{ url: 'https://evil.example/login', host: 'evil.example', browser_process_name: 'msedge.exe', browser_process_id: 4242, match_type: 'blocklist', blocklist_source: 'urlhaus', notes: 'synthetic', occurred_at: AT }] }],
  '/clipboard-events': ['clipboard_events', { events: [{ event_type: 'copy', content_kind: 'text', finding_kind: 'pii', detection_type: 'card_number', masked_value: '4111********1111', confidence: 0.9, risk_score: 80, occurred_at: AT }] }],
  '/webcam-events': ['webcam_events', { events: [{ event_id: id(), schema_version: 1, event_type: 'phone_detected', occurred_at: AT, windows_session_id: 2, user_name: 'CORP\\alice', user_sid: null, user_attribution: 'console_session', webcam_device_id: 'camera-0', detection_class: 'phone', confidence: 0.61, model_name: 'webcam-detector-pretrained', model_version: 'pretrained-6ac2849833dc', supported_classes: null, detection_source: 'webcam_model', status_reason: null, recurrence_count: 1, first_seen_at: AT, last_seen_at: AT, mode: 'log_only' }] }],
  '/email-dlp-events': ['email_dlp_events', { events: [{ event_id: id(), occurred_at: AT, decision: 'blocked', decision_reason: 'untrusted_recipient', recipient_count: 1, recipient_domains: ['mail.test'], untrusted_domains: ['mail.test'], findings: [{ type: 'card_number', count: 1 }], attachment_count: 0, message_hash: hex('e', 64), channel: 'gmail_web', user_attribution: 'process_token', user_name: 'CORP\\alice', windows_session_id: 2 }] }],
  '/screen-text-events': ['screen_text_events', { events: [{ finding_kind: 'pii', detection_type: 'card_number', masked_value: '4111********1111', confidence: 0.9, risk_score: 80, occurred_at: AT }] }],
};

let db;
let endpointId;
let server;
let base;
let restore;
let client;

before(async () => {
  ({ db } = await createMigratedDb());
  endpointId = await createEndpoint(db);
  restore = routeFileEventsToDb(supabase, db, () => endpointId, Object.keys(SOURCE_TABLES));
  client = makeRpcClient(db);
  const app = express();
  app.use(express.json());
  app.use(router);
  server = app.listen(0);
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  restore();
  server.close();
  await db.close();
});

const count = async (table) => Number((await db.query(
  'select count(*) n from public.canonical_security_events where source_table = $1', [table])).rows[0].n);

describe('live route -> source table -> central engine', () => {
  test('every source table has a route case', () => {
    assert.deepEqual(Object.values(CASES).map((c) => c[0]).sort(), Object.keys(SOURCE_TABLES).sort());
  });

  for (const [route, [table, body]] of Object.entries(CASES)) {
    test(`POST ${route} reaches the pipeline once`, async () => {
      const res = await fetch(base + route, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' },
        body: JSON.stringify(body),
      });
      assert.equal(res.status, 200, await res.clone().text());
      await syncAll({ client, logger: quiet });
      const ledger = (await db.query('select reason from public.canonical_event_rejections where source_table = $1', [table])).rows;
      assert.deepEqual(ledger, []);
      assert.equal(await count(table), 1);
      await syncAll({ client, logger: quiet, sweep: true });
      assert.equal(await count(table), 1);
    });
  }

  test('reconciliation shows nothing missing', async () => {
    const rows = (await db.query('select * from public.canonical_sync_status()')).rows;
    assert.equal(rows.length, 15);
    for (const r of rows) {
      assert.equal(Number(r.missing), 0, r.source_table);
      assert.equal(Number(r.canonical), 1, r.source_table);
    }
  });
});
