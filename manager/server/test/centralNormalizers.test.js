// Central Security Event Processing Engine, Phase 1: normalizer unit tests.
// Pure (no database, no Supabase). The rows are SYNTHETIC test data shaped
// like the stored source rows; test/centralIngest.test.js feeds the same code
// rows read back from the real migrated schema.

const { describe, test } = require('node:test');
const assert = require('node:assert/strict');

const central = require('../src/lib/central');

const { normalizeSourceRow, normalizeBatch, validateCanonicalEvent, SOURCE_TABLES, MAPPERS } = central;
const NOW = new Date('2026-12-14T12:00:00.000Z');
const EP = '22222222-2222-4222-8222-222222222222';
const ID = (n) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const SHA = 'ab'.repeat(32);
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
const T = '2026-12-01T09:00:00.000Z';
const T2 = '2026-12-01T09:00:03.000Z';

function norm(table, row) {
  const r = normalizeSourceRow(table, { id: ID(1), endpoint_id: EP, ...row }, { now: NOW });
  assert.equal(r.ok, true, `expected ok, got ${JSON.stringify(r)}`);
  const v = validateCanonicalEvent(r.event, { now: NOW });
  assert.equal(v.ok, true, `normalizer output must validate: ${JSON.stringify(v)}`);
  return r.event;
}

describe('ids and hashing', () => {
  test('uuidV5 matches the RFC 4122 reference vector', () => {
    assert.equal(central.uuidV5('www.example.com', '6ba7b810-9dad-11d1-80b4-00c04fd430c8'), '2ed6657d-e927-568b-95e1-2665a8aea6a2');
  });

  test('a canonical event id is a pure function of the source row', () => {
    const a = central.canonicalEventId('file_events', ID(1));
    assert.equal(a, central.canonicalEventId('file_events', ID(1).toUpperCase()));
    assert.notEqual(a, central.canonicalEventId('print_events', ID(1)));
    assert.notEqual(a, central.canonicalEventId('file_events', ID(2)));
    assert.match(a, /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  test('the same file hashes the same whichever way a source writes its path', () => {
    const h = central.hashFilePath('C:\\Users\\Alice\\Desktop\\Plan.docx');
    assert.match(h, /^fp1-[0-9a-f]{32}$/);
    for (const variant of ['c:/users/alice/desktop/plan.docx', 'C:\\\\Users\\\\Alice\\\\Desktop\\\\Plan.DOCX', ' C:\\Users\\Alice\\Desktop\\Plan.docx\\ ']) {
      assert.equal(central.hashFilePath(variant), h, variant);
    }
    assert.notEqual(central.hashFilePath('C:\\Users\\Alice\\Desktop\\Other.docx'), h);
    assert.equal(central.hashFilePath('\\\\srv\\share\\a.txt'), central.hashFilePath('//srv/share/a.txt'));
    assert.notEqual(central.hashFilePath('\\\\srv\\share\\a.txt'), central.hashFilePath('\\srv\\share\\a.txt'));
    assert.equal(central.hashFilePath(''), null);
    assert.equal(central.hashFilePath(null), null);
    assert.equal(central.hashFilePath(42), null);
  });

  test('hosts, addresses and hashes are cleaned or dropped, never guessed', () => {
    assert.equal(central.hostName('Files.Example.COM.'), 'files.example.com');
    assert.equal(central.hostName('not a host'), null);
    assert.equal(central.ipAddress('10.0.0.5/32'), '10.0.0.5');
    assert.equal(central.ipAddress('2001:DB8::1/128'), '2001:db8::1');
    assert.equal(central.ipAddress('10.0.0.5/24'), null);
    assert.equal(central.ipAddress('999.1.1.1'), null);
    assert.equal(central.sha256Hex('AB'.repeat(32)), SHA);
    assert.equal(central.sha256Hex('abc'), null);
    assert.equal(central.processBaseName('C:\\Program Files\\Google\\Chrome\\chrome.exe'), 'chrome.exe');
    assert.equal(central.processBaseName('\\\\'), null);
  });
});

// One representative row per source table. `expect` is the part of the
// canonical event that table is responsible for.
const CASES = [
  {
    table: 'file_events',
    row: { event_type: 'copy', file_path: 'E:\\Q4.docx', file_name: 'Q4.docx', extension: '.DOCX', location_type: 'usb', occurred_at: T, synced_at: T2,
      user_name: 'ACME\\Alice', file_hash: SHA.toUpperCase(), file_size_bytes: 1234, source_path: 'C:\\Users\\a\\Q4.docx' },
    expect: { source_module: 'file_activity', event_type: 'file.copy', user_attribution: 'inferred', attribution_basis: 'console_user_at_event_time',
      attribution_confidence: 'low', user_id: 'acme\\alice', file_content_hash: SHA, file_extension: 'docx', file_location_type: 'usb', source_event_id: null },
    check: (e) => { assert.equal(e.file_path_hash, central.hashFilePath('E:\\Q4.docx')); assert.equal(e.metadata.source_path_hash, central.hashFilePath('C:\\Users\\a\\Q4.docx')); },
  },
  {
    table: 'file_classifications',
    row: { file_path: 'C:\\x\\a.docx', file_name: 'a.docx', extension: 'docx', location_type: 'desktop', classification: 'restricted', finding_count: 3, max_risk_score: 80,
      scan_trigger: 'on_change', content_source: 'docx', bulk: false, classified_at: T, received_at: T2 },
    expect: { source_module: 'file_classification', event_type: 'file.classified', user_attribution: 'device_level', classification: 'restricted', source_risk_score: 80 },
    check: (e) => assert.deepEqual(e.risk_indicators, ['sensitive_findings']),
  },
  {
    table: 'pii_scan_events',
    row: { event_id: ID(9), file_path: 'C:\\x\\cards.txt', file_name: 'cards.txt', extension: 'txt', location_type: 'documents', detection_type: 'card_number',
      confidence: 0.9, masked_value: '4111********1111', risk_score: 70, occurred_at: T, created_at: T2 },
    expect: { source_module: 'pii_discovery', event_type: 'pii.detected', user_attribution: 'device_level', source_event_id: ID(9), source_risk_score: 70 },
    check: (e) => { assert.deepEqual(e.risk_indicators, ['pii:card_number']); assert.equal(JSON.stringify(e).includes('4111'), false); },
  },
  {
    table: 'clipboard_events',
    row: { event_id: ID(9), event_type: 'paste_blocked', destination_process: 'C:\\Program Files\\Chrome\\chrome.exe', user_name: 'ACME\\Alice', windows_session_id: 2,
      finding_kind: 'pii', detection_type: 'card_number', sensitivity: 'restricted', risk_score: 80, risk_band: 'critical', decision: 'blocked', occurred_at: T, created_at: T2,
      masked_value: '4111********1111', file_name: 'cards.txt' },
    expect: { source_module: 'clipboard', event_type: 'clipboard.paste_blocked', user_attribution: 'inferred', attribution_basis: 'event_user_name', attribution_confidence: 'medium',
      process_name: 'chrome.exe', classification: 'restricted', source_risk_band: 'critical', source_decision: 'blocked', windows_session_id: 2 },
    check: (e) => assert.ok(e.risk_indicators.includes('blocked') && e.risk_indicators.includes('detection:card_number')),
  },
  {
    table: 'screen_text_events',
    row: { foreground_process: 'excel.exe', user_name: 'ACME\\Alice', finding_kind: 'pii', detection_type: 'iban', risk_score: 55, occurred_at: T, created_at: T2 },
    expect: { source_module: 'screen_text', event_type: 'screen_text.detected', process_name: 'excel.exe', user_attribution: 'inferred' },
  },
  {
    table: 'print_events',
    row: { event_id: ID(9), outcome: 'attempted', printer_name: 'HP LaserJet', document_name: 'secret-plan.docx', user_name: 'ACME\\Alice', page_count: 3, possible_leakage: true,
      risk_score: 60, risk_band: 'high', decision: 'block', occurred_at: T, synced_at: T2 },
    expect: { source_module: 'print', event_type: 'print.attempted', user_attribution: 'inferred', source_risk_band: 'high', source_decision: 'block' },
    check: (e) => {
      assert.ok(e.risk_indicators.includes('enforcement_incomplete') && e.risk_indicators.includes('possible_leakage'));
      assert.equal(JSON.stringify(e).includes('secret-plan'), false, 'document name must not be carried');
    },
  },
  {
    table: 'usb_device_events',
    row: { event_id: ID(9), event_type: 'connected', device_key: 'dev-0123456789abcdef01234567', connection_id: ID(7), device_class: 'mass_storage', vendor_id: '0781', product_id: '5581',
      serial_hash: 'sn-abc', decision: 'block', would_block: false, user_attribution: 'console_session', attributed_user_name: 'ACME\\Alice', attributed_user_sid: SID, attributed_session_id: 2,
      occurred_at: T, received_at: T2 },
    expect: { source_module: 'usb', event_type: 'usb.connected', user_attribution: 'inferred', attribution_basis: 'console_session', attribution_confidence: 'medium',
      user_sid: SID, windows_session_id: 2, source_decision: 'block' },
    check: (e) => { assert.ok(e.risk_indicators.includes('blocked')); assert.equal(e.metadata.source_keys.device_key, 'dev-0123456789abcdef01234567'); },
  },
  {
    table: 'bluetooth_device_events',
    row: { event_id: ID(9), event_type: 'paired', device_key: 'bt-abc', transport: 'classic', categories: ['file_transfer', 'phone'], paired: 'yes', connected: 'no', protected: false,
      decision: 'allow', alert: true, risk_score: 40, risk_band: 'medium', occurred_at: T, received_at: T2 },
    expect: { source_module: 'bluetooth', event_type: 'bluetooth.paired', user_attribution: 'device_level', attribution_basis: 'none', attribution_confidence: 'none', source_risk_band: 'medium' },
    check: (e) => assert.deepEqual(e.risk_indicators, ['source_alert', 'category:file_transfer', 'category:phone']),
  },
  {
    table: 'browser_upload_events',
    row: { event_id: ID(9), browser_process_name: 'msedge', browser_process_id: 4242, selected_file_path: 'E:/Q4.docx', selected_file_name: 'Q4.docx', selected_file_extension: 'docx',
      sha256: SHA, file_location: 'removable', destination_host: 'Files.Example.com', destination_source: 'address_bar', classification: 'confidential', risk_score: 35, risk_band: 'medium',
      policy_decision: 'block', pii_total: 2, alert: true, attempt_id: ID(5), path_hash: `p-${'b'.repeat(32)}`,
      user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID, windows_session_id: 2, occurred_at: T, synced_at: T2 },
    expect: { source_module: 'browser_upload', event_type: 'browser.upload_selected', user_attribution: 'confirmed', attribution_basis: 'process_token', attribution_confidence: 'high',
      process_name: 'msedge', process_id: 4242, file_content_hash: SHA, file_location_type: 'removable', destination_host: 'files.example.com', classification: 'confidential' },
    check: (e) => {
      assert.equal(e.file_path_hash, central.hashFilePath('E:\\Q4.docx'), 'forward-slash path from the browser matches the file-event hash');
      assert.deepEqual(e.risk_indicators.slice(0, 3), ['source_alert', 'blocked', 'pii_content']);
      assert.equal(e.metadata.source_keys.attempt_id, ID(5));
      assert.equal(e.metadata.agent_path_hash, `p-${'b'.repeat(32)}`);
    },
  },
  {
    table: 'phishing_url_events',
    row: { event_id: ID(9), source: 'browser', url: 'https://evil.example/login?token=abc', host: 'Evil.Example', match_type: 'blocklist', blocklist_source: 'oisd', risk_score: 90,
      risk_band: 'critical', browser_process_name: 'chrome', browser_process_id: 77, user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID, occurred_at: T },
    expect: { source_module: 'phishing_url', event_type: 'phishing.url_detected', user_attribution: 'confirmed', destination_host: 'evil.example', ingestion_timestamp: null },
    check: (e) => {
      assert.ok(e.quality_flags.includes('ingestion_time_unknown'), 'phishing_url_events records no receipt time and the event says so');
      assert.equal(JSON.stringify(e).includes('token=abc'), false, 'URL must not be carried');
    },
  },
  {
    table: 'phishing_url_events',
    row: { source: 'email', url: 'https://evil.example/login', host: 'evil.example', match_type: 'heuristic', risk_score: 60, risk_band: 'high', email_sender_domain: 'Mailer.Example', email_url_count: 2,
      user_attribution: null, occurred_at: T },
    expect: { source_module: 'phishing_email', event_type: 'phishing.email_detected', user_attribution: 'device_level', process_name: null },
    check: (e) => assert.equal(e.metadata.email_sender_domain, 'mailer.example'),
  },
  {
    table: 'screenshot_events',
    row: { event_id: ID(9), event_type: 'screenshot_detected', session_id: 2, user_name: 'ACME\\Alice', process_name: 'snippingtool.exe', detection_source: 'correlation', confidence: 'high',
      correlation_id: ID(6), signals: ['clipboard_image', 'shortcut:print_screen'], decision: 'alert', alert: true, enforcement_status: 'not_requested', occurred_at: T, received_at: T2 },
    expect: { source_module: 'screenshot', event_type: 'screenshot.screenshot_detected', user_attribution: 'inferred', process_name: 'snippingtool.exe', windows_session_id: 2, source_decision: 'alert' },
    check: (e) => { assert.equal(e.metadata.source_keys.screenshot_correlation_id, ID(6)); assert.ok(e.risk_indicators.includes('signal:clipboard_image')); },
  },
  {
    table: 'network_events',
    row: { event_id: ID(9), event_type: 'connection_observed', direction: 'outbound', local_ip: '10.0.0.5', local_port: 50000, remote_ip: '203.0.113.9/32', remote_port: 443,
      remote_domain: 'Files.Example.com', process_id: 4242, process_name: 'chrome.exe', process_user: 'ACME\\Alice', process_user_status: 'resolved', protocol: 'tcp',
      policy_decision: 'alert', detections: [{ rule_id: 'NET-BLOCKED-IP', severity: 'high' }], risk_score: 50, risk_band: 'high', alert: true, connection_key: 'nc-abc',
      observed_at: T, received_at: T2 },
    expect: { source_module: 'network', event_type: 'network.connection_observed', user_attribution: 'confirmed', attribution_basis: 'process_token', source_address: '10.0.0.5', source_port: 50000,
      destination_address: '203.0.113.9', destination_port: 443, destination_host: 'files.example.com', process_name: 'chrome.exe', process_id: 4242, source_decision: 'alert' },
    check: (e) => assert.deepEqual(e.risk_indicators, ['source_alert', 'rule:net_blocked_ip']),
  },
  {
    table: 'user_activity_events',
    row: { event_id: ID(9), event_type: 'app.usage', session_key: ID(8), windows_session_id: 2, user_sid: SID, user_name: 'ACME\\Alice', user_resolution: 'session_token', process_name: 'excel.exe',
      process_id: 100, executable_path: 'C:\\Users\\alice\\AppData\\x\\excel.exe', foreground_seconds: 120, activations: 3, occurred_at: T, received_at: T2 },
    expect: { source_module: 'user_activity', event_type: 'app.usage', user_attribution: 'confirmed', attribution_basis: 'session_token', attribution_confidence: 'high', process_name: 'excel.exe', process_id: 100 },
    check: (e) => { assert.equal(JSON.stringify(e).includes('AppData'), false); assert.equal(e.metadata.foreground_seconds, 120); },
  },
  {
    table: 'webcam_events',
    row: { event_id: ID(9), event_type: 'phone_detected', windows_session_id: 2, user_name: 'ACME\\Alice', user_sid: SID, user_attribution: 'console_session', webcam_device_id: 'camera-0',
      detection_class: 'phone', confidence: '0.6100', model_name: 'webcam-detector-pretrained', model_version: 'pretrained-6ac2849833dc', recurrence_count: 3, mode: 'log_only',
      incident_id: ID(7), occurred_at: T, received_at: T2 },
    expect: { source_module: 'webcam', event_type: 'webcam.phone_detected', user_id: 'acme\\alice', user_sid: SID, windows_session_id: 2, user_attribution: 'inferred',
      attribution_basis: 'console_session', source_event_id: ID(9), source_risk_score: null, source_decision: null, risk_indicators: ['source_alert', 'detected:phone'] },
    check: (e) => assert.deepEqual(e.metadata, { detection_class: 'phone', model_confidence: 0.61, model_name: 'webcam-detector-pretrained',
      model_version: 'pretrained-6ac2849833dc', recurrence_count: 3, webcam_device_id: 'camera-0', mode: 'log_only' }),
  },
  {
    table: 'email_dlp_events',
    row: { event_id: ID(9), decision: 'blocked', decision_reason: 'untrusted_recipient', channel: 'gmail_web', sender_domain: null, recipient_count: 2,
      recipient_domains: ['mail.test', 'corp.example'], untrusted_domains: ['mail.test'], detection_types: ['card_number'], finding_count: 1,
      findings: [{ type: 'card_number', count: 1, sample: '4111********1111' }], attachment_count: 0, message_hash: 'd'.repeat(64), quarantine_id: null,
      user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID, windows_session_id: 2, incident_id: ID(7), occurred_at: T, received_at: T2 },
    expect: { source_module: 'email_dlp', event_type: 'email.blocked', user_id: 'acme\\alice', user_sid: SID, user_attribution: 'confirmed', attribution_basis: 'process_token',
      source_event_id: ID(9), source_risk_score: null, source_decision: 'block', risk_indicators: ['source_alert', 'blocked', 'pii:card_number'] },
    check: (e) => {
      assert.deepEqual(e.metadata, { channel: 'gmail_web', recipient_count: 2, untrusted_domain_count: 1, finding_count: 1, attachment_count: 0 });
      for (const secret of ['4111', 'dddddd', 'corp.example']) assert.equal(JSON.stringify(e).includes(secret), false, secret);
    },
  },
];

describe('every source table maps to a valid canonical event', () => {
  test('all 15 source tables are covered by a case and by a mapper', () => {
    assert.deepEqual([...new Set(CASES.map((c) => c.table))].sort(), Object.keys(SOURCE_TABLES).sort());
    assert.deepEqual(Object.keys(MAPPERS).sort(), Object.keys(SOURCE_TABLES).sort());
  });

  for (const c of CASES) {
    test(`${c.table} -> ${c.expect.event_type}`, () => {
      const e = norm(c.table, c.row);
      for (const [k, v] of Object.entries(c.expect)) assert.deepEqual(e[k], v, `${c.table}.${k}`);
      assert.equal(e.schema_version, 1);
      assert.equal(e.source_table, c.table);
      assert.equal(e.source_row_id, ID(1));
      assert.equal(e.endpoint_id, EP);
      assert.equal(e.event_id, central.canonicalEventId(c.table, ID(1)));
      assert.equal(e.severity, null, 'unified severity is Phase 4; Phase 1 never invents it');
      assert.equal(e.correlation_id, null, 'correlation is Phase 5; Phase 1 never invents it');
      if (c.check) c.check(e);
    });
  }

  test('outbound e-mail: each decision, mail with no user, several destinations, unknown decision', () => {
    const base = { event_id: ID(9), channel: 'pickup_folder', recipient_count: 2, untrusted_domains: ['a.test', 'b.test'], detection_types: ['iban', 'phone'],
      finding_count: 2, occurred_at: T, received_at: T2 };
    for (const [decision, action] of [['quarantined', 'block'], ['alerted', 'alert'], ['released', 'allow']]) {
      const e = norm('email_dlp_events', { ...base, decision });
      assert.deepEqual([e.event_type, e.source_decision, e.user_attribution, e.user_id], [`email.${decision}`, action, 'device_level', null], decision);
      assert.equal(e.risk_indicators.includes('blocked'), decision === 'quarantined');
      assert.equal(JSON.stringify(e).includes('a.test'), false, 'several destinations are only counted');
    }
    assert.equal(norm('email_dlp_events', { ...base, decision: 'constructor' }).event_type, 'other.unknown');
  });

  test('webcam: status events, no console user, no incident, and the blackout column', () => {
    const base = { event_id: ID(9), user_attribution: 'unresolved', occurred_at: T, received_at: T2 };
    for (const [type, expected] of [
      ['camera_device_detected', 'webcam.camera_device_detected'], ['webcam_monitoring_started', 'webcam.monitoring_started'],
      ['webcam_monitoring_stopped', 'webcam.monitoring_stopped'], ['webcam_unavailable', 'webcam.unavailable'],
      ['webcam_detection_error', 'webcam.detection_error'],
    ]) {
      const e = norm('webcam_events', { ...base, event_type: type });
      assert.equal(e.event_type, expected);
      assert.deepEqual([e.user_id, e.user_attribution, e.attribution_basis], [null, 'unresolved', 'not_reported']);
      assert.deepEqual(e.risk_indicators, []);
    }
    const stopped = norm('webcam_events', { ...base, event_type: 'webcam_monitoring_stopped', status_reason: 'session_locked' });
    assert.equal(stopped.metadata.status_reason, 'session_locked');
    const dark = norm('webcam_events', { ...base, event_type: 'phone_detected', detection_class: 'phone', screen_blackout: true, mode: 'blackout' });
    assert.deepEqual(dark.risk_indicators, ['blocked', 'detected:phone']);
    assert.equal(dark.metadata.screen_blackout, true);
    const odd = norm('webcam_events', { ...base, event_type: 'constructor' });
    assert.equal(odd.event_type, 'other.unknown');
    assert.ok(odd.quality_flags.includes('unknown_event_type'));
  });

  test('the same row always gives the same event', () => {
    for (const c of CASES) {
      assert.deepEqual(norm(c.table, c.row), norm(c.table, c.row), c.table);
    }
  });
});

describe('privacy: nothing sensitive reaches the canonical event', () => {
  test('no path, name, URL, masked value, subject or window title survives, in any source', () => {
    const MARKERS = ['Q4-merger', 'cards.txt', '4111', 'secret-plan', 'token=abc', 'AppData', 'Quarterly Board Deck', 'Invoice 8841', 'LaserJet-Floor3-Secret'];
    const poison = {
      file_path: 'C:\\Users\\alice\\Q4-merger.docx', file_name: 'Q4-merger.docx', old_path: 'C:\\Users\\alice\\Q4-merger-old.docx', source_path: 'C:\\Users\\alice\\Q4-merger-src.docx',
      selected_file_path: 'C:\\Users\\alice\\Q4-merger.docx', selected_file_name: 'Q4-merger.docx', masked_value: '4111********1111', document_name: 'secret-plan.docx',
      url: 'https://evil.example/?token=abc', executable_path: 'C:\\Users\\alice\\AppData\\excel.exe', window_title: 'Quarterly Board Deck', email_subject: 'Invoice 8841',
      friendly_name: 'Alice phone', printer_name: 'LaserJet-Floor3-Secret', rule_name: 'Quarterly Board Deck', findings: [{ masked_value: '4111' }], notes: 'Invoice 8841', manufacturer: 'LaserJet-Floor3-Secret',
      occurred_at: T, received_at: T2, created_at: T2, synced_at: T2, classified_at: T, observed_at: T, user_name: 'ACME\\Alice',
    };
    for (const table of Object.keys(SOURCE_TABLES)) {
      const r = normalizeSourceRow(table, { id: ID(1), endpoint_id: EP, ...poison }, { now: NOW });
      if (!r.ok) continue; // a source that cannot be normalised from this junk carries nothing
      const text = JSON.stringify(r.event);
      for (const m of MARKERS) assert.equal(text.includes(m), false, `${table} leaked ${m}`);
    }
  });

  test('metadata is scalars only and never holds a forbidden key', () => {
    const e = norm('usb_device_events', CASES.find((c) => c.table === 'usb_device_events').row);
    for (const [k, v] of Object.entries(e.metadata)) {
      if (k === 'source_keys') assert.ok(Object.values(v).every((x) => typeof x === 'string'));
      else assert.ok(['string', 'number', 'boolean'].includes(typeof v), k);
    }
    for (const bad of central.FORBIDDEN_METADATA_KEYS) assert.equal(Object.hasOwn(e.metadata, bad), false);
  });
});

describe('user attribution is explicit and never overstated', () => {
  const file = (o) => norm('file_events', { event_type: 'create', file_path: 'C:\\a.txt', occurred_at: T, synced_at: T2, ...o });

  test('a named console user is inferred (low), a missing one unresolved', () => {
    const a = file({ user_name: 'ACME\\Alice' });
    assert.deepEqual([a.user_attribution, a.attribution_confidence, a.user_id], ['inferred', 'low', 'acme\\alice']);
    assert.ok(a.quality_flags.includes('identity_inferred'));
    const b = file({ user_name: null });
    assert.deepEqual([b.user_attribution, b.attribution_basis, b.attribution_confidence, b.user_id], ['unresolved', 'not_reported', 'none', null]);
    assert.ok(b.quality_flags.includes('user_unresolved'));
  });

  test('a service or system account is never a person', () => {
    for (const name of ['NT AUTHORITY\\SYSTEM', 'NT AUTHORITY\\LOCAL SERVICE', 'NT AUTHORITY\\NETWORK SERVICE']) {
      const e = file({ user_name: name });
      assert.deepEqual([e.user_attribution, e.attribution_basis, e.user_id], ['unresolved', 'service_account', null], name);
      assert.ok(e.quality_flags.includes('service_account'));
    }
    const sys = norm('user_activity_events', { event_type: 'session.logon', user_resolution: 'session_token', user_name: 'ACME\\x', user_sid: 'S-1-5-18', occurred_at: T, received_at: T2 });
    assert.equal(sys.user_attribution, 'unresolved', 'a SYSTEM SID overrides a human-looking name');
  });

  test('USB: only a console_session names a user, and only as an inference', () => {
    const usb = (o) => norm('usb_device_events', { event_type: 'connected', occurred_at: T, received_at: T2, ...o });
    assert.equal(usb({ user_attribution: null }).user_attribution, 'device_level', 'a pre-0058 row has no user concept');
    for (const a of ['no_console_user', 'console_locked', 'unavailable']) {
      const e = usb({ user_attribution: a });
      assert.deepEqual([e.user_attribution, e.user_id], ['unresolved', null], a);
    }
    const ok = usb({ user_attribution: 'console_session', attributed_user_name: 'ACME\\Alice', attributed_session_id: 2 });
    assert.deepEqual([ok.user_attribution, ok.attribution_basis], ['inferred', 'console_session']);
  });

  test('browser / phishing: process token is confirmed, unreadable is unresolved, pre-0058 is device level', () => {
    const b = (o) => norm('browser_upload_events', { occurred_at: T, synced_at: T2, ...o });
    assert.equal(b({ user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID }).user_attribution, 'confirmed');
    assert.equal(b({ user_attribution: 'unresolved' }).user_attribution, 'unresolved');
    assert.equal(b({ user_attribution: null }).user_attribution, 'device_level');
    assert.equal(b({ user_attribution: 'process_token', user_name: null }).user_attribution, 'unresolved', 'claimed token but no name: not confirmed');
  });

  test('network: resolved process user is confirmed; any other status is unresolved; none is device level', () => {
    const n = (o) => norm('network_events', { event_type: 'connection_observed', observed_at: T, received_at: T2, ...o });
    assert.equal(n({ process_user_status: 'resolved', process_user: 'ACME\\Alice' }).user_attribution, 'confirmed');
    for (const s of ['access_denied', 'unknown', 'not_available']) assert.equal(n({ process_user_status: s, process_user: null }).user_attribution, 'unresolved', s);
    assert.equal(n({}).user_attribution, 'device_level');
  });

  test('user activity: token = high, session query = medium, unresolved = none', () => {
    const u = (o) => norm('user_activity_events', { event_type: 'session.lock', occurred_at: T, received_at: T2, user_name: 'ACME\\Alice', ...o });
    assert.deepEqual([u({ user_resolution: 'session_token', user_sid: SID }).attribution_confidence, u({ user_resolution: 'session_token', user_sid: SID }).user_sid], ['high', SID]);
    const q = u({ user_resolution: 'session_query' });
    assert.deepEqual([q.user_attribution, q.attribution_confidence, q.user_sid], ['confirmed', 'medium', null]);
    assert.deepEqual([u({ user_resolution: 'unresolved', user_name: null }).user_attribution], ['unresolved']);
  });

  test('a confirmed or inferred event always has a user, any other never does', () => {
    for (const c of CASES) {
      const e = norm(c.table, c.row);
      const named = ['confirmed', 'inferred'].includes(e.user_attribution);
      assert.equal(e.user_id !== null, named, c.table);
      if (!named) assert.equal(e.user_sid, null, c.table);
    }
  });
});

describe('time', () => {
  const file = (o) => normalizeSourceRow('file_events', { id: ID(1), endpoint_id: EP, event_type: 'create', file_path: 'C:\\a.txt', ...o }, { now: NOW });

  test('a good clock is used as is, and the receipt time is kept separately', () => {
    const e = file({ occurred_at: T, synced_at: T2 }).event;
    assert.equal(e.event_timestamp, T);
    assert.equal(e.ingestion_timestamp, T2);
    assert.deepEqual(e.quality_flags, ['user_unresolved'], 'no user on the row: unresolved, and nothing else to flag');
  });

  test('a missing, future or implausible source clock falls back to the receipt time, flagged and with the original kept', () => {
    const missing = file({ occurred_at: null, synced_at: T2 }).event;
    assert.equal(missing.event_timestamp, T2);
    assert.ok(missing.quality_flags.includes('timestamp_missing'));

    const future = file({ occurred_at: '2027-06-01T00:00:00Z', synced_at: T2 }).event;
    assert.equal(future.event_timestamp, T2);
    assert.ok(future.quality_flags.includes('timestamp_future'));
    assert.equal(future.metadata.original_event_timestamp, '2027-06-01T00:00:00.000Z');

    const old = file({ occurred_at: '1999-12-31T00:00:00Z', synced_at: T2 }).event;
    assert.ok(old.quality_flags.includes('timestamp_implausible'));
  });

  test('with no usable clock at all the row is rejected, not given an invented time', () => {
    for (const o of [{ occurred_at: null, synced_at: null }, { occurred_at: 'garbage', synced_at: 'garbage' }, { occurred_at: '2030-01-01T00:00:00Z', synced_at: '2030-01-01T00:00:00Z' }]) {
      const r = file(o);
      assert.equal(r.ok, false);
      assert.equal(r.reason, 'no_usable_timestamp');
      assert.equal(r.sourceRowId, ID(1));
    }
  });

  test('an unusable receipt time is dropped and flagged, not repaired', () => {
    const e = file({ occurred_at: T, synced_at: '2031-01-01T00:00:00Z' }).event;
    assert.equal(e.ingestion_timestamp, null);
    assert.ok(e.quality_flags.includes('ingestion_time_unknown'));
  });
});

describe('unknown and malformed input', () => {
  test('an unknown event type is kept as other.unknown with the raw type, and flagged', () => {
    const e = norm('usb_device_events', { event_type: 'Teleported!', occurred_at: T, received_at: T2 });
    assert.equal(e.event_type, 'other.unknown');
    assert.equal(e.metadata.source_event_type, 'teleported');
    assert.ok(e.quality_flags.includes('unknown_event_type'));
    const u = norm('user_activity_events', { event_type: 'session.levitate', occurred_at: T, received_at: T2 });
    assert.equal(u.event_type, 'other.unknown');
  });

  test('rows that cannot be normalised are rejected with a reason and their id', () => {
    const ok = { id: ID(1), endpoint_id: EP, event_type: 'create', occurred_at: T };
    assert.deepEqual(normalizeSourceRow('nope', ok), { ok: false, reason: 'unknown_source', sourceTable: 'nope', sourceRowId: null });
    assert.equal(normalizeSourceRow('file_events', null).reason, 'row_not_object');
    assert.equal(normalizeSourceRow('file_events', []).reason, 'row_not_object');
    assert.equal(normalizeSourceRow('file_events', { ...ok, id: 'not-a-uuid' }).reason, 'missing_source_row_id');
    assert.equal(normalizeSourceRow('file_events', { ...ok, id: undefined }).reason, 'missing_source_row_id');
    const noEp = normalizeSourceRow('file_events', { ...ok, endpoint_id: 'x' });
    assert.deepEqual([noEp.reason, noEp.sourceRowId], ['missing_endpoint_id', ID(1)]);
    assert.equal(normalizeSourceRow('__proto__', ok).reason, 'unknown_source');
    assert.equal(normalizeSourceRow('constructor', ok).reason, 'unknown_source');
  });

  test('a mapper that throws is contained as a rejection, not a crash', () => {
    const hostile = { id: ID(1), endpoint_id: EP, occurred_at: T };
    Object.defineProperty(hostile, 'event_type', { get() { throw new TypeError('boom'); }, enumerable: true });
    const r = normalizeSourceRow('file_events', hostile, { now: NOW });
    assert.equal(r.ok, false);
    assert.equal(r.reason, 'mapper_error:typeerror');
    assert.equal(r.sourceRowId, ID(1));
  });

  test('network addresses that are not IPs are dropped and flagged, never stored', () => {
    const e = norm('network_events', { event_type: 'connection_observed', direction: 'outbound', local_ip: 'not-an-ip', remote_ip: '10.1.1.1', observed_at: T, received_at: T2 });
    assert.equal(e.source_address, null);
    assert.equal(e.destination_address, '10.1.1.1');
    assert.ok(e.quality_flags.includes('source_value_dropped'));
  });

  test('an inbound connection is oriented remote -> local; a DNS lookup targets the queried name', () => {
    const inbound = norm('network_events', { event_type: 'connection_observed', direction: 'inbound', local_ip: '10.0.0.5', local_port: 3389, remote_ip: '198.51.100.7', remote_port: 60000, observed_at: T, received_at: T2 });
    assert.deepEqual([inbound.source_address, inbound.source_port, inbound.destination_address, inbound.destination_port], ['198.51.100.7', 60000, '10.0.0.5', 3389]);
    const dns = norm('network_events', { event_type: 'dns_query', dns_query_name: 'Files.Example.com.', observed_at: T, received_at: T2 });
    assert.equal(dns.destination_host, 'files.example.com');
  });

  test('normalizeBatch separates events from rejections and keeps going', () => {
    const rows = [{ id: ID(1), endpoint_id: EP, event_type: 'create', occurred_at: T }, null, { id: ID(2), endpoint_id: EP, event_type: 'create', occurred_at: 'x' }, { id: ID(3), endpoint_id: EP, event_type: 'delete', occurred_at: T }];
    const { events, rejected } = normalizeBatch('file_events', rows, { now: NOW });
    assert.deepEqual(events.map((e) => e.source_row_id), [ID(1), ID(3)]);
    assert.deepEqual(rejected.map((r) => r.reason), ['row_not_object', 'no_usable_timestamp']);
    assert.deepEqual(normalizeBatch('file_events', undefined).events, []);
  });

  test('garbage in, never an exception out (fuzz)', () => {
    let seed = 20261214;
    const rnd = () => { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; };
    const junk = [null, undefined, '', ' ', 'x', 'S-1-5-18', '\\\\', '../..', 0, -1, 1e99, NaN, Infinity, true, false, [], {}, [1, 2], { a: 1 }, 'ACME\\Alice', '2026-12-01T09:00:00Z',
      'C:\\a\\b', '999.999.999.999', ID(3), 'x'.repeat(5000), '\u0000\u0001', '🙂'];
    const fields = ['event_type', 'occurred_at', 'received_at', 'synced_at', 'created_at', 'observed_at', 'classified_at', 'user_name', 'user_sid', 'user_attribution', 'user_resolution',
      'file_path', 'file_hash', 'sha256', 'local_ip', 'remote_ip', 'remote_domain', 'host', 'process_name', 'process_id', 'risk_score', 'risk_band', 'classification', 'detections',
      'categories', 'signals', 'event_id', 'source', 'direction', 'outcome', 'decision', 'process_user', 'process_user_status', 'attributed_user_name', 'destination_host'];
    for (const table of Object.keys(SOURCE_TABLES)) {
      for (let i = 0; i < 300; i++) {
        const row = { id: rnd() < 0.9 ? ID(1) : junk[Math.floor(rnd() * junk.length)], endpoint_id: rnd() < 0.9 ? EP : junk[Math.floor(rnd() * junk.length)] };
        for (const f of fields) if (rnd() < 0.5) row[f] = junk[Math.floor(rnd() * junk.length)];
        const r = normalizeSourceRow(table, row, { now: NOW });
        if (r.ok) {
          const v = validateCanonicalEvent(r.event, { now: NOW });
          assert.equal(v.ok, true, `${table} produced an invalid event: ${JSON.stringify(v)} from ${JSON.stringify(row)}`);
        } else {
          assert.match(r.reason, /^[a-z0-9_:.-]+$/);
        }
      }
    }
  });
});

describe('cross-source keys line up', () => {
  test('a file seen by the file monitor and by the browser carries the same content and path identity', () => {
    const f = norm('file_events', { event_type: 'copy', file_path: 'E:\\Q4.docx', file_hash: SHA, user_name: 'ACME\\Alice', occurred_at: T, synced_at: T2 });
    const b = norm('browser_upload_events', { selected_file_path: 'e:/q4.DOCX', sha256: SHA, user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID, occurred_at: T, synced_at: T2 });
    assert.equal(f.file_content_hash, b.file_content_hash);
    assert.equal(f.file_path_hash, b.file_path_hash);
    assert.equal(f.user_id, b.user_id);
    assert.notEqual(f.user_attribution, b.user_attribution, 'but the strength of the identity differs, and the model keeps that visible');
  });

  test('a browser event with no path still matches on content hash (the agent nulls the path)', () => {
    const b = norm('browser_upload_events', { selected_file_path: null, sha256: SHA, occurred_at: T, synced_at: T2 });
    assert.equal(b.file_path_hash, null);
    assert.equal(b.file_content_hash, SHA);
  });
});
