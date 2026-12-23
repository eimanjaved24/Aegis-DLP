// Central engine, Phase 4: classification and severity. SYNTHETIC events.
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const { classifyEvent, classifyPending, RULES_VERSION } = require('../src/lib/central/classification');
const { SEVERITIES } = require('../src/lib/central/constants');

const ev = (o = {}) => ({
  source_module: 'user_activity', event_type: 'session.logon', classification: null, source_risk_score: null,
  source_risk_band: null, source_decision: null, risk_indicators: [], user_attribution: 'confirmed',
  attribution_confidence: 'high', quality_flags: [], ...o,
});
const run = (o, ctx) => classifyEvent(ev(o), ctx);

describe('classifyEvent', () => {
  test('plain session activity is informational and certain', () => {
    const r = run();
    assert.equal(r.security_category, 'endpoint_activity');
    assert.equal(r.threat_type, 'session_activity');
    assert.equal(r.severity, 'informational');
    assert.equal(r.confidence, 'high');
    assert.equal(r.risk_contribution, 0);
  });

  test('a harmless network connection is activity, not a threat', () => {
    const r = run({ source_module: 'network', event_type: 'network.connection_observed', source_risk_band: 'low', source_risk_score: 0 });
    assert.equal(r.security_category, 'endpoint_activity');
    assert.equal(r.severity, 'informational');
  });

  test('a network rule carries the source band and is never lowered', () => {
    const r = run({ source_module: 'network', event_type: 'network.connection_observed', source_risk_band: 'high', risk_indicators: ['rule:net_blocked_ip'] });
    assert.equal(r.security_category, 'network_threat');
    assert.equal(r.severity, 'high');
    assert.ok(r.explanation.some((s) => s.factor === 'source_risk_band'));
    assert.equal(run({ source_module: 'network', event_type: 'network.connection_observed', source_risk_band: 'critical' }).severity, 'critical');
  });

  test('blocked print of confidential data', () => {
    const r = run({ source_module: 'print', event_type: 'print.blocked', classification: 'confidential', source_decision: 'block', risk_indicators: ['blocked'] });
    assert.equal(r.security_category, 'data_exfiltration');
    assert.equal(r.policy_violation, 'blocked');
    assert.equal(r.data_sensitivity, 'confidential');
    assert.equal(r.severity, 'medium');
  });

  test('restricted data in a transfer is high', () => {
    assert.equal(run({ source_module: 'clipboard', event_type: 'clipboard.paste', classification: 'restricted' }).severity, 'high');
  });

  test('a control that did not hold is high', () => {
    const r = run({ source_module: 'print', event_type: 'print.attempted', risk_indicators: ['enforcement_incomplete'] });
    assert.equal(r.policy_violation, 'control_failed');
    assert.equal(r.severity, 'high');
  });

  test('usb: connect is low, blocked is medium, removal is informational', () => {
    const usb = (o) => run({ source_module: 'usb', ...o });
    assert.equal(usb({ event_type: 'usb.connected', risk_indicators: ['class:mass_storage'] }).severity, 'low');
    assert.equal(usb({ event_type: 'usb.connected', source_decision: 'block', risk_indicators: ['blocked', 'class:mass_storage'] }).severity, 'medium');
    assert.equal(usb({ event_type: 'usb.removed' }).severity, 'informational');
    assert.equal(usb({ event_type: 'usb.connected', risk_indicators: ['would_block'] }).policy_violation, 'would_block');
  });

  test('phishing: blocklist high, detector medium, e-mail medium', () => {
    const p = (o) => run({ source_module: 'phishing_url', event_type: 'phishing.url_detected', ...o });
    assert.equal(p({ risk_indicators: ['phishing:blocklist'] }).severity, 'high');
    assert.equal(p({ risk_indicators: ['phishing:model'] }).severity, 'medium');
    const unsure = p({ risk_indicators: ['phishing:ml_suspicious'], source_risk_band: 'low', source_risk_score: 20 });
    assert.deepEqual([unsure.severity, unsure.policy_violation], ['low', 'none']);
    assert.equal(p({ source_module: 'phishing_email', event_type: 'phishing.email_detected' }).severity, 'medium');
  });

  test('pii found at rest is medium exposure; an unsensitive file change is informational', () => {
    const r = run({ source_module: 'pii_discovery', event_type: 'pii.detected', risk_indicators: ['pii:card_number'] });
    assert.equal(r.security_category, 'sensitive_data_exposure');
    assert.equal(r.severity, 'medium');
    assert.equal(run({ source_module: 'file_activity', event_type: 'file.create' }).severity, 'informational');
  });

  test('screenshot is exfiltration only when sensitive content is reported', () => {
    const s = (o) => run({ source_module: 'screenshot', event_type: 'screenshot.screenshot_detected', ...o });
    assert.equal(s({}).security_category, 'endpoint_activity');
    const sensitive = s({ risk_indicators: ['sensitive:card'] });
    assert.equal(sensitive.security_category, 'data_exfiltration');
    assert.equal(sensitive.severity, 'medium');
  });

  test('score only: engine thresholds are stated', () => {
    const r = run({ source_module: 'network', event_type: 'network.connection_observed', source_risk_score: 65 });
    assert.equal(r.severity, 'high');
    assert.equal(r.risk_contribution, 65);
    assert.ok(r.explanation.some((s) => s.factor === 'source_risk_score' && /thresholds/.test(s.detail)));
  });

  test('device criticality raises real activity by one step, and nothing from nothing', () => {
    const upload = { source_module: 'browser_upload', event_type: 'browser.upload_selected' };
    assert.equal(run(upload).severity, 'low');
    assert.equal(run(upload, { criticality: 'high' }).severity, 'medium');
    assert.equal(run(upload, { criticality: 'medium' }).severity, 'low');
    assert.equal(run({}, { criticality: 'critical' }).severity, 'informational');
    assert.equal(run({ source_module: 'network', event_type: 'network.connection_observed', source_risk_band: 'critical' }, { criticality: 'critical' }).severity, 'critical');
  });

  test('who the user is never changes severity, only confidence', () => {
    const base = { source_module: 'browser_upload', event_type: 'browser.upload_selected', classification: 'confidential', source_decision: 'allow', risk_indicators: ['pii_content'] };
    const sure = run({ ...base, user_attribution: 'confirmed' });
    const unsure = run({ ...base, user_attribution: 'unresolved', attribution_confidence: 'none' });
    assert.equal(sure.severity, unsure.severity);
    assert.equal(sure.confidence, 'high');
    assert.equal(unsure.confidence, 'medium');
    assert.ok(unsure.explanation.some((s) => s.factor === 'user_not_confirmed'));
  });

  test('webcam: a phone or camera is medium, a monitoring gap is low, normal status is informational', () => {
    const cam = (type, o = {}) => run({ source_module: 'webcam', event_type: `webcam.${type}`, ...o });
    for (const [type, threat] of [['phone_detected', 'phone_at_screen'], ['camera_device_detected', 'camera_at_screen']]) {
      const r = cam(type, { risk_indicators: ['detected:phone'] });
      assert.deepEqual([r.severity, r.security_category, r.threat_type, r.policy_violation], ['medium', 'sensitive_data_exposure', threat, 'none']);
      assert.equal(r.data_sensitivity, 'none_reported', 'a detection says nothing about the data on the screen');
    }
    const alerted = cam('phone_detected', { risk_indicators: ['source_alert', 'detected:phone'] });
    assert.deepEqual([alerted.severity, alerted.policy_violation], ['medium', 'alert']);
    for (const type of ['unavailable', 'detection_error']) assert.equal(cam(type).severity, 'low', type);
    for (const type of ['monitoring_started', 'monitoring_stopped']) {
      const r = cam(type);
      assert.deepEqual([r.severity, r.security_category], ['informational', 'endpoint_activity'], type);
    }
    assert.equal(run({ source_module: 'webcam', event_type: 'other.unknown' }).severity, 'informational');
  });

  test('outbound e-mail: stopped or reported is medium, mail to trusted recipients is informational', () => {
    const mail = (type, o) => run({ source_module: 'email_dlp', event_type: `email.${type}`, ...o });
    const blocked = mail('blocked', { source_decision: 'block', risk_indicators: ['source_alert', 'blocked', 'pii:card_number'] });
    assert.deepEqual([blocked.severity, blocked.security_category, blocked.threat_type, blocked.policy_violation],
      ['medium', 'data_exfiltration', 'outbound_email', 'blocked']);
    const alerted = mail('alerted', { source_decision: 'alert', risk_indicators: ['source_alert', 'pii:iban'] });
    assert.deepEqual([alerted.severity, alerted.policy_violation], ['medium', 'alert']);
    const released = mail('released', { source_decision: 'allow', risk_indicators: ['pii:iban'] });
    assert.deepEqual([released.severity, released.security_category, released.policy_violation], ['informational', 'endpoint_activity', 'none']);
  });

  test('an unknown event type is not given a severity', () => {
    const r = run({ source_module: 'usb', event_type: 'other.unknown' });
    assert.equal(r.security_category, 'unclassified');
    assert.equal(r.severity, 'informational');
    assert.equal(r.confidence, 'low');
  });

  test('every result fits the database vocabulary and ends with a result step', () => {
    const cats = ['data_exfiltration', 'sensitive_data_exposure', 'phishing', 'network_threat', 'device_control', 'endpoint_activity', 'unclassified'];
    for (const module of ['file_activity', 'file_classification', 'pii_discovery', 'clipboard', 'screen_text', 'print', 'usb', 'bluetooth', 'browser_upload', 'phishing_url', 'phishing_email', 'screenshot', 'network', 'user_activity', 'webcam', 'email_dlp', 'nonsense']) {
      const r = run({ source_module: module, event_type: 'x.y', classification: 'restricted', source_risk_score: 90, risk_indicators: ['blocked', 'pii:x'] });
      assert.ok(cats.includes(r.security_category), module);
      assert.ok(SEVERITIES.includes(r.severity), module);
      assert.match(r.threat_type, /^[a-z0-9_]{1,48}$/);
      assert.ok(r.risk_contribution >= 0 && r.risk_contribution <= 100);
      assert.ok(Buffer.byteLength(JSON.stringify(r.explanation)) <= 4096);
      assert.equal(r.explanation[r.explanation.length - 1].factor, 'result');
      assert.equal(r.rules_version, RULES_VERSION);
    }
  });

  test('deterministic', () => {
    const e = ev({ source_module: 'print', event_type: 'print.blocked', source_decision: 'block' });
    assert.deepEqual(classifyEvent(e, {}), classifyEvent(e, {}));
  });
});

describe('classifyPending (migrated database)', () => {
  const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
  const { makeRpcClient } = require('./helpers/uebaDb');
  const quiet = { warn() {}, error() {}, log() {} };
  let db; let ep; let client;
  before(async () => { ({ db } = await createMigratedDb()); ep = await createEndpoint(db); client = makeRpcClient(db); });
  after(async () => { await db.close(); });
  beforeEach(async () => { await db.exec('delete from public.canonical_security_events; delete from public.endpoint_asset_context;'); });

  const put = async (o = {}) => {
    const id = crypto.randomUUID();
    const f = { source_module: 'browser_upload', source_table: 'browser_upload_events', event_type: 'browser.upload_selected', ...o };
    await db.query(`insert into public.canonical_security_events
      (event_id, source_module, source_table, source_row_id, event_type, event_timestamp, endpoint_id,
       user_attribution, attribution_basis, attribution_confidence, classification, source_decision, risk_indicators)
      values ($1,$2,$3,gen_random_uuid(),$4, now() - interval '10 minutes', $5,
       'unresolved','not_reported','none', $6, $7, $8::text[])`,
    [id, f.source_module, f.source_table, f.event_type, ep, f.classification || null, f.source_decision || null, f.indicators || []]);
    return id;
  };
  const row = async (id) => (await db.query(
    `select k.*, c.severity as event_severity, c.severity_basis from public.canonical_event_classifications k
       join public.canonical_security_events c using (event_id) where event_id = $1`, [id])).rows[0];

  test('stores the decision with its reasons and copies severity onto the event; a second run does nothing', async () => {
    const id = await put({ classification: 'restricted', indicators: ['pii_content'] });
    assert.equal((await classifyPending({ client, logger: quiet })).classified, 1);
    const r = await row(id);
    assert.equal(r.severity, 'high');
    assert.equal(r.event_severity, 'high');
    assert.equal(r.severity_basis, `rules_v${RULES_VERSION}`);
    assert.ok(Array.isArray(r.explanation) && r.explanation.length >= 2);
    assert.equal((await classifyPending({ client, logger: quiet })).classified, 0);
  });

  test('waits for enrichment when asked, then uses the device criticality', async () => {
    await db.query("insert into public.endpoint_asset_context (endpoint_id, criticality) values ($1, 'critical')", [ep]);
    const id = await put();
    assert.equal((await classifyPending({ client, requireEnrichment: true, logger: quiet })).classified, 0);
    await db.exec("select public.canonical_enrich_batch(100, 0)");
    assert.equal((await classifyPending({ client, requireEnrichment: true, logger: quiet })).classified, 1);
    const r = await row(id);
    assert.equal(r.severity, 'medium'); // browser upload is low; critical device raises it one step
    assert.ok(r.explanation.some((s) => s.factor === 'device_criticality'));
  });

  test('reset re-runs only results from older rules', async () => {
    await put();
    await classifyPending({ client, logger: quiet });
    assert.equal(Number((await db.query('select public.canonical_classification_reset($1) n', [RULES_VERSION])).rows[0].n), 0);
    assert.equal(Number((await db.query('select public.canonical_classification_reset($1) n', [RULES_VERSION + 1])).rows[0].n), 1);
    assert.equal((await db.query('select severity from public.canonical_security_events')).rows[0].severity, null);
    assert.equal((await classifyPending({ client, logger: quiet })).classified, 1);
  });

  test('a database error is reported, not thrown', async () => {
    const down = { rpc: async () => ({ data: null, error: { message: 'connection refused' } }) };
    assert.match((await classifyPending({ client: down, logger: quiet })).error, /connection refused/);
  });

  test('the table refuses a value outside the vocabulary; only the service role can write', async () => {
    const id = await put();
    await assert.rejects(db.query(`insert into public.canonical_event_classifications
      (event_id, rules_version, security_category, threat_type, data_sensitivity, policy_violation, confidence, evidence_quality, severity, risk_contribution, explanation)
      values ($1, 1, 'made_up', 'x', 'none_reported', 'none', 'high', 'strong', 'low', 0, '[]')`, [id]));
    const p = (await db.query(`select
      has_function_privilege('authenticated', 'public.canonical_classification_store(jsonb)', 'execute') a,
      has_table_privilege('authenticated', 'public.canonical_event_classifications', 'insert') b,
      has_table_privilege('anon', 'public.canonical_event_classifications', 'select') c`)).rows[0];
    assert.deepEqual(p, { a: false, b: false, c: false });
  });
});
