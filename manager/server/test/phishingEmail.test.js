// Migration 0036 -- email phishing on the existing phishing_url_events table --
// against the real schema (PGlite, every migration applied): email policy
// settings (API + table), email-source event validation and storage (metadata
// only), 'email_model' detections, the 'phishing_email' incident source,
// email_min_alert_risk, idempotent re-submission, and browser events
// unchanged. Synthetic data; dummy credentials.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { validatePhishingConfig } = require('../src/routes/policies');

const AT = '2026-10-06T12:00:00.000Z';
const hash = () => crypto.randomBytes(32).toString('hex');

function emailEvent(overrides = {}) {
  const h = overrides.email_message_hash ?? hash();
  return {
    source: 'email',
    url: 'http://198.51.100.23/paypal/webscr/login.php?cmd=*',
    host: '198.51.100.23',
    match_type: 'email_model',
    blocklist_source: null,
    matched_brand: 'paypal',
    notes: 'Email from paypa1-support.example looks like phishing: email_model, display_name_impersonation. Confidence 0.99, risk 95 (critical).',
    occurred_at: AT,
    confidence: 0.99,
    risk_score: 95,
    risk_band: 'critical',
    ml_score: 0.98,
    model_version: 'phish-lr-test',
    feature_version: 'email-v1',
    evidence: [
      { code: 'email_model', weight: 0.88, detail: 'p=0.99' },
      { code: 'reply_to_mismatch', weight: 0.3, detail: 'from paypa1-support.example, replies to collect-desk.example' },
      { code: 'url_ip_host', weight: 0.25, detail: 'host is an IP address' },
    ],
    event_id: crypto.randomUUID(),
    email_sender_domain: 'paypa1-support.example',
    email_subject: 'URGENT: Your account has been suspended - verify within ## hours',
    email_message_hash: h,
    email_model_score: 0.9921,
    email_model_version: 'email-lr-test',
    email_url_count: 2,
    email_attachments: [{ file_name: 'waybill.pdf.exe', extension: 'exe', size: 3000, mime_type: 'application/octet-stream', dangerous: true }],
    ...overrides,
  };
}

describe('email phishing settings (API)', () => {
  test('email keys validate like the browser ones; absent keeps defaults (email off)', () => {
    assert.deepEqual(
      validatePhishingConfig({ email_scanning_enabled: true, email_model_enabled: false, email_url_checks_enabled: true, email_min_confidence: 0.655, email_min_alert_risk: 30 }).value,
      { email_scanning_enabled: true, email_model_enabled: false, email_url_checks_enabled: true, email_min_confidence: 0.66, email_min_alert_risk: 30 },
    );
    assert.deepEqual(validatePhishingConfig({ ml_enabled: true }).value, { ml_enabled: true }); // no email key -> scanning off
    for (const bad of [
      { email_scanning_enabled: 'yes' }, { email_model_enabled: 1 }, { email_min_confidence: 2 }, { email_min_alert_risk: 12.5 },
      { email_min_alert_risk: -1 }, { email_store_bodies: true },
    ]) {
      assert.ok(validatePhishingConfig(bad).error, JSON.stringify(bad));
    }
  });
});

describe('email event validation (API)', () => {
  const v = agents.validatePhishingUrlEventItem;

  test('a full email event, a URL-less email event, and an unchanged browser event', () => {
    assert.equal(v(emailEvent(), 0), null);
    assert.equal(v(emailEvent({ url: null, host: 'paypa1-support.example' }), 0), null);
    assert.equal(v({
      url: 'https://paypa1.com/x', host: 'paypa1.com', browser_process_name: 'msedge', browser_process_id: 1,
      match_type: 'typosquat', matched_brand: 'paypal.com', notes: 'n', occurred_at: AT,
    }, 0), null);
  });

  test('email events never carry browser fields; browser events never carry email fields', () => {
    assert.match(v(emailEvent({ browser_process_name: 'msedge' }), 0), /browser_process/);
    assert.match(v({
      url: 'https://a.example/', host: 'a.example', browser_process_name: 'x', browser_process_id: 1,
      match_type: 'ml', confidence: 0.9, risk_score: 70, risk_band: 'high', notes: 'n', occurred_at: AT, email_subject: 's',
    }, 0), /only for email/);
    assert.match(v({
      url: 'https://a.example/', host: 'a.example', browser_process_name: 'x', browser_process_id: 1,
      match_type: 'email_model', confidence: 0.9, risk_score: 70, risk_band: 'high', notes: 'n', occurred_at: AT,
    }, 0), /only for email/);
  });

  test('email metadata is bounded and shaped', () => {
    assert.match(v(emailEvent({ source: 'smtp' }), 0), /source/);
    assert.match(v(emailEvent({ email_message_hash: 'ABC' }), 0), /email_message_hash/);
    assert.match(v(emailEvent({ email_subject: 'x'.repeat(151) }), 0), /email_subject/);
    assert.match(v(emailEvent({ email_model_score: 1.5 }), 0), /email_model_score/);
    assert.match(v(emailEvent({ email_url_count: -1 }), 0), /email_url_count/);
    assert.match(v(emailEvent({ email_attachments: [{ file_name: 'a', extension: 'exe', size: 1, mime_type: 'x', dangerous: true, content: 'TVqQ' }] }), 0),
      /email_attachments/);
    assert.match(v(emailEvent({ match_type: 'email_model', confidence: null, risk_score: null, risk_band: null }), 0), /confidence is required/);
  });
});

describe('migration 0036 in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;

  before(async () => {
    ({ db } = await createMigratedDb());
    app = express();
    app.use(express.json());
    app.use('/api/agents', agents.router);
  });
  after(async () => {
    await db.close();
  });
  beforeEach(async () => {
    await db.query('begin');
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['phishing_url_events']);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  const post = (events) => {
    const server = app.listen(0);
    return fetch(`http://127.0.0.1:${server.address().port}/api/agents/phishing-url-events`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer t' },
      body: JSON.stringify({ events }),
    }).then(async (r) => ({ status: r.status, body: await r.json() })).finally(() => server.close());
  };

  async function tryQuery(sql, params) {
    await db.query('savepoint s');
    try {
      await db.query(sql, params);
      await db.query('release savepoint s');
      return true;
    } catch {
      await db.query('rollback to savepoint s');
      return false;
    }
  }

  const incidents = async () => (await db.query(
    `select i.source, i.summary, i.policy_id, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id order by i.summary`)).rows;

  test('an email event is stored as metadata and becomes a phishing_email incident', async () => {
    const e = emailEvent();
    const res = await post([e]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    const row = (await db.query(
      `select source, url, host, browser_process_name, browser_process_id, match_type, email_sender_domain, email_subject,
              email_message_hash, email_model_score::text as s, email_model_version, email_url_count, email_attachments, feature_version
       from public.phishing_url_events`)).rows[0];
    assert.deepEqual(row, {
      source: 'email', url: e.url, host: e.host, browser_process_name: null, browser_process_id: null, match_type: 'email_model',
      email_sender_domain: 'paypa1-support.example', email_subject: e.email_subject, email_message_hash: e.email_message_hash,
      s: '0.9921', email_model_version: 'email-lr-test', email_url_count: 2, email_attachments: e.email_attachments,
      feature_version: 'email-v1',
    });
    const [inc] = await incidents();
    assert.equal(inc.source, 'phishing_email');
    assert.equal(inc.severity, 'critical');
    assert.match(inc.summary, /^Phishing email from "paypa1-support\.example" \("URGENT: Your account has been suspended - verify within ## hours"\): scored as phishing by the email classifier -- risk 95 \(critical\), confidence 0\.99\.$/);
  });

  test('feed and look-alike email detections word their incidents accordingly', async () => {
    await post([
      emailEvent({ match_type: 'blocklist', blocklist_source: 'phishtank', matched_brand: null, email_subject: 'Shared document' }),
      emailEvent({ match_type: 'typosquat', matched_brand: 'paypal.com', url: null, host: 'paypa1.com', email_sender_domain: 'paypa1.com', email_subject: null }),
    ]);
    const s = (await incidents()).map((i) => i.summary).join(' | ');
    assert.match(s, /contains a URL on the phishtank live blocklist/);
    assert.match(s, /Phishing email from "paypa1\.com": impersonates "paypal\.com"/);
  });

  test('the same message re-submitted is one row and one incident', async () => {
    const e = emailEvent();
    await post([e]);
    await post([e]);
    assert.equal(Number((await db.query('select count(*) from public.phishing_url_events')).rows[0].count), 1);
    assert.equal((await incidents()).length, 1);
  });

  test('email_min_alert_risk applies to email events; min_alert_risk still applies to browser events', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, phishing_config)
       values ('p', 'detect_phishing_url', true, 'all', '{"min_alert_risk": 10, "email_scanning_enabled": true, "email_min_alert_risk": 80}'::jsonb) returning id`)).rows[0].id;
    const res = await post([
      emailEvent({ policy_id: policyId, risk_score: 70, risk_band: 'high' }),   // below the email minimum: stored, no incident
      emailEvent({ policy_id: policyId, risk_score: 90, risk_band: 'critical' }),
      {
        url: 'https://paypa1.com/', host: 'paypa1.com', browser_process_name: 'msedge', browser_process_id: 1, match_type: 'typosquat',
        matched_brand: 'paypal.com', notes: 'n', occurred_at: AT, confidence: 0.8, risk_score: 60, risk_band: 'high', policy_id: policyId,
        event_id: crypto.randomUUID(),
      },
    ]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(Number((await db.query('select count(*) from public.phishing_url_events')).rows[0].count), 3);
    assert.deepEqual((await incidents()).map((i) => i.source).sort(), ['phishing_email', 'phishing_url']);
  });

  test('the table enforces the source shape', async () => {
    const ins = (cols) => {
      const keys = Object.keys(cols);
      return tryQuery(
        `insert into public.phishing_url_events (endpoint_id, notes, occurred_at, ${keys.join(', ')}) values ($1, 'n', now(), ${keys.map((_, i) => `$${i + 2}`).join(', ')})`,
        [endpointId, ...keys.map((k) => cols[k])],
      );
    };
    const email = { source: 'email', host: 'x.example', match_type: 'typosquat', matched_brand: 'paypal.com', email_message_hash: hash() };
    assert.equal(await ins(email), true);
    assert.equal(await ins({ ...email, browser_process_name: 'msedge' }), false);
    assert.equal(await ins({ ...email, email_message_hash: 'nothex' }), false);
    assert.equal(await ins({ ...email, email_subject: 'x'.repeat(151) }), false);
    assert.equal(await ins({ source: 'browser', host: 'x.example', match_type: 'typosquat', matched_brand: 'paypal.com', url: 'u', browser_process_name: 'b', browser_process_id: 1, email_subject: 's' }), false);
    assert.equal(await ins({ source: 'browser', host: 'x.example', match_type: 'typosquat', matched_brand: 'paypal.com', url: null, browser_process_name: 'b', browser_process_id: 1 }), false);
    assert.equal(await ins({ source: 'browser', host: 'x.example', match_type: 'email_model', confidence: 0.9, risk_score: 70, risk_band: 'high', url: 'u', browser_process_name: 'b', browser_process_id: 1 }), false);
    assert.equal(await ins({ source: 'imap', host: 'x.example', match_type: 'typosquat', matched_brand: 'paypal.com', email_message_hash: hash() }), false);
  });

  test('policies.phishing_config accepts the email keys with their ranges', async () => {
    const ok = (cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, phishing_config) values ('p', 'detect_phishing_url', true, 'all', $1::jsonb)`,
      [JSON.stringify(cfg)]);
    assert.equal(await ok({ email_scanning_enabled: true, email_model_enabled: false, email_url_checks_enabled: true, email_min_confidence: 0.5, email_min_alert_risk: 40 }), true);
    assert.equal(await ok({ ml_enabled: true, min_confidence: 0.2, min_alert_risk: 10 }), true); // 0035 keys still fine
    assert.equal(await ok({ email_min_confidence: 1.5 }), false);
    assert.equal(await ok({ email_min_alert_risk: 33.3 }), false);
    assert.equal(await ok({ email_scanning_enabled: 'on' }), false);
    assert.equal(await ok({ email_store_bodies: true }), false);
  });

  test('existing browser rows keep source = browser', async () => {
    assert.equal(await tryQuery(
      `insert into public.phishing_url_events (endpoint_id, url, host, browser_process_name, browser_process_id, match_type, blocklist_source, notes, occurred_at)
       values ($1, 'u', 'h.example', 'msedge', 1, 'blocklist', 'urlhaus', 'n', now())`, [endpointId]), true);
    assert.equal((await db.query('select source from public.phishing_url_events')).rows[0].source, 'browser');
  });
});
