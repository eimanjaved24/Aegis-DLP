// Migration 0035 and the phishing scoring around it, against the real schema
// (PGlite, every migration applied): the policy's phishing_config (API and
// table checks, delivered in the agent's effective policy), the scored
// phishing event fields, 'ml' detections, risk-band alert severity,
// min_alert_risk, idempotent re-sends, older agents' unscored rows, and
// scored URL findings on clipboard events. Synthetic data; dummy credentials.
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
const { validateClipboardEventItem } = require('../src/lib/textFindingEvents');

const AT = '2026-10-06T12:00:00.000Z';

async function withServer(app, fn) {
  const server = app.listen(0);
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

const band = (r) => (r >= 75 ? 'critical' : r >= 50 ? 'high' : r >= 25 ? 'medium' : 'low');

// What the agent sends for a synthetic detection (PhishingAnalyzer output).
function phishingEvent(overrides = {}) {
  const risk = overrides.risk_score ?? 83;
  return {
    url: 'https://paypa1-login.example/signin?session=SYNTHETIC',
    host: 'paypa1-login.example',
    browser_process_name: 'msedge',
    browser_process_id: 4242,
    match_type: 'blocklist',
    blocklist_source: 'phishtank',
    matched_brand: null,
    notes: "Host 'paypa1-login.example' matches the phishtank live blocklist. Confidence 0.99, risk 83 (critical).",
    occurred_at: AT,
    confidence: 0.99,
    risk_score: risk,
    risk_band: band(risk),
    ml_score: 0.9731,
    model_version: 'phish-lr-test',
    feature_version: 'lexical-v1',
    evidence: [
      { code: 'threat_feed:phishtank', weight: 0.99, detail: 'URL listed' },
      { code: 'brand_impersonation', weight: 0.3, detail: 'paypal' },
    ],
    event_id: crypto.randomUUID(),
    ...overrides,
  };
}

describe('phishing_config validation (API)', () => {
  test('absent/null/empty means defaults: nothing stored', () => {
    assert.deepEqual(validatePhishingConfig(undefined), { value: null });
    assert.deepEqual(validatePhishingConfig(null), { value: null });
    assert.deepEqual(validatePhishingConfig({}), { value: null });
  });

  test('valid settings are kept (confidence to 2 decimals)', () => {
    assert.deepEqual(
      validatePhishingConfig({ ml_enabled: false, phishtank_enabled: true, min_confidence: 0.755, min_alert_risk: 50 }).value,
      { ml_enabled: false, phishtank_enabled: true, min_confidence: 0.76, min_alert_risk: 50 },
    );
  });

  test('out-of-range, wrong-type and unknown settings are rejected', () => {
    for (const bad of [
      { min_confidence: 1.5 }, { min_confidence: -0.1 }, { min_confidence: '0.5' }, { min_confidence: Infinity },
      { min_alert_risk: 101 }, { min_alert_risk: -1 }, { min_alert_risk: 50.5 }, { min_alert_risk: '50' },
      { ml_enabled: 'yes' }, { phishtank_enabled: 1 }, { block_navigation: true }, [], 'x',
    ]) {
      assert.ok(validatePhishingConfig(bad).error, JSON.stringify(bad));
    }
  });
});

describe('phishing event validation (API)', () => {
  const v = agents.validatePhishingUrlEventItem;

  test('a scored event, an ml event, and an older unscored event are accepted', () => {
    assert.equal(v(phishingEvent(), 0), null);
    assert.equal(v(phishingEvent({ match_type: 'ml', blocklist_source: null, matched_brand: 'paypal', risk_score: 62, risk_band: 'high' }), 0), null);
    const legacy = phishingEvent();
    for (const k of ['confidence', 'risk_score', 'risk_band', 'ml_score', 'model_version', 'feature_version', 'evidence', 'event_id']) delete legacy[k];
    assert.equal(v(legacy, 0), null);
  });

  test('scores must come together, in range, with the matching band', () => {
    assert.match(v(phishingEvent({ risk_score: null }), 0), /together/);
    assert.match(v(phishingEvent({ confidence: 1.2 }), 0), /confidence/);
    assert.match(v(phishingEvent({ risk_score: 101, risk_band: 'critical' }), 0), /risk_score/);
    assert.match(v(phishingEvent({ risk_score: 30, risk_band: 'critical' }), 0), /risk_band/);
    assert.match(v(phishingEvent({ ml_score: 2 }), 0), /ml_score/);
  });

  test('an ml event needs a confidence and no feed source', () => {
    assert.match(v(phishingEvent({ match_type: 'ml', blocklist_source: 'urlhaus' }), 0), /blocklist_source/);
    assert.match(v(phishingEvent({ match_type: 'ml', blocklist_source: null, confidence: null, risk_score: null, risk_band: null }), 0),
      /confidence is required/);
  });

  test('a suspicious address is accepted from the browser only, always with a confidence', () => {
    const warn = (o) => phishingEvent({ match_type: 'ml_suspicious', blocklist_source: null, confidence: 0.3, risk_score: 20, ...o });
    assert.equal(v(warn(), 0), null);
    assert.match(v(warn({ blocklist_source: 'urlhaus' }), 0), /blocklist_source/);
    assert.match(v(warn({ confidence: null, risk_score: null, risk_band: null }), 0), /confidence is required/);
    assert.match(v(warn({ source: 'email', browser_process_name: null, browser_process_id: null, email_message_hash: 'a'.repeat(64) }), 0), /only for browser events/);
  });

  test('evidence is bounded structured data, not free text', () => {
    assert.match(v(phishingEvent({ evidence: 'url=https://x' }), 0), /evidence/);
    assert.match(v(phishingEvent({ evidence: [{ code: 'Bad Code', weight: 0.2 }] }), 0), /evidence/);
    assert.match(v(phishingEvent({ evidence: [{ code: 'ip_host', weight: 3 }] }), 0), /evidence/);
    assert.match(v(phishingEvent({ evidence: [{ code: 'ip_host', weight: 0.2, url: 'https://x' }] }), 0), /evidence/);
    assert.match(v(phishingEvent({ evidence: Array.from({ length: 17 }, () => ({ code: 'ip_host', weight: 0.1 })) }), 0), /evidence/);
    assert.match(v(phishingEvent({ evidence: [{ code: 'ip_host', weight: 0.1, detail: 'x'.repeat(121) }] }), 0), /evidence/);
  });

  test('event_id and policy_id must be ids', () => {
    assert.match(v(phishingEvent({ event_id: 'nope' }), 0), /event_id/);
    assert.match(v(phishingEvent({ policy_id: 'nope' }), 0), /policy_id/);
  });

  test('clipboard URL findings may carry the same scores, and ml', () => {
    const finding = (o) => ({
      event_type: 'copy', content_kind: 'text', finding_kind: 'phishing_url', host: 'paypa1.com',
      match_type: 'typosquat', matched_brand: 'paypal.com', windows_session_id: 1, user_name: 'CORP\\alice',
      occurred_at: AT, ...o,
    });
    assert.equal(validateClipboardEventItem(finding({}), 0), null); // unscored, as older agents send
    assert.equal(validateClipboardEventItem(finding({ confidence: 0.83, risk_score: 68 }), 0), null);
    assert.equal(validateClipboardEventItem(finding({ match_type: 'ml', matched_brand: null, confidence: 0.9, risk_score: 70 }), 0), null);
    assert.match(validateClipboardEventItem(finding({ confidence: 0.83 }), 0), /together/);
    assert.match(validateClipboardEventItem(finding({ match_type: 'ml', matched_brand: null }), 0), /confidence is required/);
  });
});

describe('migration 0035 in PostgreSQL', () => {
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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['phishing_url_events', 'clipboard_events']);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  const post = (route, events) => withServer(app, async (base) => {
    const res = await fetch(`${base}/api/agents/${route}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' },
      body: JSON.stringify({ events }),
    });
    return { status: res.status, body: await res.json() };
  });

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

  async function phishingPolicy(config) {
    return (await db.query(
      `insert into public.policies (name, type, enabled, target_type, phishing_config) values ('p', 'detect_phishing_url', true, 'all', $1::jsonb) returning id`,
      [config === undefined ? null : JSON.stringify(config)],
    )).rows[0].id;
  }

  const alerts = async () => (await db.query(
    `select i.summary, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.source in ('phishing_url', 'clipboard') order by i.created_at, i.summary`)).rows;

  test('scored events are stored as sent and alert by risk band', async () => {
    const events = [
      phishingEvent({ risk_score: 83 }),
      phishingEvent({ match_type: 'typosquat', blocklist_source: null, matched_brand: 'paypal.com', confidence: 0.8, risk_score: 66 }),
      phishingEvent({ match_type: 'ml', blocklist_source: null, matched_brand: null, confidence: 0.46, risk_score: 33 }),
      phishingEvent({ match_type: 'ml', blocklist_source: null, matched_brand: null, confidence: 0.3, risk_score: 21 }),
    ];
    const res = await post('phishing-url-events', events);
    assert.equal(res.status, 200, JSON.stringify(res.body));

    const rows = (await db.query(
      `select match_type, confidence::text as c, risk_score, risk_band, ml_score::text as ml, model_version, feature_version, evidence, event_id
       from public.phishing_url_events order by risk_score desc`)).rows;
    assert.equal(rows.length, 4);
    assert.deepEqual(rows[0], {
      match_type: 'blocklist', c: '0.99', risk_score: 83, risk_band: 'critical', ml: '0.9731',
      model_version: 'phish-lr-test', feature_version: 'lexical-v1', evidence: events[0].evidence, event_id: events[0].event_id,
    });
    assert.deepEqual((await alerts()).map((a) => a.severity).sort(), ['critical', 'info', 'warning', 'warning']);
    const summaries = (await alerts()).map((a) => a.summary).join(' | ');
    assert.match(summaries, /matches the phishtank live blocklist -- risk 83 \(critical\), confidence 0\.99\./);
    assert.match(summaries, /scored as phishing by the URL classifier -- risk 21 \(low\)/);
  });

  test('older agents\' unscored events still store and alert as warning (0025 behavior)', async () => {
    const legacy = phishingEvent({ blocklist_source: 'urlhaus' });
    for (const k of ['confidence', 'risk_score', 'risk_band', 'ml_score', 'model_version', 'feature_version', 'evidence', 'event_id']) delete legacy[k];
    assert.equal((await post('phishing-url-events', [legacy, legacy])).status, 200);
    const a = await alerts();
    assert.equal(a.length, 2); // no event_id: both stored, as before
    assert.ok(a.every((x) => x.severity === 'warning'));
    assert.match(a[0].summary, /matches the urlhaus live blocklist\.$/);
  });

  test('a re-sent batch creates no duplicate row, incident or alert', async () => {
    const batch = [phishingEvent(), phishingEvent({ risk_score: 60, risk_band: 'high' })];
    assert.equal((await post('phishing-url-events', batch)).status, 200);
    assert.equal((await post('phishing-url-events', [...batch, phishingEvent()])).status, 200);
    assert.equal(Number((await db.query('select count(*) from public.phishing_url_events')).rows[0].count), 3);
    assert.equal((await alerts()).length, 3);
  });

  test('a suspicious address is stored without an incident or alert; the migration can run again', async () => {
    const fs = require('node:fs');
    const path = require('node:path');
    await db.exec(fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0089_phishing_suspicious_level.sql'), 'utf8'));
    const res = await post('phishing-url-events', [
      phishingEvent({ match_type: 'ml_suspicious', blocklist_source: null, confidence: 0.3, risk_score: 20 }),
      phishingEvent({ match_type: 'ml', blocklist_source: null, confidence: 0.9, risk_score: 70 }),
    ]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(Number((await db.query('select count(*) from public.phishing_url_events')).rows[0].count), 2);
    assert.equal((await alerts()).length, 1, 'only the detection alerts');
  });

  test('min_alert_risk: below it the event is stored without an incident; at or above it alerts', async () => {
    const policyId = await phishingPolicy({ min_alert_risk: 50 });
    const res = await post('phishing-url-events', [
      phishingEvent({ policy_id: policyId, risk_score: 49, risk_band: 'medium' }),
      phishingEvent({ policy_id: policyId, risk_score: 50, risk_band: 'high' }),
      phishingEvent({ risk_score: 10, risk_band: 'low' }), // no policy named: no threshold
    ]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    assert.equal(Number((await db.query('select count(*) from public.phishing_url_events')).rows[0].count), 3);
    const a = await alerts();
    assert.equal(a.length, 2);
    assert.deepEqual(a.map((x) => x.severity).sort(), ['info', 'warning']);
    const policyIncidents = await db.query('select count(*) from public.incidents where policy_id = $1', [policyId]);
    assert.equal(Number(policyIncidents.rows[0].count), 1);
  });

  test('the table rejects inconsistent scores and unknown match types', async () => {
    const base = `insert into public.phishing_url_events (endpoint_id, url, host, browser_process_name, browser_process_id, match_type,
      blocklist_source, matched_brand, notes, occurred_at, confidence, risk_score, risk_band, evidence)
      values ($1, 'u', 'h.example', 'msedge', 1, $2, $3, $4, 'n', now(), $5, $6, $7, $8::jsonb)`;
    const ok = (mt, src, brand, c, r, b, ev = null) => tryQuery(base, [endpointId, mt, src, brand, c, r, b, ev]);
    assert.equal(await ok('ml', null, null, 0.9, 70, 'high'), true);
    assert.equal(await ok('ml', null, null, null, null, null), false); // ml always scored
    assert.equal(await ok('ml', 'urlhaus', null, 0.9, 70, 'high'), false);
    assert.equal(await ok('ml_suspicious', null, null, 0.3, 20, 'low'), true);
    assert.equal(await ok('ml_suspicious', null, null, null, null, null), false);
    assert.equal(await ok('blocklist', 'urlhaus', null, 0.9, 70, 'critical'), false); // wrong band
    assert.equal(await ok('blocklist', 'urlhaus', null, 0.9, null, null), false); // half-scored
    assert.equal(await ok('blocklist', 'urlhaus', null, 1.5, 70, 'high'), false);
    assert.equal(await ok('heuristic', null, null, 0.9, 70, 'high'), false);
    assert.equal(await ok('blocklist', 'urlhaus', null, 0.9, 70, 'high', JSON.stringify({ not: 'an array' })), false);
    assert.equal(await ok('blocklist', 'urlhaus', null, 0.9, 70, 'high', JSON.stringify([{ detail: 'x'.repeat(9000) }])), false);
  });

  test('policies.phishing_config: shape and ranges, detect_phishing_url only', async () => {
    const ins = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, phishing_config, discovery_config) values ('p', $1, true, 'all', $2::jsonb, $3::jsonb)`,
      [type, cfg === null ? null : JSON.stringify(cfg), type === 'pii_discovery' ? '{}' : null]);
    assert.equal(await ins('detect_phishing_url', null), true);
    assert.equal(await ins('detect_phishing_url', {}), true);
    assert.equal(await ins('detect_phishing_url', { ml_enabled: false, phishtank_enabled: true, min_confidence: 0.6, min_alert_risk: 40 }), true);
    assert.equal(await ins('detect_phishing_url', { min_confidence: 1.1 }), false);
    assert.equal(await ins('detect_phishing_url', { min_alert_risk: 40.5 }), false);
    assert.equal(await ins('detect_phishing_url', { min_alert_risk: 101 }), false);
    assert.equal(await ins('detect_phishing_url', { ml_enabled: 'yes' }), false);
    assert.equal(await ins('detect_phishing_url', [1]), false);
    assert.equal(await ins('block_usb_storage', { ml_enabled: true }), false);
  });

  test('scored and ml URL findings on clipboard events alert by band', async () => {
    const base = {
      event_type: 'copy', content_kind: 'text', finding_kind: 'phishing_url', windows_session_id: 1,
      user_name: 'CORP\\alice', occurred_at: AT,
    };
    const res = await post('clipboard-events', [
      { ...base, host: 'paypa1.com', match_type: 'typosquat', matched_brand: 'paypal.com', confidence: 0.94, risk_score: 82 },
      { ...base, host: 'login-verify.example', match_type: 'ml', confidence: 0.9, risk_score: 40 },
      { ...base, host: 'bad.example', match_type: 'blocklist', blocklist_source: 'urlhaus' }, // unscored
    ]);
    assert.equal(res.status, 200, JSON.stringify(res.body));
    const a = await alerts();
    assert.deepEqual(a.map((x) => x.severity).sort(), ['critical', 'warning', 'warning']);
    assert.ok(a.some((x) => /scored as phishing by the URL classifier\), risk 40/.test(x.summary)));
  });

  test('the agent receives phishing_config in its effective policy; a change gives a new hash', async () => {
    const policyId = await phishingPolicy({ ml_enabled: false, min_confidence: 0.5 });
    await db.query("update public.policies set updated_at = $1 where id = $2", [AT, policyId]);
    const original = supabase.from;
    const chain = (result) => {
      const c = { select: () => c, eq: () => c, maybeSingle: () => Promise.resolve(result) };
      return c;
    };
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') return chain({ data: { endpoint_id: endpointId }, error: null });
      if (table === 'endpoints') return chain({ data: { id: endpointId, group_id: null }, error: null });
      if (table === 'policies') return { select: async () => ({ data: (await db.query('select * from public.policies')).rows, error: null }) };
      throw new Error(`unexpected supabase.from("${table}")`);
    };
    try {
      const get = () => withServer(app, async (b) => (await fetch(`${b}/api/agents/policy`, {
        headers: { authorization: 'Bearer test-token' },
      })).json());
      const first = await get();
      const p = first.policies.find((x) => x.id === policyId);
      assert.deepEqual(p.phishing_config, { ml_enabled: false, min_confidence: 0.5 });
      assert.equal(first.policies.find((x) => x.type !== 'detect_phishing_url')?.phishing_config ?? null, null);

      await db.query("update public.policies set phishing_config = '{\"min_confidence\": 0.7}', updated_at = $1 where id = $2",
        ['2026-10-06T13:00:00.000Z', policyId]);
      const second = await get();
      assert.equal(second.policies.find((x) => x.id === policyId).phishing_config.min_confidence, 0.7);
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});
