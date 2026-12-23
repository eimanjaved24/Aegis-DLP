// Clipboard security (migration 0037) against the real schema (PGlite, every
// migration applied): clipboard_config validation (API and table), the
// clipboard-security event shape (API and table), idempotent ingest through
// the agent route, incident/alert conversion by risk band, delivery of
// clipboard_config in the agent's effective policy -- all with NO
// pii_discovery policy present. Synthetic data; dummy credentials.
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
const { validatePolicyInput } = require('../src/routes/policies');
const { validateClipboardConfig, normalizeAppName, CLIPBOARD_DETECTORS } = require('../src/lib/clipboardSecurity');
const { validateClipboardEventItem, toClipboardRow } = require('../src/lib/textFindingEvents');

const AT = '2026-10-07T09:00:00.000Z';
const CARD_DIGITS = '4532015112830366'; // synthetic, Luhn-valid

// What the agent sends for a synthetic sensitive copy (ClipboardEventItem.ForOperation).
function clipboardEvent(overrides = {}) {
  return {
    event_id: crypto.randomUUID(),
    event_type: 'copy',
    content_kind: 'text',
    finding_kind: 'clipboard',
    detection_type: null,
    rule_name: null,
    masked_value: null,
    confidence: 0.95,
    risk_score: 49,
    has_checksum: false,
    checksum_valid: false,
    host: null,
    match_type: null,
    blocklist_source: null,
    matched_brand: null,
    file_name: null,
    destination_process: null,
    destination_label: null,
    windows_session_id: 2,
    user_name: 'CORP\\alice',
    policy_id: null,
    occurred_at: AT,
    text_type: 'card',
    sensitivity: 'restricted',
    primary_detector: 'card_number',
    findings: [
      { detector: 'card_number', category: 'financial', confidence: 0.95, masked_value: '**** **** **** 0366', reason: 'Luhn-valid card number' },
    ],
    risk_band: 'medium',
    risk_reasons: [{ code: 'content:card_number', points: 49 }],
    decision: 'logged',
    decision_reason: 'copy',
    destination_category: null,
    paste_method: null,
    policy_hash: 'resolved-hash-1',
    content_meta: {
      size_chars: 24, truncated: false, text_source: 'unicode', extraction_status: 'ok', format_count: 3,
      has_html: false, has_rtf: false, file_count: 0, file_extensions: null, file_names: null,
      image_format: null, image_width: null, image_height: null, image_bytes: null,
    },
    ...overrides,
  };
}

const blockedPaste = (overrides = {}) => clipboardEvent({
  event_type: 'paste_blocked', decision: 'blocked', decision_reason: 'blocked_app',
  destination_process: 'slack.exe', destination_label: 'Slack', destination_category: 'messaging', paste_method: 'keyboard',
  risk_score: 84, risk_band: 'critical',
  risk_reasons: [{ code: 'content:card_number', points: 49 }, { code: 'operation:paste_blocked', points: 15 }, { code: 'destination:blocked_app', points: 20 }],
  ...overrides,
});

// ---------------------------------------------------------------------------
// clipboard_config (API)
// ---------------------------------------------------------------------------

describe('clipboard_config validation (API)', () => {
  test('absent / null / empty means defaults: nothing stored', () => {
    assert.deepEqual(validateClipboardConfig(undefined), { value: null });
    assert.deepEqual(validateClipboardConfig(null), { value: null });
    assert.deepEqual(validateClipboardConfig({}), { value: null });
  });

  test('a full valid config is normalized', () => {
    const { value, error } = validateClipboardConfig({
      detectors: ['card_number', 'api_key', 'card_number'],
      min_confidence: 0.654,
      min_risk: 30,
      handling: { financial: 'block', identity: 'log', images: 'ignore' },
      paste_block_mode: 'listed_apps_only',
      allowed_apps: ['Code.exe', 'C:\\Program Files\\Microsoft VS Code\\Code.exe'],
      blocked_apps: ['slack', 'WhatsApp.exe'],
      include_file_names: false,
      paste_enforcement: 'keyboard',
    });
    assert.equal(error, undefined);
    assert.deepEqual(value, {
      detectors: ['card_number', 'api_key'],
      min_confidence: 0.65,
      min_risk: 30,
      handling: { financial: 'block', identity: 'log', images: 'ignore' },
      paste_block_mode: 'listed_apps_only',
      paste_enforcement: 'keyboard',
      allowed_apps: ['code.exe'],
      blocked_apps: ['slack.exe', 'whatsapp.exe'],
      include_file_names: false,
    });
  });

  test('invalid values are rejected with a specific message', () => {
    const bad = [
      [[], 'clipboard_config must be an object'],
      [{ ocr: true }, 'clipboard_config.ocr is not a recognized setting'],
      [{ detectors: ['passport_number'] }, 'invalid value'],
      [{ detectors: [] }, 'at least one detector'],
      [{ min_confidence: 1.5 }, 'between 0 and 1'],
      [{ min_risk: 50.5 }, 'integer between 0 and 100'],
      [{ handling: { pii: 'block' } }, 'unknown category'],
      [{ handling: { financial: 'quarantine' } }, 'must be one of'],
      [{ paste_block_mode: 'sometimes' }, 'must be one of'],
      [{ blocked_apps: 'slack.exe' }, 'must be an array'],
      [{ blocked_apps: ['Slack - #general'] }, 'invalid executable name'],
      [{ allowed_apps: ['<script>.exe'] }, 'invalid executable name'],
      [{ blocked_apps: Array.from({ length: 201 }, (_, i) => `a${i}.exe`) }, 'at most 200'],
      [{ include_file_names: 'yes' }, 'must be a boolean'],
      [{ paste_enforcement: 'ole' }, 'must be one of'],
    ];
    for (const [cfg, message] of bad) {
      const { error } = validateClipboardConfig(cfg);
      assert.ok(error && error.includes(message), `${JSON.stringify(cfg).slice(0, 60)} -> ${error}`);
    }
  });

  test('app names are executable names only (never titles or paths)', () => {
    assert.equal(normalizeAppName('C:\\Windows\\System32\\cmd.exe'), 'cmd.exe');
    assert.equal(normalizeAppName('POWERSHELL'), 'powershell.exe');
    assert.equal(normalizeAppName('unknown'), null);
    assert.equal(normalizeAppName('Inbox - Outlook'), 'inbox - outlook.exe'); // syntactically an exe name...
    assert.equal(normalizeAppName('Report: Q3 (final)'), null); // ...but punctuation of titles is refused
  });

  test('clipboard_config only on the two clipboard policy types, independent of pii_discovery', async () => {
    const base = { name: 'Clipboard', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_clipboard', clipboard_config: { min_risk: 10 } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_sensitive_clipboard', clipboard_config: { blocked_apps: ['chrome.exe'] } }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'pii_discovery', discovery_config: { location_types: ['desktop'], detectors: ['iban'] }, clipboard_config: { min_risk: 10 } }),
      /only be set on a monitor_clipboard or block_sensitive_clipboard/);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_clipboard', clipboard_config: { min_risk: -1 } }), /min_risk/);
  });

  test('the detector list matches the agent and the migration', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const detectorSource = fs.readFileSync(path.join(__dirname, '../../../agent/Services/ClipboardSensitiveDetector.cs'), 'utf8');
    const agentList = [...detectorSource.matchAll(/public const string \w+ = "([a-z_]+)";/g)].map((m) => m[1])
      .filter((d) => !['credentials', 'secrets', 'financial', 'identity', 'authentication', 'urls', 'files', 'images', 'other'].includes(d));
    assert.deepEqual([...agentList].sort(), [...CLIPBOARD_DETECTORS].sort());
    const migration = fs.readFileSync(path.join(__dirname, '../../supabase/migrations/0037_clipboard_security.sql'), 'utf8');
    for (const d of CLIPBOARD_DETECTORS) assert.ok(migration.includes(`'${d}'`), d);
  });
});

// ---------------------------------------------------------------------------
// clipboard-security events (API)
// ---------------------------------------------------------------------------

describe('clipboard-security event validation (API)', () => {
  test('copy, allowed paste and blocked paste are accepted', () => {
    assert.equal(validateClipboardEventItem(clipboardEvent(), 0), null);
    assert.equal(validateClipboardEventItem(blockedPaste(), 0), null);
    assert.equal(validateClipboardEventItem(clipboardEvent({
      event_type: 'paste', decision: 'allowed', decision_reason: 'blocking_off', destination_process: 'notepad.exe',
      destination_category: 'office', paste_method: 'clipboard_read',
    }), 0), null);
  });

  test('older agents\' single-finding rows are still accepted and may not carry the new fields', () => {
    const legacy = {
      event_type: 'copy', content_kind: 'text', finding_kind: 'pii', detection_type: 'card_number',
      masked_value: '4111 **** **** 1111', confidence: 0.95, risk_score: 90, has_checksum: true, checksum_valid: true, occurred_at: AT,
    };
    assert.equal(validateClipboardEventItem(legacy, 0), null);
    assert.match(validateClipboardEventItem({ ...legacy, risk_band: 'high' }, 0), /risk_band must not be set for a pii finding/);
    assert.match(validateClipboardEventItem({ ...legacy, content_kind: 'html' }, 0), /content_kind must be one of: text, files/);
  });

  test('raw content can never be sent', () => {
    const cases = [
      [{ text: CARD_DIGITS }, 'text is not an accepted field'],
      [{ clipboard_text: 'x' }, 'not an accepted field'],
      [{ window_title: 'Payroll.xlsx - Excel' }, 'not an accepted field'],
      [{ masked_value: CARD_DIGITS }, 'masked_value must not be set'],
      [{ findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: CARD_DIGITS, reason: 'x' }] }, 'masked string'],
      [{ findings: [{ detector: 'password', category: 'credentials', confidence: 0.9, masked_value: 'Hunter2!', reason: 'x' }] }, 'masked string'],
      [{ findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: '****', reason: 'x', raw: CARD_DIGITS }] }, 'exactly'],
      [{ content_meta: { size_chars: 3, preview: 'abc' } }, 'content_meta.preview is not an accepted field'],
      [{ content_meta: { file_names: ['C:\\Users\\alice\\payroll.xlsx'] } }, 'no paths'],
    ];
    for (const [overrides, message] of cases) {
      const err = validateClipboardEventItem(clipboardEvent(overrides), 0);
      assert.ok(err && err.includes(message), `${JSON.stringify(overrides).slice(0, 60)} -> ${err}`);
    }
  });

  test('shape rules: decisions per operation, destinations only on pastes, ids, ranges', () => {
    const cases = [
      [{ event_id: 'not-a-uuid' }, 'event_id must be a uuid'],
      [{ decision: 'blocked' }, 'decision must be "logged"'],
      [{ decision_reason: 'blocked_app' }, 'decision_reason must be one of: copy'],
      [{ destination_process: 'slack.exe' }, 'must not be set for a copy event'],
      [{ primary_detector: 'iban' }, 'primary_detector must be one of the findings'],
      [{ primary_detector: 'passport_number' }, 'not a clipboard detector'],
      [{ findings: [] }, '1 to 50 findings'],
      [{ risk_score: 101 }, 'risk_score'],
      [{ risk_band: 'severe' }, 'risk_band'],
      [{ risk_reasons: [{ code: 'free text here', points: 5 }] }, 'risk_reasons[0]'],
      [{ sensitivity: 'secret' }, 'sensitivity'],
      [{ content_kind: 'ole' }, 'content_kind'],
      [{ text_type: 'novel' }, 'text_type'],
    ];
    for (const [overrides, message] of cases) {
      const err = validateClipboardEventItem(clipboardEvent(overrides), 0);
      assert.ok(err && err.includes(message), `${JSON.stringify(overrides).slice(0, 60)} -> ${err}`);
    }
    assert.match(validateClipboardEventItem(blockedPaste({ decision_reason: 'allowed_app' }), 0), /decision_reason must be one of: blocked_app/);
    assert.match(validateClipboardEventItem(blockedPaste({ paste_method: 'drag_drop' }), 0), /paste_method/);
    assert.match(validateClipboardEventItem(blockedPaste({ destination_category: 'unknown_cat' }), 0), /destination_category/);
  });

  test('legacy and clipboard rows map to the same column set', () => {
    const legacy = toClipboardRow('e', {
      event_type: 'copy', content_kind: 'text', finding_kind: 'pii', detection_type: 'iban', masked_value: 'GB** ****', confidence: 0.9,
      risk_score: 60, occurred_at: AT,
    });
    const modern = toClipboardRow('e', clipboardEvent());
    assert.deepEqual(Object.keys(legacy).sort(), Object.keys(modern).sort());
  });
});

// ---------------------------------------------------------------------------
// Migration 0037 in PostgreSQL
// ---------------------------------------------------------------------------

describe('migration 0037 in PostgreSQL', () => {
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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['clipboard_events']);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  async function withServer(fn) {
    const server = app.listen(0);
    try {
      return await fn(`http://127.0.0.1:${server.address().port}`);
    } finally {
      server.close();
    }
  }

  const post = (events) => withServer(async (base) => {
    const res = await fetch(`${base}/api/agents/clipboard-events`, {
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

  const rows = async () => (await db.query(
    `select * from public.clipboard_events where endpoint_id = $1 order by occurred_at, event_type`, [endpointId])).rows;
  const alerts = async () => (await db.query(
    `select i.summary, i.action_taken, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.endpoint_id = $1 and i.source = 'clipboard' order by a.severity, i.summary`, [endpointId])).rows;
  const piiPolicies = async () => (await db.query(`select count(*)::int n from public.policies where type = 'pii_discovery'`)).rows[0].n;

  test('with no pii_discovery policy: a copy and a blocked paste are stored, incidentized and alert by risk band', async () => {
    assert.equal(await piiPolicies(), 0);
    const copy = clipboardEvent();
    const paste = blockedPaste({ occurred_at: '2026-10-07T09:00:05.000Z' });
    const r = await post([copy, paste]);
    assert.deepEqual([r.status, r.body], [200, { ok: true, inserted: 2 }]);

    const stored = await rows();
    assert.equal(stored.length, 2);
    assert.equal(stored[0].finding_kind, 'clipboard');
    assert.equal(stored[0].primary_detector, 'card_number');
    assert.deepEqual(stored[0].findings, copy.findings);
    assert.equal(stored[1].decision, 'blocked');
    assert.equal(stored[1].destination_category, 'messaging');
    assert.equal(stored[1].policy_hash, 'resolved-hash-1');
    const json = JSON.stringify(stored);
    assert.ok(!json.includes(CARD_DIGITS));

    const a = await alerts();
    assert.equal(a.length, 2);
    const blocked = a.find((x) => x.action_taken === 'blocked');
    assert.equal(blocked.severity, 'critical');
    assert.match(blocked.summary, /^Paste into Slack was blocked: card number \[restricted, risk 84 critical, blocked app\]\.$/);
    const logged = a.find((x) => x.action_taken === 'logged');
    assert.equal(logged.severity, 'warning');
    assert.match(logged.summary, /^Sensitive content copied to the clipboard: card number \[restricted, risk 49 medium\]\.$/);
  });

  test('a low-risk copy alerts as info; a low-risk blocked paste is at least warning', async () => {
    await post([
      clipboardEvent({ risk_score: 12, risk_band: 'low', primary_detector: 'email', text_type: 'email', sensitivity: 'confidential',
        findings: [{ detector: 'email', category: 'identity', confidence: 0.6, masked_value: 'z***@example-corp.test', reason: 'email address' }],
        risk_reasons: [{ code: 'content:email', points: 12 }] }),
      blockedPaste({ risk_score: 20, risk_band: 'low', decision_reason: 'default_block' }),
    ]);
    const severities = (await alerts()).map((x) => x.severity).sort();
    assert.deepEqual(severities, ['info', 'warning']);
  });

  test('an event under a deleted policy is stored without the policy; the batch is not refused', async () => {
    const { rows: [pol] } = await db.query(
      `insert into public.policies (name, type, enabled, target_type) values ('clip', 'block_sensitive_clipboard', true, 'all') returning id`);
    const deleted = crypto.randomUUID();
    const r = await post([clipboardEvent({ policy_id: deleted }), blockedPaste({ policy_id: pol.id })]);
    assert.deepEqual([r.status, r.body], [200, { ok: true, inserted: 2 }]);
    const stored = await rows();
    assert.deepEqual(stored.map((x) => x.policy_id), [null, pol.id]);
  });

  test('a re-sent batch creates no duplicate row, incident or alert', async () => {
    const batch = [clipboardEvent(), blockedPaste()];
    assert.equal((await post(batch)).status, 200);
    assert.equal((await post(batch)).status, 200);
    assert.equal((await rows()).length, 2);
    assert.equal((await alerts()).length, 2);
  });

  test('a batch mixing an older agent\'s row and clipboard rows is stored', async () => {
    const legacy = {
      event_type: 'copy', content_kind: 'text', finding_kind: 'pii', detection_type: 'iban', masked_value: 'GB02**************6820',
      confidence: 0.9, risk_score: 70, occurred_at: AT,
    };
    const r = await post([legacy, clipboardEvent()]);
    assert.deepEqual([r.status, r.body], [200, { ok: true, inserted: 2 }]);
  });

  test('the table refuses unmasked findings, free-form JSON and inconsistent decisions', async () => {
    const insert = (row) => {
      const full = { ...toClipboardRow(endpointId, clipboardEvent()), ...row };
      const cols = Object.keys(full);
      return tryQuery(
        `insert into public.clipboard_events (${cols.join(', ')}) values (${cols.map((c, i) => (['findings', 'risk_reasons', 'content_meta'].includes(c) ? `$${i + 1}::jsonb` : `$${i + 1}`)).join(', ')})`,
        cols.map((c) => (['findings', 'risk_reasons', 'content_meta'].includes(c) && full[c] !== null ? JSON.stringify(full[c]) : full[c])),
      );
    };
    assert.equal(await insert({}), true);
    assert.equal(await insert({ event_id: crypto.randomUUID(), findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: CARD_DIGITS, reason: 'x' }] }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: '****', reason: 'x', text: 'raw' }] }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), findings: { text: 'raw clipboard' } }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), findings: [] }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), risk_reasons: [{ code: 'free text', points: 1 }] }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), content_meta: ['x'] }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), decision: 'blocked' }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), masked_value: '****' }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), file_name: 'a.txt' }), false);
    assert.equal(await insert({ event_id: crypto.randomUUID(), destination_process: 'slack.exe' }), false); // on a copy
    assert.equal(await insert({ event_id: null }), false);
    // older rows can't carry the new columns
    assert.equal(await tryQuery(
      `insert into public.clipboard_events (endpoint_id, event_type, content_kind, finding_kind, detection_type, masked_value, confidence, risk_score, occurred_at, risk_band)
       values ($1, 'copy', 'text', 'pii', 'iban', 'GB** ****', 0.9, 60, now(), 'high')`, [endpointId]), false);
  });

  test('policies.clipboard_config: shape enforced in the table, clipboard types only', async () => {
    const ins = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, clipboard_config, discovery_config) values ('c', $1, true, 'all', $2::jsonb, $3::jsonb)`,
      [type, JSON.stringify(cfg), type === 'pii_discovery' ? '{}' : null]);
    assert.equal(await ins('monitor_clipboard', { detectors: ['card_number'], min_confidence: 0.6, min_risk: 20, handling: { financial: 'block' } }), true);
    assert.equal(await ins('block_sensitive_clipboard', { paste_block_mode: 'listed_apps_only', blocked_apps: ['slack.exe'], allowed_apps: [], paste_enforcement: 'keyboard' }), true);
    assert.equal(await ins('pii_discovery', { min_risk: 20 }), false);
    assert.equal(await ins('monitor_clipboard', { detectors: ['passport_number'] }), false);
    assert.equal(await ins('monitor_clipboard', { min_risk: 20.5 }), false);
    assert.equal(await ins('monitor_clipboard', { handling: { financial: 'quarantine' } }), false);
    assert.equal(await ins('monitor_clipboard', { blocked_apps: ['Slack - #general'] }), false);
    assert.equal(await ins('monitor_clipboard', { anything: true }), false);
  });

  test('the agent receives clipboard_config with PII discovery off; a change gives a new resolved hash', async () => {
    assert.equal(await piiPolicies(), 0);
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, clipboard_config, updated_at)
       values ('cb', 'block_sensitive_clipboard', true, 'all', $1::jsonb, $2) returning id`,
      [JSON.stringify({ blocked_apps: ['slack.exe'] }), AT])).rows[0].id;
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
      const get = () => withServer(async (b) => (await fetch(`${b}/api/agents/policy`, {
        headers: { authorization: 'Bearer test-token' },
      })).json());
      const first = await get();
      const p = first.policies.find((x) => x.id === policyId);
      assert.deepEqual(p.clipboard_config, { blocked_apps: ['slack.exe'] });
      assert.equal(first.policies.some((x) => x.type === 'pii_discovery'), false);

      await db.query(`update public.policies set clipboard_config = $1::jsonb, updated_at = $2 where id = $3`,
        [JSON.stringify({ blocked_apps: ['slack.exe', 'chrome.exe'] }), '2026-10-07T10:00:00.000Z', policyId]);
      const second = await get();
      assert.deepEqual(second.policies.find((x) => x.id === policyId).clipboard_config.blocked_apps, ['slack.exe', 'chrome.exe']);
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});
