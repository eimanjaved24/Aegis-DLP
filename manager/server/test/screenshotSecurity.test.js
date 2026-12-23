// Screenshot security (migration 0056) against the real schema (PGlite, every
// migration applied): screenshot_config validation (API and table), event
// validation including forged enforcement claims and content/path privacy,
// idempotent ingest through the agent route, incidents/alerts, delivery of
// screenshot_config to the agent, the dashboard query, RLS, and the agent <->
// server <-> migration contract. Synthetic data; dummy credentials.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { validatePolicyInput } = require('../src/routes/policies');
const {
  validateScreenshotConfig, validateScreenshotEventItem, normalizeScreenshotRule, toScreenshotRow, parseScreenshotQuery,
  SS_EVENT_TYPES, SS_ENFORCEMENT_STATUSES, SS_FAILURE_REASONS, SS_SHORTCUTS, SS_DECISIONS, SS_DETECTION_SOURCES,
  SS_ENFORCEMENT_ACTIONS, SS_APP_KEYS,
} = require('../src/lib/screenshotSecurity');

const AT = '2026-12-11T09:00:00.000Z';
const HASH = 'a'.repeat(64);
const uuid = () => crypto.randomUUID();

// The shape ScreenshotDetectionService builds (JsonContent sends every key,
// null when unset).
function ssEvent(o = {}) {
  return {
    event_id: uuid(), event_type: 'screenshot_detected', occurred_at: AT, session_id: 2, user_name: 'CORP\\alice',
    detection_source: 'correlation', detection_status: 'confirmed', confidence: 'high', correlation_id: uuid(),
    signals: ['clipboard_image', 'shortcut:print_screen'], correlation_window_seconds: 5,
    shortcut: 'print_screen', input_injected: null, foreground_process: null,
    app_key: null, app_name: null, app_match_basis: null, process_name: null, original_filename: null, product_name: null,
    company_name: null, file_version: null, sha256: null, signature_status: null, signer: null, already_running: null,
    image_format: 'dib', image_width: 1920, image_height: 1080, image_bits_per_pixel: 32, clipboard_owner_process: 'unknown',
    sensitive_status: 'not_requested', sensitive_categories: null, sensitive_confidence: null, sensitive_source: null,
    policy_id: uuid(), policy_type: 'monitor_screenshots', policy_hash: HASH, decision: 'alert', decision_reason: 'screenshot_activity',
    enforcement_mode: 'alert', enforcement_action: 'none', enforcement_status: 'not_requested', failure_reason: null, alert: true,
    ...o,
  };
}
const appEvent = (o = {}) => ssEvent({
  event_type: 'application_detected', detection_source: 'process', detection_status: 'observed', confidence: 'medium',
  signals: ['application_launch'], shortcut: null, image_format: null, image_width: null, image_height: null, image_bits_per_pixel: null,
  clipboard_owner_process: null, sensitive_status: null, app_key: 'sharex', app_name: 'ShareX', app_match_basis: 'version_resource+renamed',
  process_name: 'notes.exe', original_filename: 'ShareX.exe', product_name: 'ShareX', file_version: '16.1', sha256: 'b'.repeat(64),
  signature_status: 'unsigned', already_running: false, decision: 'allow', decision_reason: 'known_screenshot_application', alert: false, ...o,
});

describe('screenshot_config validation', () => {
  test('defaults save as null; values are normalized the agent\'s way', () => {
    assert.deepEqual(validateScreenshotConfig(null, 'monitor_screenshots'), { value: null });
    assert.deepEqual(validateScreenshotConfig({}, 'monitor_screenshots'), { value: null });
    assert.deepEqual(validateScreenshotConfig({ correlation_window_seconds: 5, alert_min_confidence: 'medium', clipboard_image_action: 'log' }, 'block_screenshots'), { value: null });
    const r = validateScreenshotConfig({
      detect_shortcuts: ['print_screen', 'win_shift_s', 'print_screen'], block_shortcuts: ['win_shift_s'],
      allowed_applications: ['APP:Snipping_Tool', `SHA256:${'C'.repeat(64)}`, 'signer:Contoso Ltd', 'file:Tool.EXE'],
      blocked_applications: ['app:sharex'], clipboard_image_action: 'clear', correlation_window_seconds: 10,
      confidential_keywords: [' Secret ', 'secret'], alert_min_confidence: 'high', excluded_users: ['CORP\\bob'], alert_on_shortcut: true,
    }, 'block_screenshots');
    assert.deepEqual(r.value, {
      detect_shortcuts: ['print_screen', 'win_shift_s'], block_shortcuts: ['win_shift_s'],
      allowed_applications: ['app:snipping_tool', `sha256:${'c'.repeat(64)}`, 'signer:Contoso Ltd', 'file:tool.exe'],
      blocked_applications: ['app:sharex'], alert_on_shortcut: true, clipboard_image_action: 'clear', correlation_window_seconds: 10,
      confidential_keywords: ['Secret'], alert_min_confidence: 'high', excluded_users: ['CORP\\bob'],
    });
  });

  test('enforcement keys are refused on monitor_screenshots', () => {
    assert.match(validateScreenshotConfig({ block_shortcuts: ['print_screen'] }, 'monitor_screenshots').error, /only applies to a block_screenshots/);
    assert.match(validateScreenshotConfig({ clipboard_image_action: 'clear' }, 'monitor_screenshots').error, /only applies to a block_screenshots/);
  });

  test('invalid, unsafe and conflicting settings are refused with a specific message', () => {
    const bad = [
      [{ nope: 1 }, /not a recognized setting/],
      [{ detect_shortcuts: ['ctrl_p'] }, /unknown shortcut/],
      [{ detect_shortcuts: ['print_screen'], block_shortcuts: ['win_shift_s'] }, /must also be in detect_shortcuts/],
      [{ allowed_applications: ['path:C:\\x.exe'] }, /invalid rule/],
      [{ allowed_applications: ['app:mspaint'] }, /invalid rule/],
      [{ blocked_applications: ['sha256:xyz'] }, /invalid rule/],
      [{ blocked_applications: ['file:C:\\tools\\x.exe'] }, /invalid rule/],
      [{ allowed_applications: ['app:sharex'], blocked_applications: ['APP:ShareX'] }, /in both/],
      [{ correlation_window_seconds: 0 }, /between 1 and 30/],
      [{ correlation_window_seconds: 2.5 }, /between 1 and 30/],
      [{ alert_min_confidence: 'certain' }, /alert_min_confidence/],
      [{ confidential_keywords: ['x'.repeat(65)] }, /1-64/],
      [{ excluded_users: [''] }, /excluded_users/],
      [{ monitor_applications: 'yes' }, /boolean/],
      [{ blocked_applications: new Array(201).fill('app:sharex') }, /at most 200/],
    ];
    for (const [cfg, re] of bad) assert.match(validateScreenshotConfig(cfg, 'block_screenshots').error || '', re, JSON.stringify(cfg));
    assert.equal(normalizeScreenshotRule('signer:'), null);
  });

  test('screenshot_config only on the two screenshot types', async () => {
    const base = { name: 'p', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_screenshots', screenshot_config: { alert_on_shortcut: true } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_screenshots', screenshot_config: { block_shortcuts: ['print_screen'] } }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_network', screenshot_config: {} }), /can only be set on a monitor_screenshots/);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_screenshots', screenshot_config: { clipboard_image_action: 'clear' } }), /block_screenshots/);
    assert.match(await validatePolicyInput({ ...base, type: 'screenshot_everything' }), /type must be one of/);
  });
});

describe('screenshot event validation', () => {
  test('every event kind the agent sends is accepted', () => {
    const ok = [
      ssEvent(),
      ssEvent({ event_type: 'screenshot_suspected', detection_status: 'suspected', confidence: 'medium' }),
      ssEvent({ event_type: 'shortcut_detected', detection_source: 'keyboard', detection_status: 'observed', image_format: null, image_width: null,
        image_height: null, image_bits_per_pixel: null, clipboard_owner_process: null, sensitive_status: null, input_injected: false, foreground_process: 'excel.exe',
        decision: 'allow', alert: false }),
      ssEvent({ event_type: 'shortcut_blocked', detection_source: 'keyboard', decision: 'block', decision_reason: 'blocked_shortcut', policy_type: 'block_screenshots',
        enforcement_mode: 'enforce', enforcement_action: 'suppress_shortcut', enforcement_status: 'unverified' }),
      ssEvent({ event_type: 'clipboard_image_cleared', detection_source: 'enforcement', detection_status: 'observed', decision: 'block',
        enforcement_mode: 'enforce', enforcement_action: 'clear_clipboard_image', enforcement_status: 'confirmed' }),
      ssEvent({ event_type: 'enforcement_failed', detection_source: 'enforcement', detection_status: 'observed', decision: 'block', decision_reason: 'enforcement_failed',
        enforcement_mode: 'enforce', enforcement_action: 'suppress_shortcut', enforcement_status: 'failed', failure_reason: 'capture_after_block' }),
      appEvent(),
      appEvent({ decision: 'block', decision_reason: 'blocked_application', enforcement_mode: 'enforce', enforcement_action: 'terminate_application',
        enforcement_status: 'unsupported', failure_reason: 'termination_not_supported', alert: true }),
      ssEvent({ sensitive_status: 'classified', sensitive_categories: ['financial', 'confidential'], sensitive_confidence: 0.9, sensitive_source: 'ocr' }),
      ssEvent({ sensitive_status: 'unavailable' }),
    ];
    ok.forEach((e, i) => assert.equal(validateScreenshotEventItem(e, i), null, `#${i}: ${validateScreenshotEventItem(e, i)}`));
  });

  test('content, window titles and paths are refused', () => {
    assert.match(validateScreenshotEventItem(ssEvent({ image_bytes: 'iVBORw0KGgo=' }), 0), /image_bytes is not an accepted field/);
    assert.match(validateScreenshotEventItem(ssEvent({ clipboard_text: 'secret' }), 0), /not an accepted field/);
    assert.match(validateScreenshotEventItem(ssEvent({ window_title: 'Payroll.xlsx - Excel' }), 0), /not an accepted field/);
    assert.match(validateScreenshotEventItem(ssEvent({ ocr_text: 'x' }), 0), /not an accepted field/);
    assert.match(validateScreenshotEventItem(appEvent({ process_name: 'C:\\Users\\alice\\ShareX\\ShareX.exe' }), 0), /not a path/);
    assert.match(validateScreenshotEventItem(appEvent({ original_filename: '\\\\server\\share\\x.exe' }), 0), /not a path/);
    assert.match(validateScreenshotEventItem(ssEvent({ clipboard_owner_process: 'D:/apps/x.exe' }), 0), /not a path/);
    assert.match(validateScreenshotEventItem(ssEvent({ user_name: 'a\u0000b' }), 0), /user_name/);
  });

  test('forged or inconsistent enforcement claims are refused', () => {
    const bad = [
      [ssEvent({ enforcement_action: 'suppress_shortcut', enforcement_status: 'confirmed' }), /only a clipboard clear/],
      [appEvent({ enforcement_action: 'terminate_application', enforcement_status: 'confirmed' }), /only a clipboard clear|not terminated/],
      [appEvent({ enforcement_action: 'terminate_application', enforcement_status: 'unverified' }), /not terminated/],
      [ssEvent({ enforcement_status: 'failed' }), /failure_reason/],
      [ssEvent({ failure_reason: 'clipboard_busy' }), /failure_reason/],
      [ssEvent({ enforcement_status: 'unverified' }), /needs an enforcement action/],
      [ssEvent({ event_type: 'enforcement_failed', enforcement_action: 'clear_clipboard_image', enforcement_status: 'unverified' }), /must have enforcement_status failed/],
      [ssEvent({ event_type: 'enforcement_failed', enforcement_action: 'clear_clipboard_image', enforcement_status: 'failed', failure_reason: 'clipboard_busy', alert: false }), /must raise an alert/],
      [ssEvent({ sensitive_categories: ['financial'] }), /classified/],
      [ssEvent({ decision: 'maybe' }), /decision/],
      [ssEvent({ shortcut: 'ctrl_p' }), /shortcut/],
      [ssEvent({ correlation_id: 'x' }), /correlation_id/],
      [ssEvent({ sha256: 'ABC' }), /sha256/],
    ];
    for (const [e, re] of bad) assert.match(validateScreenshotEventItem(e, 0) || '', re, JSON.stringify(e).slice(0, 120));
  });

  test('dashboard query parsing', () => {
    assert.equal(parseScreenshotQuery({}).value.pageSize, 50);
    assert.equal(parseScreenshotQuery({ pageSize: 999 }).value.pageSize, 200);
    assert.match(parseScreenshotQuery({ event_type: 'photo' }).error, /event_type must be one of/);
    assert.match(parseScreenshotQuery({ detection_source: 'camera' }).error, /detection_source/);
    assert.match(parseScreenshotQuery({ decision: 'maybe' }).error, /decision/);
    assert.match(parseScreenshotQuery({ endpoint_id: 'x' }).error, /endpoint_id/);
    assert.match(parseScreenshotQuery({ from: 'nope' }).error, /from/);
    assert.match(parseScreenshotQuery({ from: '2026-12-12', to: '2026-12-11' }).error, /not be after/);
    assert.match(parseScreenshotQuery({ user_name: 'a),user_name.ilike.*' }).error, /user_name is invalid/);
    const v = parseScreenshotQuery({ user_name: 'CORP\\alice', event_type: 'screenshot_detected', decision: 'alert', detection_source: 'correlation', app_key: 'sharex' }).value;
    assert.deepEqual([v.userName, v.eventType, v.decision, v.detectionSource, v.appKey], ['CORP\\alice', 'screenshot_detected', 'alert', 'correlation', 'sharex']);
  });

  test('the fields and vocabularies match the agent and the migration', () => {
    const root = path.join(__dirname, '../../..');
    const model = fs.readFileSync(path.join(root, 'agent/Models/ScreenshotModels.cs'), 'utf8');
    const itemBlock = model.slice(model.indexOf('record ScreenshotEventItem'), model.indexOf('record ScreenshotEventBatchRequest'));
    const agentKeys = [...itemBlock.matchAll(/JsonPropertyName\("([a-z0-9_]+)"\)/g)].map((m) => m[1]).sort();
    assert.deepEqual(agentKeys, Object.keys(ssEvent()).sort());
    const security = fs.readFileSync(path.join(root, 'agent/Services/ScreenshotSecurity.cs'), 'utf8');
    const consts = (cls) => {
      const start = security.indexOf(`public static class ${cls}`);
      const end = security.indexOf('\n}', start);
      return [...security.slice(start, end).matchAll(/public const string \w+ = "([a-z0-9_]+)";/g)].map((m) => m[1]).sort();
    };
    assert.deepEqual(consts('ScreenshotEventTypes'), [...SS_EVENT_TYPES].sort());
    assert.deepEqual(consts('ScreenshotEnforcementStatus'), [...SS_ENFORCEMENT_STATUSES].sort());
    assert.deepEqual(consts('ScreenshotFailureReasons'), [...SS_FAILURE_REASONS].sort());
    assert.deepEqual(consts('ScreenshotShortcuts'), [...SS_SHORTCUTS].sort());
    assert.deepEqual(consts('ScreenshotDecisions'), [...SS_DECISIONS].sort());
    assert.deepEqual(consts('ScreenshotDetectionSources'), [...SS_DETECTION_SOURCES].sort());
    assert.deepEqual(consts('ScreenshotEnforcementActions'), [...SS_ENFORCEMENT_ACTIONS].sort());
    const apps = fs.readFileSync(path.join(root, 'agent/Services/ScreenshotApplications.cs'), 'utf8');
    for (const k of SS_APP_KEYS) assert.ok(apps.includes(`"${k}"`), `agent catalogue lacks ${k}`);
    const migration = fs.readFileSync(path.join(root, 'manager/supabase/migrations/0056_screenshot_security.sql'), 'utf8');
    for (const s of [...SS_EVENT_TYPES, ...SS_ENFORCEMENT_STATUSES, ...SS_FAILURE_REASONS, ...SS_SHORTCUTS, ...SS_APP_KEYS]) {
      assert.ok(migration.includes(`'${s}'`) || migration.includes(`|${s}`) || migration.includes(`(${s}|`), `migration lacks ${s}`);
    }
  });
});

describe('migration 0056 in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;

  before(async () => {
    ({ db } = await createMigratedDb());
    app = express();
    app.use(express.json({ limit: '2mb' })); // as in src/index.js
    app.use('/api/agents', agents.router);
  });
  after(async () => {
    await db.close();
  });
  beforeEach(async () => {
    await db.query('begin');
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['screenshot_events']);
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
  const post = (events, token = 'test-token') => withServer(async (base) => {
    const res = await fetch(`${base}/api/agents/screenshot-events`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` }, body: JSON.stringify({ events }),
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
  const incidents = async () => (await db.query(
    `select i.summary, i.action_taken, a.severity, a.type from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.endpoint_id = $1 and i.source = 'screenshot' order by i.created_at`, [endpointId])).rows;

  test('every earlier policy type and incident source is still accepted', async () => {
    const types = ['block_usb_storage', 'block_file_copy', 'block_printing', 'pii_discovery', 'detect_phishing_url', 'monitor_clipboard',
      'block_sensitive_clipboard', 'detect_screen_text', 'monitor_printing', 'block_sensitive_printing', 'monitor_usb_devices', 'block_usb_devices',
      'monitor_bluetooth_devices', 'block_bluetooth_devices', 'monitor_browser_uploads', 'monitor_network', 'monitor_screenshots', 'block_screenshots',
      // Restated again by 0058 (user activity monitoring) with one more type.
      'monitor_user_activity',
      // And by 0067 (webcam security).
      'monitor_webcam',
      // And by 0074 (outbound email DLP).
      'email_dlp'];
    // Some earlier types need their own config to insert, so the restated
    // constraint itself is checked for every type.
    const def = (await db.query(`select pg_get_constraintdef(oid) d from pg_constraint where conname = 'policies_type_check'`)).rows[0].d;
    for (const t of types) assert.ok(def.includes(`'${t}'`), t);
    assert.equal((def.match(/'[a-z_]+'::text/g) || []).length, types.length);
    for (const t of ['monitor_screenshots', 'block_screenshots']) {
      assert.equal(await tryQuery(`insert into public.policies (name, type, enabled, target_type) values ('p', $1, true, 'all')`, [t]), true, t);
    }
    assert.equal(await tryQuery(`insert into public.policies (name, type, enabled, target_type) values ('p', 'block_screens', true, 'all')`), false);
    for (const s of ['usb', 'file_copy', 'clipboard', 'printing', 'browser_upload', 'phishing_url', 'pii_discovery', 'screen_text',
      'phishing_email', 'bluetooth', 'network', 'screenshot']) {
      assert.equal(await tryQuery(`insert into public.incidents (endpoint_id, source, summary, action_taken) values ($1, $2, 's', 'logged')`, [endpointId, s]), true, s);
    }
  });

  test('agent authentication is required', async () => {
    const original = supabase.from;
    supabase.from = () => ({ select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }) }) });
    try {
      const r = await withServer(async (base) => (await fetch(`${base}/api/agents/screenshot-events`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ events: [ssEvent()] }) })).status);
      assert.equal(r, 401);
    } finally {
      supabase.from = original;
    }
  });

  test('batches are validated whole; empty and oversized batches are handled', async () => {
    assert.deepEqual(await post([]), { status: 200, body: { ok: true, inserted: 0 } });
    assert.equal((await post('x')).status, 400);
    const r = await post([ssEvent(), ssEvent({ window_title: 'x' })]);
    assert.equal(r.status, 400);
    assert.match(r.body.error, /events\[1\]\.window_title/);
    assert.equal((await db.query('select count(*)::int n from public.screenshot_events')).rows[0].n, 0);
    assert.match((await post(new Array(1001).fill({}))).body.error, /must not exceed 1000/);
  });

  test('events are stored once; incidents for alerting events and every failure, "blocked" only when confirmed', async () => {
    const t = (n) => `2026-12-11T09:00:0${n}.000Z`;
    const corr = uuid();
    const batch = [
      ssEvent({ occurred_at: t(1), event_type: 'shortcut_detected', detection_source: 'keyboard', detection_status: 'observed', image_format: null,
        image_width: null, image_height: null, image_bits_per_pixel: null, clipboard_owner_process: null, decision: 'allow', alert: false, correlation_id: corr }),
      ssEvent({ occurred_at: t(2), correlation_id: corr, policy_type: 'block_screenshots', enforcement_mode: 'enforce', decision: 'block',
        decision_reason: 'clear_screenshot_from_clipboard', enforcement_action: 'clear_clipboard_image', enforcement_status: 'unverified' }),
      ssEvent({ occurred_at: t(3), correlation_id: corr, event_type: 'clipboard_image_cleared', detection_source: 'enforcement', detection_status: 'observed',
        policy_type: 'block_screenshots', enforcement_mode: 'enforce', decision: 'block', enforcement_action: 'clear_clipboard_image', enforcement_status: 'confirmed' }),
      ssEvent({ occurred_at: t(4), event_type: 'enforcement_failed', detection_source: 'enforcement', detection_status: 'observed', decision: 'block',
        decision_reason: 'enforcement_failed', enforcement_mode: 'enforce', enforcement_action: 'suppress_shortcut', enforcement_status: 'failed',
        failure_reason: 'capture_after_block', alert: true }),
      appEvent({ occurred_at: t(5), decision: 'would_block', decision_reason: 'blocked_application', alert: true }),
      ssEvent({ occurred_at: t(6), sensitive_status: 'classified', sensitive_categories: ['financial'], sensitive_confidence: 0.85, sensitive_source: 'ocr' }),
    ];
    assert.deepEqual(await post(batch), { status: 200, body: { ok: true, inserted: 6 } });
    assert.equal((await post(batch)).status, 200); // re-sent batch: no duplicates
    assert.equal((await db.query('select count(*)::int n from public.screenshot_events where endpoint_id = $1', [endpointId])).rows[0].n, 6);
    const inc = await incidents();
    assert.deepEqual(inc.map((i) => [i.action_taken, i.severity]), [
      ['logged', 'warning'],   // clear requested (unverified)
      ['blocked', 'warning'],  // clear confirmed
      ['logged', 'critical'],  // enforcement failure
      ['logged', 'warning'],   // would_block application
      ['logged', 'warning'],   // sensitive categories
    ]);
    assert.ok(inc.every((i) => i.type === 'incident_created'));
    assert.match(inc[1].summary, /^Screenshot removed from clipboard via print screen/);
    assert.match(inc[2].summary, /^Screenshot enforcement failed.*capture after block/);
    assert.match(inc[3].summary, /with ShareX.*\[would block\]/);
    assert.match(inc[4].summary, /\[sensitive: financial\]/);
    const stored = (await db.query('select * from public.screenshot_events where endpoint_id = $1 order by occurred_at', [endpointId])).rows;
    assert.deepEqual(stored[0].signals, ['clipboard_image', 'shortcut:print_screen']);
    assert.equal(stored[5].sensitive_categories[0], 'financial');
  });

  test('a failure creates an incident even when the event says alert=false is impossible: the table refuses it', async () => {
    const row = toScreenshotRow(endpointId, ssEvent({ event_type: 'enforcement_failed', enforcement_action: 'suppress_shortcut', enforcement_status: 'failed',
      failure_reason: 'hook_not_installed', alert: false }));
    // The API refuses this; the trigger still raises an incident if it got in.
    await db.query(`insert into public.screenshot_events (${Object.keys(row).join(', ')}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(', ')})`,
      Object.values(row));
    assert.equal((await incidents()).length, 1);
  });

  test('the table refuses forged claims and malformed metadata even without the API', async () => {
    const insert = (row) => tryQuery(
      `insert into public.screenshot_events (${Object.keys(row).join(', ')}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(', ')})`,
      Object.values(row));
    const ok = toScreenshotRow(endpointId, ssEvent());
    assert.equal(await insert(ok), true);
    const forged = [
      { enforcement_action: 'suppress_shortcut', enforcement_status: 'confirmed' },
      { enforcement_action: 'terminate_application', enforcement_status: 'unverified' },
      { enforcement_status: 'failed' },
      { failure_reason: 'clipboard_busy' },
      { enforcement_status: 'unverified' },
      { sha256: 'xyz' },
      { image_format: 'tiff' },
      { sensitive_categories: ['medical'] },
      { app_match_basis: 'C:\\x' },
      { event_type: 'enforcement_failed' },
    ];
    for (const f of forged) assert.equal(await insert({ ...ok, event_id: uuid(), ...f }), false, JSON.stringify(f));
  });

  test('policies.screenshot_config: shape enforced in the table; enforcement keys only on the block type', async () => {
    const add = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, screenshot_config) values ('s', $1, true, 'all', $2::jsonb)`,
      [type, cfg === null ? null : JSON.stringify(cfg)]);
    assert.equal(await add('monitor_screenshots', null), true);
    const good = validateScreenshotConfig({
      detect_shortcuts: ['print_screen', 'win_shift_s'], block_shortcuts: ['win_shift_s'], clipboard_image_action: 'clear',
      allowed_applications: ['app:snipping_tool', `sha256:${'d'.repeat(64)}`, 'signer:Contoso Ltd', 'file:tool.exe'], blocked_applications: ['app:sharex'],
      correlation_window_seconds: 9, confidential_keywords: ['Secret'], alert_min_confidence: 'low', excluded_users: ['CORP\\bob'], sensitive_screen_detection: true,
    }, 'block_screenshots').value;
    assert.equal(await add('block_screenshots', good), true);
    assert.equal(await add('monitor_screenshots', { block_shortcuts: ['print_screen'] }), false);
    assert.equal(await add('monitor_screenshots', { clipboard_image_action: 'clear' }), false);
    assert.equal(await add('monitor_screenshots', { clipboard_image_action: 'log', alert_on_shortcut: true }), true);
    assert.equal(await add('block_screenshots', { detect_shortcuts: ['print_screen'], block_shortcuts: ['win_shift_s'] }), false);
    assert.equal(await add('block_screenshots', { allowed_applications: ['app:sharex'], blocked_applications: ['app:sharex'] }), false);
    assert.equal(await add('block_screenshots', { blocked_applications: ['file:C:\\x.exe'] }), false);
    assert.equal(await add('block_screenshots', { correlation_window_seconds: 31 }), false);
    assert.equal(await add('block_screenshots', { unknown: true }), false);
    assert.equal(await add('monitor_network', { alert_on_shortcut: true }), false);
  });

  test('RLS: readable by signed-in dashboard roles only; anon has no access', async () => {
    const rls = (await db.query(`select relrowsecurity from pg_class where oid = 'public.screenshot_events'::regclass`)).rows[0];
    assert.equal(rls.relrowsecurity, true);
    const pol = (await db.query(`select cmd, roles::text[] roles, qual from pg_policies where tablename = 'screenshot_events'`)).rows;
    assert.equal(pol.length, 1);
    assert.equal(pol[0].cmd, 'SELECT');
    assert.deepEqual(pol[0].roles, ['authenticated']);
    assert.match(pol[0].qual, /session_meets_role_requirements/);
    const anon = (await db.query(`select has_table_privilege('anon', 'public.screenshot_events', 'select') s`)).rows[0];
    assert.equal(anon.s, false);
  });

  test('the agent receives screenshot_config; a change gives a new resolved hash', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, screenshot_config, updated_at) values ('ss', 'block_screenshots', true, 'all', $1::jsonb, $2) returning id`,
      [JSON.stringify({ block_shortcuts: ['win_shift_s'] }), AT])).rows[0].id;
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
      const get = () => withServer(async (b) => (await fetch(`${b}/api/agents/policy`, { headers: { authorization: 'Bearer test-token' } })).json());
      const first = await get();
      assert.deepEqual(first.policies.find((x) => x.id === policyId).screenshot_config, { block_shortcuts: ['win_shift_s'] });
      await db.query(`update public.policies set screenshot_config = $1::jsonb, updated_at = $2 where id = $3`,
        [JSON.stringify({ block_shortcuts: ['win_shift_s'], clipboard_image_action: 'clear' }), '2026-12-11T10:00:00.000Z', policyId]);
      const second = await get();
      assert.equal(second.policies.find((x) => x.id === policyId).screenshot_config.clipboard_image_action, 'clear');
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});

describe('GET /api/screenshot-events', () => {
  test('builds the filtered query for any dashboard role and rejects bad filters', async () => {
    const router = require('../src/routes/screenshotEvents');
    // Admin roles need an MFA (aal2) session; the token is only decoded, never verified here.
    const token = require('jsonwebtoken').sign({ aal: 'aal2' }, 'test-only');
    const calls = [];
    const original = supabase.from;
    const originalAuth = supabase.auth;
    const q = {
      select: (...a) => { calls.push(['select', ...a]); return q; },
      order: (...a) => { calls.push(['order', ...a]); return q; },
      range: (...a) => { calls.push(['range', ...a]); return q; },
      eq: (...a) => { calls.push(['eq', ...a]); return q; },
      gte: (...a) => { calls.push(['gte', ...a]); return q; },
      lte: (...a) => { calls.push(['lte', ...a]); return q; },
      or: (...a) => { calls.push(['or', ...a]); return q; },
      then: (resolve) => resolve({ data: [{ id: 'r1' }], error: null, count: 1 }),
    };
    let role = 'read_only';
    supabase.from = (table) => {
      if (table === 'profiles') {
        const c = { select: () => c, eq: () => c, maybeSingle: async () => ({ data: { role }, error: null }) };
        return c;
      }
      assert.equal(table, 'screenshot_events');
      return q;
    };
    supabase.auth = { getUser: async () => ({ data: { user: { id: uuid() } }, error: null }) };
    const app = express();
    app.use('/api', router);
    const server = app.listen(0);
    const base = `http://127.0.0.1:${server.address().port}`;
    const get = async (qs) => {
      const r = await fetch(`${base}/api/screenshot-events${qs}`, { headers: { authorization: `Bearer ${token}` } });
      return { status: r.status, body: await r.json() };
    };
    try {
      for (role of ['super_admin', 'admin', 'auditor', 'read_only']) {
        calls.length = 0;
        const endpoint = uuid();
        const r = await get(`?endpoint_id=${endpoint}&user_name=alice&from=2026-12-01&to=2026-12-11&event_type=screenshot_detected&detection_source=correlation&decision=alert&page=2&pageSize=10`);
        assert.equal(r.status, 200, `${role}: ${JSON.stringify(r.body)}`);
        assert.deepEqual(r.body, { data: [{ id: 'r1' }], total: 1, page: 2, pageSize: 10 });
        assert.deepEqual(calls.find((c) => c[0] === 'range'), ['range', 10, 19]);
        for (const f of [['eq', 'endpoint_id', endpoint], ['eq', 'event_type', 'screenshot_detected'], ['eq', 'detection_source', 'correlation'], ['eq', 'decision', 'alert']]) {
          assert.ok(calls.some((c) => JSON.stringify(c) === JSON.stringify(f)), JSON.stringify(f));
        }
        assert.ok(calls.some((c) => c[0] === 'gte' && c[1] === 'occurred_at'));
        assert.ok(calls.some((c) => c[0] === 'or' && /user_name\.ilike\.alice/.test(c[1])));
      }
      assert.equal((await get('?decision=maybe')).status, 400);
      const noAuth = await fetch(`${base}/api/screenshot-events`);
      assert.equal(noAuth.status, 401);
    } finally {
      server.close();
      supabase.from = original;
      supabase.auth = originalAuth;
    }
  });
});
