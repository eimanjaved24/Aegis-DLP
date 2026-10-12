// Browser upload security, Phase 1 (migration 0041), against the real schema
// (PGlite, every migration applied): browser_upload_config validation (API
// and table), Phase 1 event validation including forged enforcement and
// upload-confirmation claims and raw PII, legacy (pre-Phase 1) events still
// accepted, idempotent ingest of events produced by the real agent pipeline
// (test/fixtures/browser-upload-agent-events.json, written by the agent's
// BrowserUploadSecurityTests), incidents, the upgrade path from 0040 with an
// existing row, delivery of browser_upload_config to the agent, console query
// parsing and role-based redaction, and the agent <-> server vocabularies.
// Synthetic data; dummy credentials.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const { PGlite } = require('@electric-sql/pglite');
const { pgcrypto } = require('@electric-sql/pglite/contrib/pgcrypto');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { validatePolicyInput } = require('../src/routes/policies');
const { parseBrowserUploadQuery } = require('../src/routes/browserUploadEvents');
const {
  validateBrowserUploadConfig, validateBrowserUploadEventItem, isPhase1Event, toBrowserUploadRow, redactBrowserUploadRows,
  normalizeDestinationRule, PHASE1_KEYS, BU_SCAN_STATUSES, BU_DECISION_REASONS, BU_FILE_CATEGORIES, BU_HASH_STATUSES,
} = require('../src/lib/browserUploadSecurity');

const ROOT = path.join(__dirname, '../../..');
const FIXTURE = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/browser-upload-agent-events.json'), 'utf8')).events;
const SHA = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';

// A Phase 1 event: confidential CSV on Google Drive under a block policy.
// Risk: confidential 25 + upload service 10 = 35 (medium).
function buEvent(o = {}) {
  return {
    browser_process_name: 'msedge', browser_process_id: 4242, selected_file_path: null, selected_file_name: 'payroll.csv',
    selected_file_extension: 'csv', confidence: 'high',
    notes: 'A file was selected in a browser file-picker dialog (the dialog may have been cancelled; whether the file was uploaded is not known).',
    occurred_at: '2026-10-12T09:00:00.000Z', corroborating_domain: 'drive.google.com',
    event_id: crypto.randomUUID(), schema_version: 2, browser_family: 'edge',
    evidence: ['observed_file_selection', 'browser_page_observed', 'destination_inferred'], upload_status: 'unknown',
    destination_host: 'drive.google.com', destination_source: 'address_bar', destination_confidence: 'medium',
    destination_category: 'known_upload_service', path_hash: `p-${'b'.repeat(32)}`, file_location: 'user_profile', file_size: 101,
    file_modified_at: '2026-10-12T08:59:00.000Z', detected_format: 'csv', file_category: 'text', file_category_source: 'content',
    extension_mismatch: false, monitored_extension: true, is_link: false, metadata_status: 'complete', hash_algorithm: 'sha256',
    sha256: SHA, hash_status: 'completed', hash_skip_reason: null, content_scan_status: 'completed', content_scan_detail: null,
    content_source: 'text', scan_attempts: 1, scanned_at: '2026-10-12T09:00:01.000Z', classification: 'confidential',
    classification_basis: 'content', classification_evidence: ['extension:csv', 'format:csv', 'pii:email:2', 'pii:national_id:2', 'scan:completed'],
    pii_scan_status: 'completed',
    pii_findings: [{ type: 'email', count: 2, max_confidence: 0.85 }, { type: 'national_id', count: 2, max_confidence: 0.65 }], pii_total: 4,
    policy_source: 'monitor_browser_uploads', policy_id: null, policy_version: '2026-10-12T00:00:00Z', policy_hash: 'h1',
    configured_action: 'block', policy_decision: 'block', decision_reason: 'sensitive_content', matched_rule: 'classification:confidential',
    effective_action: 'warn', enforcement_status: 'block_not_supported', evaluated_at: '2026-10-12T09:00:01.000Z',
    risk_score: 35, risk_band: 'medium',
    risk_factors: [
      { code: 'content:confidential', points: 25, description: 'personal or sensitive data found in the file' },
      { code: 'destination:upload_service', points: 10, description: 'the page is a known file-sharing / upload service' },
    ],
    alert: true, ...o,
  };
}

const legacyEvent = (o = {}) => ({
  browser_process_name: 'chrome', browser_process_id: 7, selected_file_path: 'C:\\Users\\a\\report.pdf', selected_file_name: 'report.pdf',
  selected_file_extension: 'pdf', confidence: 'medium', notes: 'Monitored-extension filename was present...', occurred_at: '2026-10-01T10:00:00.000Z',
  ...o,
});

describe('browser_upload_config validation (API)', () => {
  test('defaults store nothing; values are normalized', () => {
    assert.deepEqual(validateBrowserUploadConfig(null), { value: null });
    assert.deepEqual(validateBrowserUploadConfig({
      action: 'warn', scope: 'monitored_extensions', min_classification: 'confidential', pii_min_confidence: 0, pii_min_findings: 1,
      unknown_destination_action: 'allow', incomplete_scan_action: 'warn', alert_min_risk: 50,
      pii_detectors: ['card_number', 'iban', 'bank_account', 'national_id', 'phone', 'email', 'passport_number', 'customer_id', 'order_id', 'address', 'date_of_birth'],
    }), { value: null });
    const { value, error } = validateBrowserUploadConfig({
      action: 'block', monitored_extensions: ['.PDF', '*.xlsx', 'pdf'], pii_detectors: ['email', 'national_id', 'email'],
      blocked_destinations: ['*.WeTransfer.com', 'mega.nz.'], allowed_destinations: ['corp.sharepoint.com'],
      blocked_file_categories: ['executable', 'archive'], allowed_file_categories: ['image'], incomplete_scan_action: 'block',
      pii_min_findings: 3, pii_min_confidence: 0.6, alert_min_risk: 40, min_classification: 'restricted', unknown_destination_action: 'warn',
    });
    assert.equal(error, undefined);
    assert.deepEqual(value, {
      action: 'block', min_classification: 'restricted', unknown_destination_action: 'warn', incomplete_scan_action: 'block',
      monitored_extensions: ['pdf', 'xlsx'], pii_detectors: ['national_id', 'email'], pii_min_confidence: 0.6, pii_min_findings: 3,
      alert_min_risk: 40, blocked_file_categories: ['executable', 'archive'], allowed_file_categories: ['image'],
      blocked_destinations: ['wetransfer.com', 'mega.nz'], allowed_destinations: ['corp.sharepoint.com'],
    });
    assert.equal(normalizeDestinationRule('https://x.com'), null);
  });

  test('invalid and conflicting settings are refused with a specific message', () => {
    const bad = [
      [[], 'must be an object'],
      [{ enforce: true }, 'not a recognized setting'],
      [{ action: 'quarantine' }, 'monitor, warn, block'],
      [{ scope: 'everything' }, 'must be one of'],
      [{ scope: 'all_files', monitored_extensions: ['pdf'] }, 'conflicts with scope all_files'],
      [{ monitored_extensions: ['p d f'] }, 'invalid extension'],
      [{ pii_detectors: [] }, 'at least one detector'],
      [{ pii_detectors: ['ssn'] }, 'invalid detector'],
      [{ pii_min_confidence: 2 }, 'between 0 and 1'],
      [{ pii_min_findings: 0 }, 'between 1 and 100000'],
      [{ pii_min_findings: 1.5 }, 'integer'],
      [{ min_classification: 'internal' }, 'confidential, restricted'],
      [{ blocked_file_categories: ['spaceship'] }, 'invalid category'],
      [{ blocked_file_categories: ['archive'], allowed_file_categories: ['archive'] }, 'in both'],
      [{ blocked_destinations: ['https://wetransfer.com/x'] }, 'invalid host name'],
      [{ blocked_destinations: ['example.com:8080'] }, 'invalid host name'],
      [{ blocked_destinations: ['dropbox.com'], allowed_destinations: ['dropbox.com'] }, 'in both'],
      [{ blocked_destinations: ['dropbox.com'], allowed_destinations: ['dl.dropbox.com'] }, 'would never apply'],
      [{ unknown_destination_action: 'ignore' }, 'allow, warn, block'],
      [{ alert_min_risk: 101 }, 'between 0 and 100'],
    ];
    for (const [cfg, message] of bad) {
      const { error } = validateBrowserUploadConfig(cfg);
      assert.ok(error && error.includes(message), `${JSON.stringify(cfg)} -> ${error}`);
    }
  });

  test('browser_upload_config only on monitor_browser_uploads', async () => {
    const base = { name: 'BU', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_browser_uploads', browser_upload_config: { action: 'block' } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_browser_uploads' }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'block_file_copy', extensions: ['pdf'], browser_upload_config: { action: 'warn' } }),
      /only be set on a monitor_browser_uploads/);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_browser_uploads', browser_upload_config: { action: 'kill' } }), /action/);
  });
});

describe('browser upload event validation (API)', () => {
  test('events produced by the agent pipeline are all accepted', () => {
    assert.ok(FIXTURE.length >= 8);
    for (const [i, e] of FIXTURE.entries()) {
      assert.equal(isPhase1Event(e), true);
      assert.equal(validateBrowserUploadEventItem(e, i), null, `fixture #${i}: ${validateBrowserUploadEventItem(e, i)}`);
    }
    const reasons = new Set(FIXTURE.map((e) => e.decision_reason));
    for (const r of ['sensitive_content', 'blocked_destination', 'default_allow', 'incomplete_scan', 'no_policy']) assert.ok(reasons.has(r), r);
    assert.ok(FIXTURE.some((e) => e.policy_decision === 'block' && e.enforcement_status === 'block_not_supported' && e.effective_action === 'warn'));
    assert.ok(FIXTURE.every((e) => e.upload_status === 'unknown' && e.effective_action !== 'block'));
  });

  test('a valid hand-built event and legacy events are accepted', () => {
    assert.equal(validateBrowserUploadEventItem(buEvent(), 0), null);
    assert.equal(isPhase1Event(legacyEvent()), false);
  });

  // Found against a real Supabase stack: PostgREST stores a JSON-encoded
  // string in a jsonb column as a jsonb STRING, which the shape check
  // refuses. PGlite (used below) accepts either form, so pin it here.
  test('rows carry jsonb and text[] values as arrays, never pre-encoded strings', () => {
    const row = toBrowserUploadRow('00000000-0000-4000-8000-000000000000', buEvent());
    for (const k of ['pii_findings', 'risk_factors', 'evidence', 'classification_evidence']) assert.ok(Array.isArray(row[k]), k);
  });

  test('forged enforcement and upload confirmations are refused', () => {
    const forged = [
      [buEvent({ effective_action: 'block' }), /monitor or warn -- a file-dialog observation is never enforced/],
      [buEvent({ enforcement_status: 'blocked' }), /block_not_supported/],
      [buEvent({ enforcement_status: 'not_requested' }), /block_not_supported/],
      [buEvent({ policy_decision: 'warn', configured_action: 'warn', enforcement_status: 'block_not_supported' }), /not_requested/],
      [buEvent({ upload_status: 'confirmed' }), /must be "unknown"/],
      [buEvent({ evidence: ['observed_file_selection', 'browser_page_observed', 'destination_inferred', 'upload_confirmed'] }), /upload confirmation is not accepted/],
      [buEvent({ destination_confidence: 'high' }), /never high/],
      [buEvent({ configured_action: 'monitor' }), /effective_action must be monitor/],
      [buEvent({ decision_reason: 'default_allow' }), /must be allow/],
      [buEvent({ alert: false }), /alert must be true/],
      [buEvent({ policy_source: 'none' }), /scanned exactly when a browser upload policy applies/],
    ];
    for (const [i, [e, re]] of forged.entries()) assert.match(validateBrowserUploadEventItem(e, i) || 'accepted', re, `#${i}`);
  });

  test('hashes, enums, PII values, URLs and inconsistent classifications are refused', () => {
    const bad = [
      [buEvent({ sha256: SHA.toUpperCase() }), /64 lowercase hex/],
      [buEvent({ sha256: 'abc' }), /64 lowercase hex/],
      [buEvent({ hash_status: 'failed', hash_skip_reason: 'locked' }), /sha256 must be null/],
      [buEvent({ hash_status: 'failed', sha256: null, hash_skip_reason: 'because' }), /explain why/],
      [buEvent({ hash_status: 'pending' }), /hash_status must be one of/],
      [buEvent({ content_scan_status: 'great' }), /content_scan_status must be one of/],
      [buEvent({ file_category: 'malware' }), /file_category must be one of/],
      [buEvent({ browser_family: 'netscape' }), /browser_family/],
      [buEvent({ pii_findings: [{ type: 'email', count: 2, max_confidence: 0.8, value: 'a@b.pk' }, { type: 'national_id', count: 2, max_confidence: 0.6 }] }), /never accepted/],
      [buEvent({ pii_findings: [{ type: 'email', count: 2, max_confidence: 0.8, masked_value: '****' }] }), /never accepted/],
      [buEvent({ pii_total: 5 }), /sum of pii_findings/],
      [buEvent({ notes: 'CNIC 35202-1234567-1 was in the file' }), /no personal data values/],
      [buEvent({ content_scan_detail: 'found ayesha.khan@corp.pk' }), /no personal data values/],
      [buEvent({ destination_host: 'https://drive.google.com/x?token=1' }), /host name only/],
      [buEvent({ destination_host: 'drive.google.com/path' }), /host name only/],
      [buEvent({ classification: 'internal', classification_evidence: [], pii_findings: [], pii_total: 0, content_scan_status: 'partial', pii_scan_status: 'partial',
        risk_score: 10, risk_band: 'low', risk_factors: [{ code: 'destination:upload_service', points: 10, description: 'x' }], policy_decision: 'allow',
        decision_reason: 'default_allow', effective_action: 'monitor', enforcement_status: 'not_requested', alert: false }), /never clean/],
      [buEvent({ classification: 'internal' }), /never clean|exactly when PII was found/],
      [buEvent({ risk_score: 50, risk_band: 'high' }), /add up to 50/],
      [buEvent({ risk_band: 'low' }), /must be medium/],
      [buEvent({ schema_version: 4 }), /schema_version must be 2 or 3/],
      [buEvent({ event_id: 'not-a-uuid' }), /UUID/],
      [{ ...buEvent(), file_contents: 'x' }, /not an accepted field/],
    ];
    for (const [i, [e, re]] of bad.entries()) assert.match(validateBrowserUploadEventItem(e, i) || 'accepted', re, `#${i}`);
  });

  test('console query parsing and redaction by role', () => {
    assert.equal(parseBrowserUploadQuery({}).value.pageSize, 50);
    assert.match(parseBrowserUploadQuery({ policy_decision: 'blocked' }).error, /policy_decision/);
    assert.match(parseBrowserUploadQuery({ classification: 'secret' }).error, /classification/);
    assert.match(parseBrowserUploadQuery({ risk_band: 'extreme' }).error, /risk_band/);
    assert.match(parseBrowserUploadQuery({ alert: 'maybe' }).error, /alert/);
    const rows = [{ sha256: SHA, path_hash: `p-${'b'.repeat(32)}`, selected_file_path: 'C:\\Users\\a\\payroll.csv', selected_file_name: 'payroll.csv' }];
    assert.deepEqual(redactBrowserUploadRows(rows, 'admin'), rows);
    for (const role of ['read_only', 'auditor', 'analyst']) {
      const r = redactBrowserUploadRows(rows, role)[0];
      assert.equal(r.sha256, `${SHA.slice(0, 12)}…`);
      assert.equal(r.selected_file_path, null);
      assert.equal(r.selected_file_name, 'payroll.csv');
    }
  });

  test('field names and vocabularies match the agent and the migration', () => {
    const model = fs.readFileSync(path.join(ROOT, 'agent/Models/BrowserUploadModels.cs'), 'utf8');
    const names = new Set([...model.matchAll(/JsonPropertyName\("([a-z_0-9]+)"\)/g)].map((m) => m[1]));
    for (const k of [...PHASE1_KEYS, 'type', 'count', 'max_confidence', 'code', 'points', 'description']) assert.ok(names.has(k), `agent model lacks ${k}`);
    const security = fs.readFileSync(path.join(ROOT, 'agent/Services/BrowserUploadSecurity.cs'), 'utf8');
    const block = (cls) => {
      const start = security.indexOf(`public static class ${cls}`);
      return security.slice(start, security.indexOf('\n}', start)); // to the end of that class
    };
    const consts = (cls) => [...block(cls).matchAll(/public const string \w+ = "([a-z_]+)";/g)].map((m) => m[1]);
    assert.deepEqual(consts('BrowserUploadScanStatuses').sort(), [...BU_SCAN_STATUSES].sort());
    assert.deepEqual(consts('BrowserUploadDecisionReasons').sort(), [...BU_DECISION_REASONS].sort());
    assert.deepEqual(consts('BrowserUploadFileCategories').sort(), [...BU_FILE_CATEGORIES].sort());
    assert.deepEqual(consts('BrowserUploadHashStatuses').filter((s) => BU_HASH_STATUSES.includes(s)).sort(), [...BU_HASH_STATUSES].sort());
    const migration = ['0041_browser_upload_security.sql', '0042_browser_upload_enforcement.sql']
      .map((f) => fs.readFileSync(path.join(ROOT, 'manager/supabase/migrations', f), 'utf8')).join(' ');
    for (const s of [...BU_SCAN_STATUSES, ...BU_DECISION_REASONS, ...BU_FILE_CATEGORIES]) assert.ok(migration.includes(`'${s}'`), s);
    assert.doesNotMatch(migration, /'upload_confirmed'/);
  });
});

describe('migration 0041 in PostgreSQL', () => {
  let db;
  let app;
  let restore;
  let endpointId;

  before(async () => {
    ({ db } = await createMigratedDb());
    app = express();
    app.use(express.json({ limit: '5mb' }));
    app.use('/api/agents', agents.router);
  });
  after(async () => {
    await db.close();
  });
  beforeEach(async () => {
    await db.query('begin');
    endpointId = await createEndpoint(db);
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['browser_upload_events']);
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
    const res = await fetch(`${base}/api/agents/browser-upload-events`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' }, body: JSON.stringify({ events }),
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
    `select i.summary, i.action_taken, i.file_path, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.endpoint_id = $1 and i.source = 'browser_upload' order by i.created_at, i.summary`, [endpointId])).rows;

  test('agent authentication is required', async () => {
    const original = supabase.from;
    supabase.from = () => ({ select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: null }) }) }) });
    try {
      const status = await withServer(async (base) => (await fetch(`${base}/api/agents/browser-upload-events`, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ events: [buEvent()] }) })).status);
      assert.equal(status, 401);
    } finally {
      supabase.from = original;
    }
  });

  test('agent-produced events are stored once; legacy events still work; incidents describe selections, never blocks', async () => {
    const batch = [...FIXTURE, legacyEvent()];
    assert.deepEqual(await post(batch), { status: 200, body: { ok: true, inserted: batch.length } });
    // A resend (agent crashed after the POST): Phase 1 rows are not duplicated.
    assert.equal((await post(FIXTURE)).status, 200);
    const rows = (await db.query('select * from public.browser_upload_events where endpoint_id = $1 order by occurred_at, event_id', [endpointId])).rows;
    assert.equal(rows.length, FIXTURE.length + 1);
    assert.equal(rows.filter((r) => r.schema_version === null).length, 1);

    const all = JSON.stringify(rows);
    assert.doesNotMatch(all, /35202-1234567-1|ayesha\.khan@corp\.pk|token=/);
    assert.ok(rows.every((r) => r.schema_version === null || (r.upload_status === 'unknown' && r.effective_action !== 'block')));

    const inc = await incidents();
    assert.ok(inc.length >= 4);
    assert.ok(inc.every((i) => i.action_taken === 'logged'));
    const blocked = inc.find((i) => /would block it \(not enforced: upload blocking is not implemented in Phase 1\)/.test(i.summary));
    assert.ok(blocked, JSON.stringify(inc.map((i) => i.summary)));
    assert.match(blocked.summary, /^File selected in a browser upload dialog \(upload not confirmed\)/);
    assert.ok(inc.some((i) => /confidential content: email x2, national id x2/.test(i.summary)));
    assert.ok(inc.some((i) => i.summary === 'Browser upload detected: "report.pdf" (confidence medium).' && i.severity === 'info'));
    assert.ok(!inc.some((i) => /\bwas blocked\b|exfiltrat/i.test(i.summary)));
    // A clean, allowed selection under a policy is logged without an incident.
    const clean = FIXTURE.find((e) => e.decision_reason === 'default_allow' && !e.alert);
    assert.ok(clean);
    assert.ok(!inc.some((i) => i.summary.includes(clean.selected_file_name) && i.summary.includes('no sensitive data found') && !clean.alert));
  });

  test('a forged batch is refused as a whole and nothing is stored', async () => {
    const r = await post([buEvent(), buEvent({ effective_action: 'block' })]);
    assert.equal(r.status, 400);
    assert.match(r.body.error, /events\[1\]\.effective_action/);
    assert.equal((await db.query('select count(*)::int n from public.browser_upload_events where endpoint_id = $1', [endpointId])).rows[0].n, 0);
  });

  test('the table refuses forged claims even without the API', async () => {
    const insert = (row) => tryQuery(
      `insert into public.browser_upload_events (${Object.keys(row).join(', ')}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(', ')})`,
      Object.values(row));
    const row = (o) => toBrowserUploadRow(endpointId, buEvent(o));
    assert.equal(await insert(row()), true);
    assert.equal(await insert(row({ effective_action: 'block' })), false);
    assert.equal(await insert(row({ upload_status: 'confirmed' })), false);
    assert.equal(await insert(row({ evidence: ['observed_file_selection', 'upload_confirmed'] })), false);
    assert.equal(await insert(row({ enforcement_status: 'not_requested' })), false);
    assert.equal(await insert(row({ hash_status: 'failed', hash_skip_reason: 'locked' })), false);
    assert.equal(await insert(row({ sha256: 'xyz' })), false);
    assert.equal(await insert(row({ pii_findings: [{ type: 'email', count: 4, max_confidence: 0.8, value: 'x' }] })), false);
    assert.equal(await insert(row({ risk_score: 90, risk_band: 'critical' })), false);
    assert.equal(await insert(row({ classification: 'internal' })), false);
    assert.equal(await insert(row({ destination_host: 'drive.google.com/x?token=1' })), false);
    assert.equal(await insert({ ...toBrowserUploadRow(endpointId, legacyEvent()), effective_action: 'block' }), false); // legacy row with Phase 1 claims
    // A duplicate event_id is refused by the unique constraint.
    const dup = buEvent();
    assert.equal(await insert(toBrowserUploadRow(endpointId, dup)), true);
    assert.equal(await insert(toBrowserUploadRow(endpointId, dup)), false);
  });

  test('policies.browser_upload_config: shape enforced in the table', async () => {
    const add = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, browser_upload_config) values ('b', $1, true, 'all', $2::jsonb)`,
      [type, cfg === null ? null : JSON.stringify(cfg)]);
    assert.equal(await add('monitor_browser_uploads', null), true);
    assert.equal(await add('monitor_browser_uploads', validateBrowserUploadConfig({
      action: 'block', blocked_destinations: ['wetransfer.com'], allowed_destinations: ['corp.sharepoint.com'], pii_detectors: ['email'],
      blocked_file_categories: ['executable'], pii_min_findings: 2, alert_min_risk: 30, monitored_extensions: ['pdf'],
    }).value), true);
    assert.equal(await add('monitor_browser_uploads', { action: 'destroy' }), false);
    assert.equal(await add('monitor_browser_uploads', { blocked_destinations: ['https://x.com/'] }), false);
    assert.equal(await add('monitor_browser_uploads', { blocked_file_categories: ['archive'], allowed_file_categories: ['archive'] }), false);
    assert.equal(await add('monitor_browser_uploads', { scope: 'all_files', monitored_extensions: ['pdf'] }), false);
    assert.equal(await add('monitor_browser_uploads', { pii_detectors: [] }), false);
    assert.equal(await add('monitor_browser_uploads', { surprise: 1 }), false);
    assert.equal(await add('block_file_copy', { action: 'warn' }), false);
  });

  test('the agent receives browser_upload_config; a change gives a new resolved hash', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, browser_upload_config, updated_at) values ('bu', 'monitor_browser_uploads', true, 'all', $1::jsonb, $2) returning id`,
      [JSON.stringify({ action: 'block' }), '2026-10-12T00:00:00.000Z'])).rows[0].id;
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
      const p1 = first.policies.find((x) => x.id === policyId);
      assert.equal(p1.type, 'monitor_browser_uploads');
      assert.deepEqual(p1.browser_upload_config, { action: 'block' });
      await db.query(`update public.policies set browser_upload_config = $1::jsonb, updated_at = $2 where id = $3`,
        [JSON.stringify({ action: 'warn', blocked_destinations: ['wetransfer.com'] }), '2026-10-12T10:00:00.000Z', policyId]);
      const second = await get();
      assert.deepEqual(second.policies.find((x) => x.id === policyId).browser_upload_config, { action: 'warn', blocked_destinations: ['wetransfer.com'] });
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});

describe('upgrade path: 0040 database with existing browser upload rows -> 0041', () => {
  test('existing rows and their incidents survive, stay readable, and new rows work', async () => {
    const files = migrationFiles();
    const db = new PGlite({ extensions: { pgcrypto } });
    try {
      await db.exec(`
        create role anon; create role authenticated; create role service_role;
        create schema auth;
        create publication supabase_realtime;
        grant usage on schema public to anon, authenticated;
        alter default privileges in schema public grant all on tables to anon, authenticated;
        create table auth.users (id uuid primary key default gen_random_uuid(), email text, raw_user_meta_data jsonb, created_at timestamptz default now());
        create function auth.uid() returns uuid language sql stable as 'select null::uuid';
        create function auth.jwt() returns jsonb language sql stable as 'select null::jsonb';
        create function auth.role() returns text language sql stable as 'select null::text';
      `);
      const migrationsDir = path.join(ROOT, 'manager/supabase/migrations');
      for (const f of files.filter((x) => x < '0041')) await db.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
      const ep = await createEndpoint(db);
      await db.query(
        `insert into public.browser_upload_events (endpoint_id, browser_process_name, browser_process_id, selected_file_path, selected_file_name,
           selected_file_extension, confidence, notes, occurred_at, corroborating_domain)
         values ($1, 'chrome', 1, 'C:\\a.pdf', 'a.pdf', 'pdf', 'high', 'old row', '2026-09-01T00:00:00Z', 'drive.google.com')`, [ep]);

      for (const f of files.filter((x) => x >= '0041')) await db.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
      // Applying 0041 again is harmless (idempotent).
      await db.exec(fs.readFileSync(path.join(migrationsDir, '0041_browser_upload_security.sql'), 'utf8'));

      const old = (await db.query('select * from public.browser_upload_events where endpoint_id = $1', [ep])).rows;
      assert.equal(old.length, 1);
      assert.equal(old[0].schema_version, null);
      assert.equal(old[0].corroborating_domain, 'drive.google.com');
      assert.equal((await db.query(`select count(*)::int n from public.incidents where endpoint_id = $1 and source = 'browser_upload'`, [ep])).rows[0].n, 1);

      const row = toBrowserUploadRow(ep, FIXTURE[0]);
      await db.query(
        `insert into public.browser_upload_events (${Object.keys(row).join(', ')}) values (${Object.keys(row).map((_, i) => `$${i + 1}`).join(', ')})`,
        Object.values(row));
      assert.equal((await db.query('select count(*)::int n from public.browser_upload_events where endpoint_id = $1', [ep])).rows[0].n, 2);
    } finally {
      await db.close();
    }
  });
});
