// Print security (migration 0038) against the real schema (PGlite, every
// migration applied): print_config validation (API and table), the print
// event shapes (older agents' and print-security), idempotent ingest through
// the agent route, privacy guarantees, incident/alert conversion per outcome
// and verdict, delivery of print_config in the agent's effective policy, the
// console list route, and the agent <-> server field contract. Synthetic
// data; dummy credentials.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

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
const { parsePrintEventQuery } = require('../src/routes/printEvents');
const {
  validatePrintConfig, validatePrintEventItem, toPrintRow, PRINT_DETECTORS, PRINT_DECISION_REASONS, PRINT_DESTINATIONS,
} = require('../src/lib/printSecurity');

const AT = '2026-10-10T09:00:00.000Z';
const CARD_DIGITS = '4532015112830366'; // synthetic, Luhn-valid

// What the agent sends (PrintJobProcessor.BuildEvent) for a sensitive job
// blocked by block_sensitive_printing.
function printEvent(overrides = {}) {
  return {
    outcome: 'blocked',
    document_name: 'Customer form.docx',
    printer_name: 'Office Laser',
    user_name: 'alice',
    page_count: 2,
    occurred_at: AT,
    event_id: crypto.randomUUID(),
    job_key: `office laser|7|${Date.now()}`,
    job_id: 7,
    lifecycle: 'gone',
    decision: 'block',
    decision_reason: 'sensitive_content',
    matched_rule: null,
    would_block: false,
    policy_source: 'block_sensitive_printing',
    policy_hash: 'resolved-hash-1',
    policy_id: null,
    enforcement_result: 'succeeded',
    enforcement_detail: 'paused on arrival, then deleted',
    possible_leakage: false,
    hold_result: 'deleted',
    destination_type: 'local_physical',
    destination_confidence: 'high',
    destination_evidence: 'local device port (USB001)',
    printer_meta: {
      printer_id: 'office laser', server_name: null, share_name: null, port_name: 'USB001', port_monitor: 'USB Monitor',
      driver_name: 'HP Universal Printing PCL 6', datatype: 'RAW', is_network: false, is_shared: false, is_local: true,
      starts_after_last_page: false, metadata_status: 'complete', metadata_error: null,
    },
    document_meta: {
      size_bytes: 4096, total_pages: 2, pages_printed: null, copies: 1, datatype: 'NT EMF 1.008', spool_format: 'xps',
      source_path_status: 'not_provided_by_spooler', title_available: true,
    },
    user_context: {
      user_name: 'alice', submitting_machine: 'WS-042', session_id: 3, session_attribution: 'matched_single_session',
      application: null, application_attribution: 'unavailable: the print spooler does not report the submitting process',
    },
    inspection_status: 'inspected',
    inspection_detail: null,
    findings: [
      { detector: 'card_number', category: 'financial', confidence: 0.95, masked_value: '**** **** **** 0366', count: 1, reason: 'Luhn-valid card number' },
    ],
    verdict: 'sensitive',
    confidence: 0.95,
    risk_score: 54,
    risk_band: 'high',
    risk_reasons: [{ code: 'content:card_number', points: 54, description: 'payment card number found (confidence 0.95)' }],
    submitted_at: AT,
    observed_at: AT,
    ...overrides,
  };
}

const allowedClean = (o = {}) => printEvent({
  outcome: 'allowed', decision: 'allow', decision_reason: 'default_allow', enforcement_result: 'not_requested',
  enforcement_detail: null, hold_result: 'none', policy_source: 'monitor_printing', findings: [], verdict: 'clean',
  confidence: 0, risk_score: 0, risk_band: 'low', risk_reasons: [], lifecycle: 'printing', ...o,
});

const legacyEvent = (o = {}) => ({
  outcome: 'blocked', document_name: 'old.docx', printer_name: 'Office Laser', user_name: 'bob', page_count: 1, occurred_at: AT, ...o,
});

// ---------------------------------------------------------------------------
// print_config (API)
// ---------------------------------------------------------------------------

describe('print_config validation (API)', () => {
  test('absent / null / empty means defaults: nothing stored', () => {
    assert.deepEqual(validatePrintConfig(undefined), { value: null });
    assert.deepEqual(validatePrintConfig(null), { value: null });
    assert.deepEqual(validatePrintConfig({}), { value: null });
  });

  test('a full valid config is normalized', () => {
    const { value, error } = validatePrintConfig({
      inspect_content: true,
      detectors: ['card_number', 'iban', 'card_number'],
      min_confidence: 0.654,
      block_min_risk: 60,
      alert_min_risk: 30,
      sensitive_action: 'block',
      suspicious_action: 'allow',
      unclassified_action: 'block',
      default_action: 'allow',
      allow_rules_override_sensitive: false,
      allowed_printers: ['HR Laser', ' HR Laser '],
      blocked_printers: ['\\\\printsrv\\*'],
      allowed_users: ['CORP\\alice'],
      blocked_users: ['temp_*'],
      allowed_apps: [],
      blocked_apps: [],
      allowed_destinations: ['local_physical'],
      blocked_destinations: ['pdf_virtual', 'file', 'pdf_virtual'],
      hold_jobs_for_inspection: true,
      max_inspect_mb: 20,
      inspect_timeout_seconds: 45,
    });
    assert.equal(error, undefined);
    assert.deepEqual(value, {
      inspect_content: true,
      allow_rules_override_sensitive: false,
      hold_jobs_for_inspection: true,
      detectors: ['card_number', 'iban'],
      min_confidence: 0.65,
      block_min_risk: 60,
      alert_min_risk: 30,
      max_inspect_mb: 20,
      inspect_timeout_seconds: 45,
      sensitive_action: 'block',
      suspicious_action: 'allow',
      unclassified_action: 'block',
      default_action: 'allow',
      allowed_printers: ['HR Laser'],
      blocked_printers: ['\\\\printsrv\\*'],
      allowed_users: ['CORP\\alice'],
      blocked_users: ['temp_*'],
      allowed_destinations: ['local_physical'],
      blocked_destinations: ['pdf_virtual', 'file'],
    });
  });

  test('invalid values are rejected with a specific message', () => {
    const bad = [
      [[], 'print_config must be an object'],
      [{ ocr: true }, 'print_config.ocr is not a recognized setting'],
      [{ inspect_content: 'yes' }, 'must be a boolean'],
      [{ detectors: ['passport_number'] }, 'invalid value'],
      [{ detectors: [] }, 'at least one detector'],
      [{ min_confidence: 1.5 }, 'between 0 and 1'],
      [{ block_min_risk: 50.5 }, 'integer between 0 and 100'],
      [{ block_min_risk: 20, alert_min_risk: 40 }, 'must not be greater than block_min_risk'],
      [{ max_inspect_mb: 500 }, 'between 1 and 200'],
      [{ inspect_timeout_seconds: 1 }, 'between 5 and 120'],
      [{ sensitive_action: 'quarantine' }, 'must be one of: allow, block'],
      [{ blocked_printers: 'HR' }, 'must be an array'],
      [{ blocked_printers: ['bad\u0007name'] }, 'invalid entry'],
      [{ blocked_users: ['alice; drop table'] }, 'invalid entry'],
      [{ blocked_apps: ['notepad.exe'] }, 'blocked_apps is not supported: Windows does not report which application'],
      [{ allowed_apps: ['*'] }, 'allowed_apps is not supported'],
      [{ allowed_apps: 'winword.exe' }, 'allowed_apps is not supported'],
      [{ blocked_destinations: ['moon'] }, 'invalid destination'],
      [{ allowed_users: Array.from({ length: 201 }, (_, i) => `u${i}`) }, 'at most 200'],
    ];
    for (const [cfg, message] of bad) {
      const { error } = validatePrintConfig(cfg);
      assert.ok(error && error.includes(message), `${JSON.stringify(cfg).slice(0, 60)} -> ${error}`);
    }
  });

  test('print_config only on the two print policy types; block_printing still takes none', async () => {
    const base = { name: 'Print', enabled: true, target_type: 'all' };
    assert.equal(await validatePolicyInput({ ...base, type: 'monitor_printing', print_config: { inspect_content: true } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_sensitive_printing', print_config: { blocked_destinations: ['file'] } }), null);
    assert.equal(await validatePolicyInput({ ...base, type: 'block_printing' }), null);
    assert.match(await validatePolicyInput({ ...base, type: 'block_printing', print_config: { inspect_content: true } }),
      /only be set on a monitor_printing or block_sensitive_printing/);
    assert.match(await validatePolicyInput({ ...base, type: 'monitor_printing', print_config: { min_confidence: 2 } }), /min_confidence/);
  });

  test('vocabularies match the agent and the migration', () => {
    const root = path.join(__dirname, '../../..');
    const detectorSource = fs.readFileSync(path.join(root, 'agent/Services/PrintSensitiveDetector.cs'), 'utf8');
    const agentDetectors = [...detectorSource.matchAll(/public const string \w+ = ClipboardDetectors\.\w+;/g)].length;
    assert.equal(agentDetectors, PRINT_DETECTORS.length);
    const security = fs.readFileSync(path.join(root, 'agent/Services/PrintSecurity.cs'), 'utf8');
    for (const reason of PRINT_DECISION_REASONS) assert.ok(security.includes(`"${reason}"`), reason);
    for (const destination of PRINT_DESTINATIONS) assert.ok(security.includes(`"${destination}"`), destination);
    const migration = fs.readFileSync(path.join(root, 'manager/supabase/migrations/0038_print_security.sql'), 'utf8');
    for (const d of PRINT_DETECTORS) assert.ok(migration.includes(`'${d}'`), d);
    for (const r of PRINT_DECISION_REASONS) assert.ok(migration.includes(`'${r}'`), r);
  });

  test('the event fields the agent serializes are exactly the ones the server accepts', () => {
    const models = fs.readFileSync(path.join(__dirname, '../../../agent/Models/FileEventModels.cs'), 'utf8');
    const record = models.slice(models.indexOf('public record PrintEventItem('), models.indexOf('public record PrintPrinterMeta('));
    const agentFields = [...record.matchAll(/JsonPropertyName\("([a-z_]+)"\)/g)].map((m) => m[1]).sort();
    // + decision provenance (0060), accepted by the route beside the event.
    const { PROVENANCE_KEYS } = require('../src/lib/policyProvenance');
    assert.deepEqual(agentFields, [...Object.keys(printEvent()), ...PROVENANCE_KEYS].sort());
    for (const [name, sample] of [['PrintPrinterMeta', printEvent().printer_meta], ['PrintDocumentMeta', printEvent().document_meta],
      ['PrintUserContext', printEvent().user_context], ['PrintFindingItem', printEvent().findings[0]], ['PrintRiskReasonItem', printEvent().risk_reasons[0]]]) {
      const start = models.indexOf(`public record ${name}(`);
      const body = models.slice(start, models.indexOf(');', start));
      assert.deepEqual([...body.matchAll(/JsonPropertyName\("([a-z_]+)"\)/g)].map((m) => m[1]).sort(), Object.keys(sample).sort(), name);
    }
  });
});

// ---------------------------------------------------------------------------
// Events (API)
// ---------------------------------------------------------------------------

describe('print event validation (API)', () => {
  test('blocked, allowed, monitoring would-block and attempted events are accepted', () => {
    assert.equal(validatePrintEventItem(printEvent(), 0), null);
    assert.equal(validatePrintEventItem(allowedClean(), 0), null);
    assert.equal(validatePrintEventItem(printEvent({
      outcome: 'allowed', decision: 'block', would_block: true, enforcement_result: 'not_requested', enforcement_detail: null,
      hold_result: 'none', policy_source: 'monitor_printing',
    }), 0), null);
    for (const enf of ['failed', 'unconfirmed', 'too_late']) {
      assert.equal(validatePrintEventItem(printEvent({ outcome: 'attempted', enforcement_result: enf, possible_leakage: true }), 0), null, enf);
    }
  });

  test('older agents\' events are accepted unchanged, including nulls for new keys', () => {
    assert.equal(validatePrintEventItem(legacyEvent(), 0), null);
    assert.equal(validatePrintEventItem(legacyEvent({ outcome: 'attempted', page_count: null, user_name: null }), 0), null);
    // A newer agent re-sending a queued legacy line serializes the new keys as null.
    assert.equal(validatePrintEventItem({ ...legacyEvent(), event_id: null, findings: null, verdict: null }, 0), null);
    assert.match(validatePrintEventItem(legacyEvent({ outcome: 'allowed' }), 0), /outcome must be one of: blocked, attempted/);
    assert.match(validatePrintEventItem(legacyEvent({ verdict: 'sensitive' }), 0), /requires event_id/);
    assert.deepEqual(Object.keys(toPrintRow('e', legacyEvent())).sort(),
      ['document_name', 'endpoint_id', 'occurred_at', 'outcome', 'page_count', 'printer_name', 'user_name']);
  });

  test('an application-rule decision without an attributed application is refused', () => {
    const allowedByApp = { outcome: 'allowed', decision: 'allow', enforcement_result: 'not_requested', enforcement_detail: null, hold_result: 'none' };
    for (const o of [
      { decision_reason: 'blocked_app', matched_rule: 'app:winword.exe' },
      { ...allowedByApp, decision_reason: 'allowed_app', matched_rule: 'app:notepad.exe' },
      { decision_reason: 'blocked_printer', matched_rule: 'app:winword.exe' },
    ]) {
      assert.match(validatePrintEventItem(printEvent(o), 0), /cites an application rule but no application was attributed/);
    }
    assert.equal(validatePrintEventItem(printEvent({ decision_reason: 'blocked_printer', matched_rule: 'printer:office laser' }), 0), null);
  });

  test('inconsistent outcomes are refused: nothing is "blocked" unless deletion was confirmed', () => {
    const bad = [
      printEvent({ enforcement_result: 'unconfirmed' }),
      printEvent({ enforcement_result: 'too_late', possible_leakage: true }),
      printEvent({ outcome: 'attempted', enforcement_result: 'succeeded', possible_leakage: false }),
      printEvent({ outcome: 'attempted', enforcement_result: 'failed', possible_leakage: false }),
      printEvent({ outcome: 'allowed', enforcement_result: 'not_requested' }), // decision block without would_block
      printEvent({ outcome: 'blocked', decision: 'allow' }),
      printEvent({ risk_band: 'critical' }), // band must follow the score
      allowedClean({ verdict: 'sensitive' }), // no findings but sensitive
    ];
    for (const e of bad) assert.ok(validatePrintEventItem(e, 0), JSON.stringify(e).slice(0, 80));
  });

  test('raw content can never be sent', () => {
    const cases = [
      [{ text: 'document text' }, 'text is not an accepted field'],
      [{ document_text: 'x' }, 'not an accepted field'],
      [{ spool_data: 'UEsDBA' }, 'not an accepted field'],
      [{ source_path: 'C:\\Users\\alice\\payroll.xlsx' }, 'not an accepted field'],
      [{ findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: CARD_DIGITS, count: 1, reason: 'x' }] }, 'masked value'],
      [{ findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: `****${CARD_DIGITS}`, count: 1, reason: 'x' }] }, 'masked value'],
      [{ findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: '****', count: 1, reason: 'x', text: CARD_DIGITS }] }, 'exactly'],
      [{ printer_meta: { ...printEvent().printer_meta, document_text: 'x' } }, 'not an accepted field'],
      [{ document_meta: { ...printEvent().document_meta, source_path_status: 'C:\\x.docx' } }, 'not_provided_by_spooler'],
    ];
    for (const [overrides, message] of cases) {
      const err = validatePrintEventItem(printEvent(overrides), 0);
      assert.ok(err && err.includes(message), `${JSON.stringify(overrides).slice(0, 60)} -> ${err}`);
    }
  });

  test('console list query is validated', () => {
    assert.deepEqual(parsePrintEventQuery({}).value.page, 1);
    assert.equal(parsePrintEventQuery({ outcome: 'blocked', verdict: 'sensitive', destination_type: 'pdf_virtual' }).error, undefined);
    assert.match(parsePrintEventQuery({ outcome: 'deleted' }).error, /outcome/);
    assert.match(parsePrintEventQuery({ verdict: 'evil' }).error, /verdict/);
    assert.match(parsePrintEventQuery({ endpoint_id: 'x' }).error, /endpoint_id/);
    assert.equal(parsePrintEventQuery({ pageSize: '5000' }).value.pageSize, 200);
  });
});

// ---------------------------------------------------------------------------
// PostgreSQL (all migrations)
// ---------------------------------------------------------------------------

describe('migration 0038 in PostgreSQL', () => {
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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['print_events']);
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
    const res = await fetch(`${base}/api/agents/print-events`, {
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

  const rows = async () => (await db.query(`select * from public.print_events where endpoint_id = $1 order by occurred_at, event_id`, [endpointId])).rows;
  const incidents = async () => (await db.query(
    `select i.summary, i.action_taken, i.policy_id, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
     where i.endpoint_id = $1 and i.source = 'printing' order by i.summary`, [endpointId])).rows;

  test('decision provenance (0060): stored when sent, optional, and validated', async () => {
    const h = 'e'.repeat(64);
    const decision = '8b1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f';
    const ok = await post([printEvent({ policy_version: 3, policy_content_hash: h, policy_decision_id: decision })]);
    assert.equal(ok.status, 200, JSON.stringify(ok.body));
    const [row] = await rows();
    assert.deepEqual([row.policy_version, row.policy_content_hash, row.policy_decision_id], [3, h, decision]);
    const bad = await post([printEvent({ policy_content_hash: h })]);
    assert.equal(bad.status, 400);
    assert.match(bad.body.error, /need the policy_decision_id/);
  });

  test('blocked, attempted, allowed-sensitive and allowed-clean jobs: stored, and incidentized only when they matter', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type) values ('p', 'block_sensitive_printing', true, 'all') returning id`)).rows[0].id;
    const events = [
      printEvent({ policy_id: policyId }),
      printEvent({ outcome: 'attempted', enforcement_result: 'failed', enforcement_detail: 'SetJob(DELETE) failed (Win32 error 5)', possible_leakage: true,
        job_key: 'k-attempted', occurred_at: '2026-10-10T09:00:01.000Z' }),
      printEvent({ outcome: 'allowed', would_block: true, enforcement_result: 'not_requested', enforcement_detail: null, hold_result: 'none',
        policy_source: 'monitor_printing', job_key: 'k-monitor', occurred_at: '2026-10-10T09:00:02.000Z', destination_type: 'pdf_virtual',
        risk_score: 64, risk_reasons: [{ code: 'content:card_number', points: 54, description: 'card' }, { code: 'destination:pdf_virtual', points: 10, description: 'pdf' }] }),
      allowedClean({ job_key: 'k-clean', occurred_at: '2026-10-10T09:00:03.000Z' }),
      allowedClean({ job_key: 'k-unclassified', occurred_at: '2026-10-10T09:00:04.000Z', verdict: 'unclassified', inspection_status: 'unsupported_format',
        inspection_detail: 'printer-language spool data (pcl) is not parsed' }),
    ];
    const r = await post(events);
    assert.deepEqual([r.status, r.body], [200, { ok: true, inserted: 5 }]);

    const stored = await rows();
    assert.equal(stored.length, 5);
    const blocked = stored.find((x) => x.outcome === 'blocked');
    assert.deepEqual(blocked.findings, events[0].findings);
    assert.equal(blocked.printer_meta.port_name, 'USB001');
    assert.equal(blocked.document_meta.source_path_status, 'not_provided_by_spooler');
    assert.equal(blocked.user_context.session_id, 3);
    assert.equal(blocked.destination_type, 'local_physical');
    assert.equal(Number(blocked.confidence), 0.95);
    assert.ok(!JSON.stringify(stored).includes(CARD_DIGITS));

    const inc = await incidents();
    assert.equal(inc.length, 3, JSON.stringify(inc.map((i) => i.summary)));
    const blockedInc = inc.find((i) => i.summary.includes('was blocked'));
    assert.equal(blockedInc.action_taken, 'blocked');
    assert.equal(blockedInc.severity, 'warning');
    assert.equal(blockedInc.policy_id, policyId);
    assert.match(blockedInc.summary, /^Print job "Customer form\.docx" on "Office Laser" \(local physical\) was blocked \[sensitive content; sensitive content: card number; risk 54 high\]\.$/);
    const attemptedInc = inc.find((i) => i.summary.includes('may have printed'));
    assert.equal(attemptedInc.severity, 'critical');
    assert.match(attemptedInc.summary, /deletion failed -- it may have printed/);
    const allowedInc = inc.find((i) => i.action_taken === 'allowed');
    assert.match(allowedInc.summary, /blocking is off; policy would block it/);
    assert.equal(allowedInc.severity, 'warning');
  });

  test('a re-sent batch creates no duplicate row, incident or alert', async () => {
    const batch = [printEvent(), printEvent({ job_key: 'k2', outcome: 'attempted', enforcement_result: 'too_late', possible_leakage: true })];
    assert.equal((await post(batch)).status, 200);
    assert.equal((await post(batch)).status, 200);
    assert.equal((await rows()).length, 2);
    assert.equal((await incidents()).length, 2);
  });

  test('an older agent\'s event and a mixed batch are stored; the old event is incidentized as before', async () => {
    const r = await post([legacyEvent(), legacyEvent({ outcome: 'attempted' }), allowedClean()]);
    assert.deepEqual([r.status, r.body], [200, { ok: true, inserted: 3 }]);
    const stored = await rows();
    assert.equal(stored.filter((x) => x.event_id === null).length, 2);
    const inc = await incidents();
    assert.equal(inc.length, 2);
    assert.ok(inc.some((i) => i.summary === 'Print job "old.docx" on "Office Laser" was blocked.'));
    assert.ok(inc.some((i) => /blocking may have failed/.test(i.summary)));
  });

  test('a deleted policy\'s id does not break ingest', async () => {
    const r = await post([printEvent({ policy_id: crypto.randomUUID() })]);
    assert.equal(r.status, 200);
    assert.equal((await incidents())[0].policy_id, null);
  });

  test('the table refuses unmasked findings, free-form JSON and inconsistent outcomes', async () => {
    const jsonCols = ['printer_meta', 'document_meta', 'user_context', 'findings', 'risk_reasons'];
    const insert = (overrides) => {
      const full = { ...toPrintRow(endpointId, printEvent()), ...overrides };
      const cols = Object.keys(full);
      return tryQuery(
        `insert into public.print_events (${cols.join(', ')}) values (${cols.map((c, i) => (jsonCols.includes(c) ? `$${i + 1}::jsonb` : `$${i + 1}`)).join(', ')})`,
        cols.map((c) => (jsonCols.includes(c) && full[c] !== null ? JSON.stringify(full[c]) : full[c])),
      );
    };
    const id = () => crypto.randomUUID();
    assert.equal(await insert({}), true);
    assert.equal(await insert({ event_id: id(), findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: CARD_DIGITS, count: 1, reason: 'x' }] }), false);
    assert.equal(await insert({ event_id: id(), findings: [{ detector: 'card_number', category: 'financial', confidence: 0.9, masked_value: '****', count: 1, reason: 'x', text: 'raw' }] }), false);
    assert.equal(await insert({ event_id: id(), findings: { text: 'raw document' } }), false);
    assert.equal(await insert({ event_id: id(), printer_meta: { printer_id: 'x', document_text: 'raw' } }), false);
    assert.equal(await insert({ event_id: id(), risk_reasons: [{ code: 'free text', points: 1, description: 'x' }] }), false);
    assert.equal(await insert({ event_id: id(), enforcement_result: 'unconfirmed' }), false); // "blocked" but unconfirmed
    assert.equal(await insert({ event_id: id(), outcome: 'attempted', possible_leakage: false, enforcement_result: 'failed' }), false);
    assert.equal(await insert({ event_id: id(), risk_band: 'low' }), false);
    assert.equal(await insert({ event_id: id(), destination_type: 'moon' }), false);
    assert.equal(await insert({ event_id: id(), decision_reason: 'because' }), false);
    // Older rows can't carry the new columns, and can't be 'allowed'.
    assert.equal(await tryQuery(
      `insert into public.print_events (endpoint_id, outcome, printer_name, occurred_at, verdict) values ($1, 'blocked', 'p', now(), 'sensitive')`, [endpointId]), false);
    assert.equal(await tryQuery(
      `insert into public.print_events (endpoint_id, outcome, printer_name, occurred_at) values ($1, 'allowed', 'p', now())`, [endpointId]), false);
    assert.equal(await tryQuery(
      `insert into public.print_events (endpoint_id, outcome, printer_name, occurred_at) values ($1, 'blocked', 'p', now())`, [endpointId]), true);
  });

  test('policies.print_config: shape enforced in the table, print types only; new types accepted', async () => {
    const ins = (type, cfg) => tryQuery(
      `insert into public.policies (name, type, enabled, target_type, print_config) values ('p', $1, true, 'all', $2::jsonb)`,
      [type, cfg === null ? null : JSON.stringify(cfg)]);
    assert.equal(await ins('monitor_printing', null), true);
    assert.equal(await ins('monitor_printing', { inspect_content: true, detectors: ['card_number'], min_confidence: 0.6, alert_min_risk: 20 }), true);
    assert.equal(await ins('block_sensitive_printing', {
      blocked_printers: ['\\\\srv\\*'], blocked_users: ['CORP\\bob'], blocked_apps: ['winword.exe'], blocked_destinations: ['file'],
      sensitive_action: 'block', unclassified_action: 'allow', max_inspect_mb: 20,
    }), true);
    assert.equal(await ins('block_printing', null), true);
    assert.equal(await ins('block_printing', { inspect_content: true }), false);
    assert.equal(await ins('monitor_printing', { detectors: ['passport_number'] }), false);
    assert.equal(await ins('monitor_printing', { block_min_risk: 20.5 }), false);
    assert.equal(await ins('monitor_printing', { sensitive_action: 'quarantine' }), false);
    assert.equal(await ins('monitor_printing', { blocked_destinations: ['moon'] }), false);
    assert.equal(await ins('monitor_printing', { blocked_apps: ['Report: Q3'] }), false);
    assert.equal(await ins('monitor_printing', { anything: true }), false);
  });

  test('the agent receives print_config; a change gives a new resolved hash', async () => {
    const policyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, print_config, updated_at)
       values ('pr', 'block_sensitive_printing', true, 'all', $1::jsonb, $2) returning id`,
      [JSON.stringify({ blocked_destinations: ['pdf_virtual'] }), AT])).rows[0].id;
    const legacyId = (await db.query(
      `insert into public.policies (name, type, enabled, target_type, updated_at) values ('legacy', 'block_printing', true, 'all', $1) returning id`, [AT])).rows[0].id;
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
      assert.deepEqual(first.policies.find((x) => x.id === policyId).print_config, { blocked_destinations: ['pdf_virtual'] });
      const legacy = first.policies.find((x) => x.id === legacyId);
      assert.equal(legacy.type, 'block_printing');
      assert.equal(legacy.print_config, null);

      await db.query(`update public.policies set print_config = $1::jsonb, updated_at = $2 where id = $3`,
        [JSON.stringify({ blocked_destinations: ['pdf_virtual', 'file'] }), '2026-10-10T10:00:00.000Z', policyId]);
      const second = await get();
      assert.deepEqual(second.policies.find((x) => x.id === policyId).print_config.blocked_destinations, ['pdf_virtual', 'file']);
      assert.notEqual(second.resolved_hash, first.resolved_hash);
    } finally {
      supabase.from = original;
    }
  });
});
