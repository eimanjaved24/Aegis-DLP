// Compliance report (GDPR Art. 88 / PCI-DSS 12.10): the pure mapping, the
// evidence read from a real migrated database, and the three export formats.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { STATUS, buildComplianceReport, collectComplianceEvidence } = require('../src/lib/complianceReport');
const { exportReport } = require('../src/lib/reportExport');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { makeRpcClient } = require('./helpers/uebaDb');

const EMPTY = {
  incidents: [], alerts: [], auditEntries: 0, auditChain: { ok: true, checked: 0, firstBadSeq: null, reason: null },
  policyChanges: 0, enabledPolicies: 0, endpoints: 0, acknowledgedEndpoints: 0, cardFindingsFiles: 0,
  cardFindingsClipboard: 0, maskedFindings: 0, containmentCommands: 0, autoEnforcements: 0, notificationChannels: 0,
};
const byRef = (report, ref) => report.rows.find((r) => r.reference === ref);

describe('mapping', () => {
  test('covers GDPR Art. 88 and every PCI-DSS 12.10 sub-requirement it maps', () => {
    const r = buildComplianceReport(EMPTY);
    assert.deepEqual(r.rows.map((x) => `${x.framework} ${x.reference}`), [
      'GDPR Art. 88(1)', 'GDPR Art. 88(2)', 'GDPR Art. 5(1)(c)', 'GDPR Art. 5(2), Art. 30', 'GDPR Art. 33(5)', 'GDPR Art. 35',
      'PCI-DSS 12.10.1', 'PCI-DSS 12.10.3', 'PCI-DSS 12.10.5', 'PCI-DSS 12.10.6', 'PCI-DSS 12.10.7',
    ]);
    for (const row of r.rows) assert.ok(Object.values(STATUS).includes(row.status), row.reference);
    assert.equal(r.columns.length, 6);
  });

  test('a quiet period claims nothing it cannot show', () => {
    const r = buildComplianceReport(EMPTY);
    assert.equal(byRef(r, 'Art. 33(5)').status, STATUS.none);
    assert.equal(byRef(r, '12.10.7').status, STATUS.none);
    assert.equal(byRef(r, '12.10.3').status, STATUS.attention); // no channel can reach anyone
    assert.equal(byRef(r, 'Art. 35').status, STATUS.organisation);
    assert.equal(byRef(r, '12.10.1').status, STATUS.organisation);
  });

  test('activity becomes evidence with counts', () => {
    const t0 = '2026-12-01T00:00:00Z';
    const r = buildComplianceReport({
      ...EMPTY,
      incidents: [
        { status: 'resolved', action_taken: 'blocked', created_at: t0, updated_at: '2026-12-01T02:00:00Z' },
        { status: 'false_positive', action_taken: 'logged', created_at: t0, updated_at: '2026-12-01T04:00:00Z' },
        { status: 'open', action_taken: 'blocked', created_at: t0, updated_at: t0 },
      ],
      alerts: [{ severity: 'critical', acknowledged_at: t0 }, { severity: 'info', acknowledged_at: null }],
      auditEntries: 7, auditChain: { ok: true, checked: 7 }, policyChanges: 2, enabledPolicies: 2, endpoints: 3,
      acknowledgedEndpoints: 2, cardFindingsFiles: 4, cardFindingsClipboard: 1, notificationChannels: 1,
    });
    assert.match(byRef(r, '12.10.5').evidence, /2 alerts \(1 critical, 1 acknowledged\); 3 incidents, 2 blocked at the endpoint; median time to close 3\.0 h/);
    assert.equal(byRef(r, '12.10.5').status, STATUS.evidenced);
    assert.match(byRef(r, '12.10.7').evidence, /^5 card number findings \(4 in files, 1 on the clipboard\)/);
    assert.equal(byRef(r, '12.10.7').status, STATUS.evidenced);
    assert.match(byRef(r, 'Art. 88(1)').evidence, /2 enabled policies; 2 of 3 endpoints confirmed/);
    assert.match(byRef(r, '12.10.6').evidence, /1 incident marked false positive; 2 policy changes/);
    assert.equal(byRef(r, 'Art. 5(2), Art. 30').status, STATUS.evidenced);
    assert.deepEqual(r.stats.map((s) => s.value), [3, 2, 2, 'Intact']);
  });

  test('a broken audit chain is flagged wherever the log is evidence', () => {
    const r = buildComplianceReport({ ...EMPTY, auditChain: { ok: false, checked: 4, firstBadSeq: 4, reason: 'row content does not match its hash (the row was changed)' } });
    assert.equal(byRef(r, 'Art. 5(2), Art. 30').status, STATUS.attention);
    assert.equal(byRef(r, 'Art. 88(2)').status, STATUS.attention);
    assert.match(byRef(r, 'Art. 5(2), Art. 30').evidence, /BROKEN at entry #4/);
    assert.equal(r.stats[3].value, 'Broken');
  });
});

describe('evidence from the database', () => {
  let db;
  before(async () => { ({ db } = await createMigratedDb()); });
  after(async () => { await db.close(); });

  test('counts only the period, and reads the audit chain', async () => {
    const endpoint = await createEndpoint(db);
    const ep = endpoint.id || endpoint;
    await db.query(`insert into public.incidents (endpoint_id, source, summary, action_taken, status, created_at)
      values ($1, 'usb', 'in range', 'blocked', 'resolved', now() - interval '1 day'),
             ($1, 'usb', 'too old', 'blocked', 'open', now() - interval '40 days')`, [ep]);
    await db.query(`insert into public.pii_scan_events (endpoint_id, detection_type, masked_value, confidence, risk_score, file_path, file_name, location_type)
      values ($1, 'card_number', '**** 1111', 0.95, 80, 'C:\\a.txt', 'a.txt', 'desktop'),
             ($1, 'phone', '*** 12', 0.8, 30, 'C:\\b.txt', 'b.txt', 'desktop')`, [ep]);
    await db.query(`insert into public.audit_logs (actor_email, action, target_type) values ('a@example.test', 'policy.update', 'policy')`);

    const now = new Date();
    // postgrestOverDb's rpc returns scalars only; makeRpcClient handles set-returning functions
    const rpc = makeRpcClient(db);
    const client = { ...postgrestOverDb(db), rpc: rpc.rpc.bind(rpc) };
    const e = await collectComplianceEvidence(client, { fromDate: new Date(now - 7 * 86400000), toDate: now });
    // the PII rows raise incidents of their own; the 40-day-old one is outside the period
    const [{ n }] = (await db.query("select count(*)::int as n from public.incidents where created_at > now() - interval '7 days'")).rows;
    assert.equal(e.incidents.length, n);
    assert.ok(!e.incidents.some((i) => Date.parse(i.created_at) < now - 30 * 86400000));
    assert.equal(e.cardFindingsFiles, 1);
    assert.equal(e.maskedFindings, 2);
    assert.equal(e.policyChanges, 1);
    assert.equal(e.auditEntries, 1);
    assert.equal(e.auditChain.ok, true);
    assert.equal(e.endpoints, 1);

    const report = buildComplianceReport(e);
    assert.equal(byRef(report, '12.10.7').status, STATUS.evidenced);
  });
});

describe('export', () => {
  const report = {
    type: 'compliance', label: 'Compliance (GDPR Art. 88 / PCI-DSS 12.10)',
    range: { from: '2026-12-01T00:00:00.000Z', to: '2026-12-08T00:00:00.000Z' }, generated_at: '2026-12-08T00:00:00.000Z',
    exportedBy: 'auditor@example.test', ...buildComplianceReport(EMPTY),
  };

  test('csv carries every requirement row', async () => {
    const { buffer } = await exportReport(report, 'csv');
    const text = buffer.toString('utf8');
    assert.match(text, /PCI-DSS,12\.10\.7,/);
    assert.match(text, /GDPR,Art\. 88\(1\),/);
  });

  test('pdf and xlsx render', async () => {
    const pdf = await exportReport(report, 'pdf');
    assert.equal(pdf.buffer.subarray(0, 4).toString(), '%PDF');
    const xlsx = await exportReport(report, 'xlsx');
    assert.ok(xlsx.buffer.byteLength > 1000);
  });
});
