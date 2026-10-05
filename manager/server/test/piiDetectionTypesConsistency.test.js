// One list of PII detection types, everywhere. lib/piiDetectionTypes.js is
// the manager's source of truth; this test fails if the agent
// (agent/Services/PiiDetectionTypes.cs and the policy -> detector mapping in
// PiiDetectorConfigCache.cs), the console's detector picker
// (PolicyFormModal.jsx), any server validator, or any database CHECK
// (migration 0034, PGlite with every migration applied) accepts a type
// another layer rejects.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const fs = require('node:fs');
const path = require('node:path');
const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const {
  BUILT_IN_DETECTORS, CUSTOM_RULE_DETECTION_TYPES, PII_DETECTION_TYPES,
} = require('../src/lib/piiDetectionTypes');
const { validatePiiScanEventItem } = require('../src/routes/agents');
const { validateDiscoveryConfig } = require('../src/routes/policies');
const { parsePiiScanEventsQuery } = require('../src/routes/piiScanEvents');
const { validateClipboardEventItem } = require('../src/lib/textFindingEvents');

const REPO = path.join(__dirname, '..', '..', '..');
const read = (rel) => fs.readFileSync(path.join(REPO, rel), 'utf8');

// PiiDetectionTypes.cs: const name -> wire value, and the BuiltInDetectors
// array in declaration order.
function agentTypes() {
  const src = read('agent/Services/PiiDetectionTypes.cs');
  const consts = Object.fromEntries(
    [...src.matchAll(/public const string (\w+) = "([a-z_]+)";/g)].map((m) => [m[1], m[2]]),
  );
  const block = /BuiltInDetectors\s*=\s*new\[\]\s*\{([^}]*)\}/.exec(src)[1];
  const builtIns = block.split(',').map((s) => s.trim()).filter(Boolean).map((name) => consts[name]);
  return { consts, builtIns };
}

describe('detection types: one list across agent, console, server and database', () => {
  test('the shared list is built-ins plus the two custom-rule types, no duplicates', () => {
    assert.deepEqual([...PII_DETECTION_TYPES], [...BUILT_IN_DETECTORS, ...CUSTOM_RULE_DETECTION_TYPES]);
    assert.equal(new Set(PII_DETECTION_TYPES).size, PII_DETECTION_TYPES.length);
    for (const t of ['email', 'phone', 'national_id', 'card_number', 'iban', 'bank_account', 'customer_id',
      'order_id', 'address', 'date_of_birth', 'passport_number', 'custom_regex', 'custom_keyword']) {
      assert.ok(PII_DETECTION_TYPES.includes(t), t);
    }
  });

  test('agent: PiiDetectionTypes.cs names the same built-ins, in the same order, and the same wire values', () => {
    const { consts, builtIns } = agentTypes();
    assert.deepEqual(builtIns, [...BUILT_IN_DETECTORS]);
    assert.deepEqual(new Set(Object.values(consts)), new Set(PII_DETECTION_TYPES));
  });

  test('agent: the policy -> detector mapping turns on every built-in, by its shared constant', () => {
    const { consts } = agentTypes();
    const src = read('agent/Services/PiiDetectorConfigCache.cs');
    const mapped = [...src.matchAll(/detectors\.Contains\(PiiDetectionTypes\.(\w+)\)/g)].map((m) => consts[m[1]]);
    assert.deepEqual(new Set(mapped), new Set(BUILT_IN_DETECTORS));
    assert.equal(mapped.length, BUILT_IN_DETECTORS.length);
  });

  test('console: the policy form offers exactly the built-ins', () => {
    const src = read('manager/frontend/src/components/PolicyFormModal.jsx');
    const block = /const DETECTORS = \[([\s\S]*?)\n\];/.exec(src)[1];
    const values = [...block.matchAll(/value: '([a-z_]+)'/g)].map((m) => m[1]);
    assert.deepEqual(values, [...BUILT_IN_DETECTORS]);
  });

  test('server: policies accept every built-in and nothing else', () => {
    const base = { location_types: ['documents'], trigger: 'on_change' };
    assert.deepEqual(validateDiscoveryConfig({ ...base, detectors: [...BUILT_IN_DETECTORS] }).value.detectors, [...BUILT_IN_DETECTORS]);
    for (const t of [...CUSTOM_RULE_DETECTION_TYPES, 'ssn', 'Email']) {
      assert.match(validateDiscoveryConfig({ ...base, detectors: [t] }).error, /invalid value/, t);
    }
  });

  test('server: PII ingest, clipboard ingest and the console filter accept every type and nothing else', () => {
    const event = (detectionType) => ({
      detection_type: detectionType,
      rule_name: CUSTOM_RULE_DETECTION_TYPES.includes(detectionType) ? 'Rule' : null,
      masked_value: '***',
      confidence: 0.7,
      risk_score: 70,
      file_path: 'C:\\x\\a.txt',
      file_name: 'a.txt',
      location_type: 'documents',
      occurred_at: '2026-10-05T12:00:00Z',
    });
    const clip = (detectionType) => ({
      event_type: 'copy', content_kind: 'text', finding_kind: 'pii', detection_type: detectionType,
      rule_name: CUSTOM_RULE_DETECTION_TYPES.includes(detectionType) ? 'Rule' : null,
      masked_value: '***', confidence: 0.7, risk_score: 70, has_checksum: false, checksum_valid: false,
      windows_session_id: 1, user_name: 'CORP\\alice', occurred_at: '2026-10-05T12:00:00Z',
    });
    for (const t of PII_DETECTION_TYPES) {
      assert.equal(validatePiiScanEventItem(event(t), 0), null, t);
      assert.equal(validateClipboardEventItem(clip(t), 0), null, t);
      assert.equal(parsePiiScanEventsQuery({ detection_type: t }).error, undefined, t);
    }
    for (const bad of ['ssn', 'EMAIL', '']) {
      assert.match(validatePiiScanEventItem(event(bad), 0), /detection_type/, bad);
    }
    assert.match(validateClipboardEventItem(clip('ssn'), 0), /detection_type/);
    assert.match(parsePiiScanEventsQuery({ detection_type: 'ssn' }).error, /detection_type/);
  });

  describe('database CHECK constraints', () => {
    let db;
    before(async () => {
      ({ db } = await createMigratedDb());
    });
    after(async () => {
      await db.close();
    });

    for (const table of ['pii_scan_events', 'clipboard_events', 'screen_text_events']) {
      test(`${table}.detection_type allows exactly the shared list`, async () => {
        const { rows } = await db.query(
          `select pg_get_constraintdef(oid) as def from pg_constraint where conname = $1`,
          [`${table}_detection_type_check`],
        );
        assert.equal(rows.length, 1);
        const allowed = [...rows[0].def.matchAll(/'([a-z_]+)'::text/g)].map((m) => m[1]);
        assert.deepEqual(new Set(allowed), new Set(PII_DETECTION_TYPES));
        assert.equal(allowed.length, PII_DETECTION_TYPES.length);
      });
    }
  });
});
