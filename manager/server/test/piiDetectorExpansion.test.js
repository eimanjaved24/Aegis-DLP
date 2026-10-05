// Migration 0034 and the PII discovery completion around it, against the real
// schema (PGlite, every migration applied): every detection type is stored
// and turned into an incident + alert by 0022's trigger, values are stored
// exactly as the agent masked and scored them, a re-sent batch is not stored
// (or incidentized) twice, the policy's min_confidence is validated by the
// API and the table, and the agent receives it in its effective policy.
// Synthetic values only; dummy credentials.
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
const { validateDiscoveryConfig } = require('../src/routes/policies');
const { BUILT_IN_DETECTORS, PII_DETECTION_TYPES, CUSTOM_RULE_DETECTION_TYPES } = require('../src/lib/piiDetectionTypes');

const AT = '2026-10-05T12:00:00.000Z';

async function withServer(app, fn) {
  const server = app.listen(0);
  try {
    return await fn(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.close();
  }
}

// What the agent's detector produces for each type (masked as the agent
// masks it -- see PiiDiscoveryDetector).
const SAMPLES = {
  card_number: { masked_value: '4111 **** **** 1111', confidence: 0.98, checksum: true },
  iban: { masked_value: 'GB29****************19', confidence: 0.98, checksum: true },
  bank_account: { masked_value: '********9012', confidence: 0.85 },
  national_id: { masked_value: '42101-****567-1', confidence: 0.8 },
  phone: { masked_value: '+92**********67', confidence: 0.8 },
  email: { masked_value: 'a***@contoso-corp.com', confidence: 0.88 },
  passport_number: { masked_value: 'AB*****67', confidence: 0.85 },
  customer_id: { masked_value: 'CU*****13', confidence: 0.8 },
  order_id: { masked_value: 'OR**********23', confidence: 0.8 },
  address: { masked_value: '****, Islamabad', confidence: 0.8 },
  date_of_birth: { masked_value: '** ****** 1991', confidence: 0.85 },
  custom_regex: { masked_value: 'EM******56', confidence: 0.6, rule_name: 'Employee badge' },
  custom_keyword: { masked_value: 'F*****', confidence: 0.5, rule_name: 'Codename' },
};

function piiEvent(type, overrides = {}) {
  const s = SAMPLES[type];
  return {
    detection_type: type,
    rule_name: s.rule_name ?? null,
    masked_value: s.masked_value,
    confidence: s.confidence,
    risk_score: Math.round(s.confidence * 100),
    has_checksum: Boolean(s.checksum),
    checksum_valid: Boolean(s.checksum),
    file_path: 'C:\\Users\\Synthetic\\Documents\\record.txt',
    file_name: 'record.txt',
    extension: 'txt',
    location_type: 'documents',
    policy_id: null,
    occurred_at: AT,
    content_source: 'text',
    scan_trigger: 'on_change',
    event_id: crypto.randomUUID(),
    ...overrides,
  };
}

describe('pii_scan_events with the full detector set (PostgreSQL)', () => {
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
    restore = routeFileEventsToDb(supabase, db, () => endpointId, ['pii_scan_events']);
  });
  afterEach(async () => {
    restore();
    await db.query('rollback');
  });

  const post = (events) => withServer(app, async (base) => {
    const res = await fetch(`${base}/api/agents/pii-scan-events`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' },
      body: JSON.stringify({ events }),
    });
    return { status: res.status, body: await res.json() };
  });

  test('every detection type is stored as sent and becomes an incident with an alert', async () => {
    const events = PII_DETECTION_TYPES.map((t) => piiEvent(t));
    const res = await post(events);
    assert.equal(res.status, 200, JSON.stringify(res.body));

    const { rows } = await db.query(
      `select detection_type, rule_name, masked_value, confidence::text as confidence, risk_score, has_checksum,
              checksum_valid, file_path, file_name, extension, location_type, content_source, scan_trigger, event_id, endpoint_id
       from public.pii_scan_events order by detection_type`,
    );
    assert.equal(rows.length, PII_DETECTION_TYPES.length);
    for (const row of rows) {
      const sent = events.find((e) => e.detection_type === row.detection_type);
      assert.equal(row.masked_value, sent.masked_value, row.detection_type);
      assert.equal(Number(row.confidence), sent.confidence, row.detection_type);
      assert.match(row.confidence, /^\d\.\d{2}$/); // numeric(3,2)
      assert.equal(row.risk_score, sent.risk_score);
      assert.equal(row.checksum_valid, sent.checksum_valid);
      assert.equal(row.rule_name, sent.rule_name);
      assert.deepEqual(
        [row.file_path, row.file_name, row.extension, row.location_type, row.content_source, row.scan_trigger, row.event_id, row.endpoint_id],
        [sent.file_path, sent.file_name, 'txt', 'documents', 'text', 'on_change', sent.event_id, endpointId],
      );
    }

    const incidents = (await db.query(
      `select i.summary, i.source, i.action_taken, a.severity
       from public.incidents i join public.alerts a on a.incident_id = i.id`,
    )).rows;
    assert.equal(incidents.length, PII_DETECTION_TYPES.length);
    assert.ok(incidents.every((i) => i.source === 'pii_discovery' && i.action_taken === 'logged'));
    for (const t of BUILT_IN_DETECTORS) {
      assert.ok(incidents.some((i) => i.summary.includes(`: ${t} (risk`)), t);
    }
    for (const rule of ['Employee badge', 'Codename']) {
      assert.ok(incidents.some((i) => i.summary.includes(`custom rule "${rule}"`)), rule);
    }
    // Severity still means "checksum-validated": only card and IBAN warn.
    assert.equal(incidents.filter((i) => i.severity === 'warning').length, 2);
  });

  test('the table itself rejects an unknown detection type', async () => {
    await db.query('savepoint s');
    await assert.rejects(db.query(
      `insert into public.pii_scan_events (endpoint_id, detection_type, masked_value, confidence, risk_score, file_path, file_name, location_type)
       values ($1, 'ssn', '***', 0.5, 50, 'p', 'f', 'documents')`, [endpointId]));
    await db.query('rollback to savepoint s');
  });

  test('a re-sent batch is not stored or incidentized twice (event_id)', async () => {
    const batch = [piiEvent('email'), piiEvent('date_of_birth')];
    assert.equal((await post(batch)).status, 200);
    // The agent never saw the first response, so it sends the same batch,
    // plus a new detection queued since.
    const retry = [...batch, piiEvent('address')];
    assert.equal((await post(retry)).status, 200);

    const count = async (table) => Number((await db.query(`select count(*) from public.${table}`)).rows[0].count);
    assert.equal(await count('pii_scan_events'), 3);
    assert.equal(await count('incidents'), 3);
    assert.equal(await count('alerts'), 3);
  });

  test('events from older agents (no event_id) are still stored, every time', async () => {
    const legacy = piiEvent('phone', { event_id: undefined });
    delete legacy.event_id;
    assert.equal((await post([legacy])).status, 200);
    assert.equal((await post([legacy])).status, 200);
    const { rows } = await db.query('select event_id from public.pii_scan_events');
    assert.deepEqual(rows, [{ event_id: null }, { event_id: null }]);
  });

  test('an invalid event_id rejects the batch before anything is stored', async () => {
    const res = await post([piiEvent('email'), piiEvent('email', { event_id: 'not-a-uuid' })]);
    assert.equal(res.status, 400);
    assert.match(res.body.error, /events\[1\]\.event_id/);
    assert.equal(Number((await db.query('select count(*) from public.pii_scan_events')).rows[0].count), 0);
  });
});

describe('discovery_config.min_confidence', () => {
  const base = { location_types: ['documents'], detectors: ['email'], trigger: 'on_change' };

  test('optional: absent or null stays absent, so existing policies keep reporting everything', () => {
    assert.equal('min_confidence' in validateDiscoveryConfig(base).value, false);
    assert.equal('min_confidence' in validateDiscoveryConfig({ ...base, min_confidence: null }).value, false);
  });

  test('a number from 0 to 1, stored to two decimals', () => {
    assert.equal(validateDiscoveryConfig({ ...base, min_confidence: 0 }).value.min_confidence, 0);
    assert.equal(validateDiscoveryConfig({ ...base, min_confidence: 1 }).value.min_confidence, 1);
    assert.equal(validateDiscoveryConfig({ ...base, min_confidence: 0.7 }).value.min_confidence, 0.7);
    assert.equal(validateDiscoveryConfig({ ...base, min_confidence: 0.755 }).value.min_confidence, 0.76);
  });

  test('anything else is rejected server-side', () => {
    for (const bad of [-0.01, 1.01, '0.7', true, Number.NaN, Infinity, [0.5], {}]) {
      assert.match(validateDiscoveryConfig({ ...base, min_confidence: bad }).error, /min_confidence must be a number between 0 and 1/,
        JSON.stringify(bad));
    }
  });

  test('every new detector is accepted in a policy', () => {
    for (const d of ['email', 'bank_account', 'customer_id', 'order_id', 'address', 'date_of_birth']) {
      assert.deepEqual(validateDiscoveryConfig({ ...base, detectors: [d] }).value.detectors, [d]);
    }
  });

  describe('in PostgreSQL', () => {
    let db;
    before(async () => {
      ({ db } = await createMigratedDb());
    });
    after(async () => {
      await db.close();
    });

    async function tryInsert(config) {
      await db.query('savepoint s');
      try {
        await db.query(
          `insert into public.policies (name, type, enabled, target_type, discovery_config) values ('p', 'pii_discovery', true, 'all', $1::jsonb)`,
          [JSON.stringify(config)],
        );
        await db.query('release savepoint s');
        return true;
      } catch {
        await db.query('rollback to savepoint s');
        return false;
      }
    }

    test('the table backs up the API range check', async () => {
      await db.query('begin');
      try {
        assert.equal(await tryInsert(base), true);
        assert.equal(await tryInsert({ ...base, min_confidence: null }), true);
        assert.equal(await tryInsert({ ...base, min_confidence: 0 }), true);
        assert.equal(await tryInsert({ ...base, min_confidence: 0.85 }), true);
        assert.equal(await tryInsert({ ...base, min_confidence: 1 }), true);
        assert.equal(await tryInsert({ ...base, min_confidence: 1.2 }), false);
        assert.equal(await tryInsert({ ...base, min_confidence: -0.1 }), false);
        assert.equal(await tryInsert({ ...base, min_confidence: '0.5' }), false);
      } finally {
        await db.query('rollback');
      }
    });

    test('the agent receives the threshold in its effective policy, and a change gives a new resolved_hash', async () => {
      await db.query('begin');
      const original = supabase.from;
      try {
        const endpointId = await createEndpoint(db);
        const config = validateDiscoveryConfig({ ...base, detectors: [...BUILT_IN_DETECTORS], min_confidence: 0.7 }).value;
        const { id } = (await db.query(
          `insert into public.policies (name, type, enabled, target_type, discovery_config, updated_at)
           values ('Discovery', 'pii_discovery', true, 'all', $1::jsonb, $2) returning id`,
          [JSON.stringify(config), AT],
        )).rows[0];

        const chain = (result) => {
          const c = { select: () => c, eq: () => c, maybeSingle: () => Promise.resolve(result) };
          return c;
        };
        supabase.from = (table) => {
          if (table === 'endpoint_secrets') return chain({ data: { endpoint_id: endpointId }, error: null });
          if (table === 'endpoints') return chain({ data: { id: endpointId, group_id: null }, error: null });
          if (table === 'policies') {
            return { select: async () => ({ data: (await db.query('select * from public.policies')).rows, error: null }) };
          }
          throw new Error(`unexpected supabase.from("${table}")`);
        };

        const app = express();
        app.use('/api/agents', agents.router);
        const getPolicy = () => withServer(app, async (b) => (await fetch(`${b}/api/agents/policy`, {
          headers: { authorization: 'Bearer test-token' },
        })).json());

        const first = await getPolicy();
        const pii = first.policies.find((p) => p.id === id);
        assert.equal(pii.discovery_config.min_confidence, 0.7);
        assert.deepEqual(pii.discovery_config.detectors, [...BUILT_IN_DETECTORS]);

        // An admin edit stores a new config and bumps updated_at (what
        // routes/policies.js's PATCH does), so agents see a new hash and
        // rebuild their detector config.
        await db.query(
          `update public.policies set discovery_config = $1::jsonb, updated_at = $2 where id = $3`,
          [JSON.stringify({ ...config, min_confidence: 0.9 }), '2026-10-05T13:00:00.000Z', id],
        );
        const second = await getPolicy();
        assert.equal(second.policies.find((p) => p.id === id).discovery_config.min_confidence, 0.9);
        assert.notEqual(second.resolved_hash, first.resolved_hash);
      } finally {
        supabase.from = original;
        await db.query('rollback');
      }
    });
  });
});

describe('custom-rule types still require a rule name', () => {
  test('on ingest', () => {
    for (const t of CUSTOM_RULE_DETECTION_TYPES) {
      assert.match(agents.validatePiiScanEventItem(piiEvent(t, { rule_name: null }), 0), /rule_name is required/);
    }
  });
});
