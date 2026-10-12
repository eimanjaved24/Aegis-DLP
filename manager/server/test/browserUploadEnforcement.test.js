// Browser upload security, Phase 2 (migration 0042) against the real schema
// (PGlite, every migration applied): enforcement settings, upload-attempt
// events produced by the real agent pipeline
// (test/fixtures/browser-upload-agent-phase2-events.json, written by the
// agent's BrowserUploadEnforcementTests), forged or impossible enforcement
// and completion claims refused by the API and by the table, incidents,
// extension health, console filters, and the upgrade from 0041.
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
  validateBrowserUploadConfig, validateBrowserUploadEventItem, validateExtensionStatus, toBrowserUploadRow, BU_P2_ENFORCEMENT, BU_UPLOAD_STATES, PHASE2_KEYS,
} = require('../src/lib/browserUploadSecurity');

const ROOT = path.join(__dirname, '../../..');
const P2 = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/browser-upload-agent-phase2-events.json'), 'utf8')).events;
const P1 = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/browser-upload-agent-events.json'), 'utf8')).events;
const byStatus = (s) => structuredClone(P2.find((e) => e.enforcement_status === s));
const fresh = (e, o = {}) => ({ ...structuredClone(e), event_id: crypto.randomUUID(), ...o });

describe('browser_upload_config: Phase 2 settings', () => {
  test('defaults store nothing; values are kept; invalid values are refused', async () => {
    assert.deepEqual(validateBrowserUploadConfig({ enforcement: 'off', fallback_mode: 'fail_open', decision_timeout_ms: 15000, warn_mode: 'confirm' }), { value: null });
    assert.deepEqual(validateBrowserUploadConfig({ enforcement: 'extension', fallback_mode: 'fail_closed', decision_timeout_ms: 5000, warn_mode: 'notify', max_file_size_mb: 100 }).value,
      { enforcement: 'extension', fallback_mode: 'fail_closed', warn_mode: 'notify', decision_timeout_ms: 5000, max_file_size_mb: 100 });
    for (const [cfg, msg] of [
      [{ enforcement: 'network' }, 'off, extension'],
      [{ fallback_mode: 'fail_silent' }, 'fail_open, fail_closed'],
      [{ decision_timeout_ms: 500 }, 'between 1000 and 60000'],
      [{ decision_timeout_ms: 1500.5 }, 'between 1000 and 60000'],
      [{ warn_mode: 'ignore' }, 'confirm, notify'],
      [{ max_file_size_mb: 0 }, 'between 1 and 1000000'],
    ]) assert.ok(validateBrowserUploadConfig(cfg).error?.includes(msg), JSON.stringify(cfg));
    assert.equal(await validatePolicyInput({ name: 'BU', enabled: true, target_type: 'all', type: 'monitor_browser_uploads',
      browser_upload_config: { enforcement: 'extension', fallback_mode: 'fail_closed' } }), null);
  });
});

describe('Phase 2 event validation (API)', () => {
  test('every agent-produced Phase 2 event is accepted', () => {
    assert.ok(P2.length >= 8);
    for (const [i, e] of P2.entries()) assert.equal(validateBrowserUploadEventItem(e, i), null, `#${i} ${e.enforcement_status}: ${validateBrowserUploadEventItem(e, i)}`);
    assert.ok(P2.every((e) => e.schema_version === 3 && ['prevented', 'unknown'].includes(e.upload_status)));
  });

  test('forged enforcement and completion claims are refused', () => {
    const blocked = byStatus('blocked');
    const allowed = byStatus('allowed');
    const history = (states) => states.map((state) => ({ state, at: '2026-10-12T09:00:00.0000000Z' }));
    const bad = [
      [{ ...blocked, outcome_verified: false }, /a block counts only with a verified "withheld" outcome/],
      [{ ...allowed, enforcement_status: 'blocked' }, /inconsistent/],
      [{ ...allowed, upload_status: 'prevented' }, /upload_status must be unknown/],
      [{ ...blocked, upload_status: 'confirmed' }, /never reported as confirmed/],
      [{ ...allowed, upload_state: 'upload_completed', state_history: history(['file_selected', 'upload_attempt_observed', 'decision_requested', 'decision_returned', 'upload_allowed_to_proceed', 'upload_completed']) },
        /upload_completed is not accepted/],
      [{ ...blocked, state_history: history(['file_selected', 'upload_blocked']) }, /valid sequence/],
      [{ ...blocked, effective_action: 'allow' }, /effective_action must be block/],
      [{ ...blocked, configured_action: 'monitor' }, /effective_action must be monitor/],
      [{ ...blocked, attempt_decision: 'allow' }, /at least as strict/],
      [{ ...blocked, decision_source: 'fallback' }, /file_identity|decision_unavailable/],
      [{ ...byStatus('fallback_blocked'), decision_source: 'agent' }, /decision_unavailable goes together/],
      [{ ...byStatus('fallback_blocked'), fallback_mode: 'fail_open' }, /fail_open fallback decides allow/],
      [{ ...blocked, outcome_verified: true, outcome: null, enforced_at: null }, /inconsistent|outcome_verified/],
      [{ ...blocked, protocol_version: 2 }, /protocol_version/],
      [{ ...blocked, destination_confidence: 'medium' }, /destination_confidence must be high/],
      [{ ...blocked, evidence: [...blocked.evidence, 'upload_confirmed'] }, /upload confirmation is not accepted/],
      [{ ...blocked, alert: false }, /alert must be true/],
      [{ ...blocked, mechanism: 'fetch' }, /mechanism/],
      [{ ...blocked, attempt_file_index: 3, attempt_file_count: 2 }, /out of range/],
      [{ ...blocked, enforcement_detail: 'CNIC 35202-1234567-1 found' }, /no personal data values/],
      [{ ...P1[0], outcome: 'withheld' }, /not an accepted field/],
    ];
    for (const [i, [e, re]] of bad.entries()) assert.match(validateBrowserUploadEventItem(e, i) || 'accepted', re, `#${i}`);
  });

  test('Phase 1 events: Phase 2 fields only as explicit nulls, never with values', () => {
    assert.equal(validateBrowserUploadEventItem({ ...P1[0], source: null, attempt_id: null, upload_state: null }, 0), null);
    assert.match(validateBrowserUploadEventItem({ ...P1[0], source: 'extension' }, 0) || 'accepted', /not an accepted field/);
    assert.match(validateBrowserUploadEventItem({ ...P1[0], upload_state: 'upload_blocked' }, 0) || 'accepted', /not an accepted field/);
  });

  test('extension health payloads are validated', () => {
    const good = { enforcement_configured: true, reported_at: '2026-10-12T09:00:00Z',
      statuses: [{ browser: 'edge', extension_version: '1.0.0', host_version: '1.0.0', protocol_version: 1, status: 'connected', connections: 1, last_seen_at: '2026-10-12T09:00:00Z' }] };
    assert.equal(validateExtensionStatus(good), null);
    for (const [patch, re] of [
      [{ statuses: [{ ...good.statuses[0], status: 'connected', connections: 0 }] }, /connections must match status/],
      [{ statuses: [{ ...good.statuses[0], browser: 'firefox' }] }, /chrome or edge/],
      [{ statuses: [good.statuses[0], good.statuses[0]] }, /once/],
      [{ token: 'x' }, /unexpected field/],
    ]) assert.match(validateExtensionStatus({ ...good, ...patch }) || 'accepted', re);
  });

  test('console outcome filters and vocabularies match the agent and the migration', () => {
    for (const o of ['blocked', 'allowed', 'warned', 'timeout', 'failed', 'not_covered']) assert.equal(parseBrowserUploadQuery({ outcome: o }).error, undefined);
    assert.match(parseBrowserUploadQuery({ outcome: 'exfiltrated' }).error, /outcome must be one of/);
    const attempts = fs.readFileSync(path.join(ROOT, 'agent/Services/BrowserUploadAttempts.cs'), 'utf8');
    const consts = (cls) => {
      const start = attempts.indexOf(`public static class ${cls}`);
      return [...attempts.slice(start, attempts.indexOf('\n}', start)).matchAll(/public const string \w+ = "([a-z_]+)";/g)].map((m) => m[1]);
    };
    assert.deepEqual(consts('BrowserUploadPhase2Enforcement').sort(), [...BU_P2_ENFORCEMENT].sort());
    assert.deepEqual(consts('BrowserUploadStates').filter((s) => s !== 'upload_completed').sort(), [...BU_UPLOAD_STATES].sort());
    const migration = fs.readFileSync(path.join(ROOT, 'manager/supabase/migrations/0042_browser_upload_enforcement.sql'), 'utf8');
    for (const s of BU_P2_ENFORCEMENT) assert.ok(migration.includes(`'${s}'`), s);
    assert.doesNotMatch(migration, /\('[a-z_]+', 'upload_completed'\)/); // no transition into it
  });
});

describe('migration 0042 in PostgreSQL', () => {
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
  after(async () => db.close());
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
    try { return await fn(`http://127.0.0.1:${server.address().port}`); } finally { server.close(); }
  }
  const post = (route, body) => withServer(async (base) => {
    const res = await fetch(`${base}/api/agents/${route}`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer t' }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  });
  async function tryInsert(row) {
    await db.query('savepoint s');
    try {
      const cols = Object.keys(row);
      await db.query(`insert into public.browser_upload_events (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`,
        cols.map((k) => row[k]));
      await db.query('release savepoint s');
      return true;
    } catch {
      await db.query('rollback to savepoint s');
      return false;
    }
  }

  test('Phase 1 and Phase 2 agent events are stored once, together; incidents say what really happened', async () => {
    const batch = [...P2, ...P1];
    assert.deepEqual(await post('browser-upload-events', { events: batch }), { status: 200, body: { ok: true, inserted: batch.length } });
    assert.equal((await post('browser-upload-events', { events: P2 })).status, 200); // resend
    const n = (await db.query('select count(*)::int n, count(attempt_id)::int p2 from public.browser_upload_events where endpoint_id = $1', [endpointId])).rows[0];
    assert.deepEqual(n, { n: batch.length, p2: P2.length });
    const inc = (await db.query(`select summary, action_taken, a.severity from public.incidents i join public.alerts a on a.incident_id = i.id
      where i.endpoint_id = $1 and i.source = 'browser_upload' and summary like 'Browser upload attempt%'`, [endpointId])).rows;
    const find = (re) => inc.find((i) => re.test(i.summary));
    const blocked = find(/Aegis-DLP blocked it/);
    assert.equal(blocked.action_taken, 'blocked');
    assert.match(blocked.summary, /^Browser upload attempt \(file input\) on upload\.example: "payroll\.csv" -- confidential content: national id x1/);
    assert.equal(find(/ENFORCEMENT FAILED/).severity, 'critical');
    assert.equal(find(/ENFORCEMENT FAILED/).action_taken, 'logged');
    assert.equal(find(/without the agent's decision token \(unverified\)/).action_taken, 'logged');
    assert.equal(find(/fail-closed fallback/).action_taken, 'logged'); // a fallback is never reported as a verified block
    assert.ok(find(/the user cancelled after an Aegis-DLP warning/));
    assert.ok(!inc.some((i) => /completed|exfiltrat|was uploaded/i.test(i.summary)));
  });

  test('the table refuses forged or impossible claims even without the API', async () => {
    const row = (e, o = {}) => toBrowserUploadRow(endpointId, fresh(e, o));
    const blocked = byStatus('blocked');
    const allowed = byStatus('allowed');
    assert.equal(await tryInsert(row(blocked)), true);
    assert.equal(await tryInsert(row(blocked, { outcome_verified: false })), false);
    assert.equal(await tryInsert(row(allowed, { enforcement_status: 'blocked' })), false);
    assert.equal(await tryInsert(row(allowed, { upload_status: 'prevented' })), false);
    assert.equal(await tryInsert(row(blocked, { upload_status: 'confirmed' })), false);
    assert.equal(await tryInsert(row(allowed, { upload_state: 'upload_completed',
      state_history: [...allowed.state_history.slice(0, -1), { state: 'upload_completed', at: '2026-10-12T09:00:00Z' }] })), false);
    assert.equal(await tryInsert(row(blocked, { state_history: [blocked.state_history[0], blocked.state_history.at(-1)] })), false);
    assert.equal(await tryInsert(row(blocked, { effective_action: 'allow' })), false);
    assert.equal(await tryInsert(row(byStatus('fallback_blocked'), { decision_source: 'agent' })), false);
    assert.equal(await tryInsert(row(blocked, { schema_version: 2 })), false); // Phase 2 fields on a Phase 1 row
    assert.equal(await tryInsert(row(P1[0], { schema_version: 2 })), true); // Phase 1 rows still fine
  });

  test('extension health is stored per endpoint and browser (latest wins)', async () => {
    const original = supabase.from;
    const calls = [];
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') { const c = { select: () => c, eq: () => c, maybeSingle: async () => ({ data: { endpoint_id: endpointId }, error: null }) }; return c; }
      if (table === 'endpoints') { const c = { select: () => c, eq: () => c, maybeSingle: async () => ({ data: { id: endpointId, group_id: null }, error: null }) }; return c; }
      if (table === 'browser_extension_status') {
        return { upsert: async (rows, opts) => {
          calls.push(opts);
          for (const r of rows) {
            const cols = Object.keys(r);
            await db.query(`insert into public.browser_extension_status (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})
              on conflict (endpoint_id, browser) do update set ${cols.filter((c) => !['endpoint_id', 'browser'].includes(c)).map((c) => `${c} = excluded.${c}`).join(', ')}`,
            cols.map((k) => r[k]));
          }
          return { error: null };
        } };
      }
      throw new Error(`unexpected ${table}`);
    };
    try {
      const status = (s, n) => ({ enforcement_configured: true, reported_at: new Date().toISOString(),
        statuses: [{ browser: 'edge', extension_version: '1.0.0', host_version: '1.0.0', protocol_version: 1, status: s, connections: n, last_seen_at: new Date().toISOString() }] });
      assert.equal((await post('browser-extension-status', status('connected', 2))).status, 200);
      assert.equal((await post('browser-extension-status', status('disconnected', 0))).status, 200);
      assert.equal((await post('browser-extension-status', { ...status('connected', 0) })).status, 400);
      const rows = (await db.query('select browser, status, connections from public.browser_extension_status where endpoint_id = $1', [endpointId])).rows;
      assert.deepEqual(rows, [{ browser: 'edge', status: 'disconnected', connections: 0 }]);
      assert.equal(calls[0].onConflict, 'endpoint_id,browser');
    } finally {
      supabase.from = original;
    }
  });
});

describe('upgrade path: 0041 database with Phase 1 rows -> 0042', () => {
  test('existing rows stay valid; Phase 2 rows insert afterwards; 0042 re-applies', async () => {
    const files = migrationFiles();
    const dir = path.join(ROOT, 'manager/supabase/migrations');
    const db = new PGlite({ extensions: { pgcrypto } });
    try {
      await db.exec(`
        create role anon; create role authenticated; create role service_role; create schema auth; create publication supabase_realtime;
        grant usage on schema public to anon, authenticated; alter default privileges in schema public grant all on tables to anon, authenticated;
        create table auth.users (id uuid primary key default gen_random_uuid(), email text, raw_user_meta_data jsonb, created_at timestamptz default now());
        create function auth.uid() returns uuid language sql stable as 'select null::uuid';
        create function auth.jwt() returns jsonb language sql stable as 'select null::jsonb';
        create function auth.role() returns text language sql stable as 'select null::text';`);
      for (const f of files.filter((x) => x < '0042')) await db.exec(fs.readFileSync(path.join(dir, f), 'utf8'));
      const ep = await createEndpoint(db);
      const insert = async (row) => {
        const cols = Object.keys(row);
        await db.query(`insert into public.browser_upload_events (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`, cols.map((k) => row[k]));
      };
      // A Phase 1 row as a 0041 server wrote it (no Phase 2 columns yet).
      const p1 = toBrowserUploadRow(ep, P1[0]);
      for (const k of PHASE2_KEYS) delete p1[k];
      await insert(p1);
      for (const f of files.filter((x) => x >= '0042')) await db.exec(fs.readFileSync(path.join(dir, f), 'utf8'));
      await db.exec(fs.readFileSync(path.join(dir, '0042_browser_upload_enforcement.sql'), 'utf8'));
      await insert(toBrowserUploadRow(ep, P2[0]));
      const rows = (await db.query('select schema_version, enforcement_status from public.browser_upload_events where endpoint_id = $1 order by schema_version', [ep])).rows;
      assert.deepEqual(rows, [{ schema_version: 2, enforcement_status: P1[0].enforcement_status }, { schema_version: 3, enforcement_status: 'blocked' }]);
    } finally {
      await db.close();
    }
  });
});
