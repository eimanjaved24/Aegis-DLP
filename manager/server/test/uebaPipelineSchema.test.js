// UEBA completion Phase 5: migration 0055 on PGlite with every migration.
// Order and idempotency; nothing existing changed (constraints, policies,
// functions, grants of 0001-0054 compared before/after); the progress table
// is service-only; every new function is caller-rights, search_path pinned,
// service_role only; argument validation; candidate selection rules; mark;
// back-fill instants; keyset read functions (ties, microseconds) and the
// overview. Synthetic users and values only.

// readModel shares UebaInputError with lib/ueba/repository.js, which loads the
// service client module; it is never called here (a PGlite stand-in is passed).
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { snapshotPayload, CONFIG_HASH } = require('./helpers/uebaEscalationFixtures');
const readModel = require('../src/lib/ueba/api/readModel');

const FILE = '0055_ueba_risk_pipeline.sql';
const SQL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', FILE), 'utf8');
const OTHER_HASH = 'b'.repeat(64);
const NEW_FUNCTIONS = [
  'ueba_risk_pipeline_candidates', 'ueba_risk_pipeline_mark', 'ueba_risk_pipeline_users', 'ueba_risk_backfill_instants',
  'ueba_api_risk_users', 'ueba_api_risk_history', 'ueba_api_anomalies', 'ueba_api_persistent_anomalies',
  'ueba_api_alerts', 'ueba_api_escalations', 'ueba_api_risk_overview',
];

let db;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;
const rpcError = async (sql, params = []) => {
  try {
    await db.query(sql, params);
  } catch (err) {
    return err.code;
  }
  return null;
};

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});
beforeEach(async () => {
  await db.exec(`truncate public.ueba_risk_pipeline_progress, public.ueba_risk_escalations, public.ueba_behavioral_alert_occurrences,
    public.ueba_behavioral_alerts, public.alerts, public.ueba_user_risk_state, public.ueba_user_risk_scores,
    public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade`);
});

async function result(user, activity, occurredAt, level = 'NORMAL') {
  const classified = ['NORMAL', 'SUSPICIOUS', 'ANOMALOUS'].includes(level);
  const abs = level === 'ANOMALOUS' ? 3.5 : level === 'SUSPICIOUS' ? 2.5 : 0.5;
  return (await q(
    `insert into public.ueba_anomaly_results (user_id, activity_type, occurred_at, anomaly_level, primary_score, absolute_score,
       method, threshold_suspicious, threshold_anomalous, threshold_source, sample_count, reason, calculated_at)
     values ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9, 30, $10, $3) returning id`,
    [user, activity, occurredAt, level, classified ? abs : null, classified ? 'zscore' : null, classified ? 2 : null,
      classified ? 3 : null, classified ? 'default' : null, classified ? null : 'no_baseline'],
  ))[0].id;
}

async function store(user, asOf, score, over = {}) {
  const r = await q('select public.ueba_risk_store($1::jsonb, now()) as r', [snapshotPayload(user, asOf, score, over)]);
  return r[0].r.snapshot.id;
}

const candidates = async (after = null, limit = 100, maxScan = 1000, hash = CONFIG_HASH) =>
  (await q('select public.ueba_risk_pipeline_candidates($1, $2, $3, 0, $4) as r', [after, limit, maxScan, hash]))[0].r;
const mark = (user, outcome, scoreId, checkedAt) =>
  q('select public.ueba_risk_pipeline_mark($1, $2, $3, $4, now()) as r', [user, outcome, scoreId, checkedAt]);

describe('migration 0055: order, idempotency, nothing existing changed', () => {
  test('one 0055, directly after 0054', () => {
    const files = migrationFiles();
    assert.equal(files.filter((f) => f.startsWith('0055_')).length, 1);
    assert.equal(files[files.indexOf(FILE) - 1], '0054_ueba_risk_escalation.sql');
  });

  test('re-applying it changes nothing and does not fail, with rows present', async () => {
    await result('acme\\a', 'file_access', '2026-10-01T00:00:00Z');
    await mark('acme\\a', 'no_evidence', null, '2026-10-01T00:00:00Z');
    await db.exec(SQL);
    assert.equal((await q('select count(*)::int n from public.ueba_risk_pipeline_progress'))[0].n, 1);
  });

  test('every constraint, policy, function and table grant of 0001-0054 is identical with 0055 applied', async () => {
    const { db: old } = await createMigratedDb((f) => f !== FILE);
    const snapshot = async (d) => {
      const rows = async (sql) => (await d.query(sql)).rows.map((r) => JSON.stringify(r));
      return {
        constraints: await rows(`select conrelid::regclass::text t, conname, pg_get_constraintdef(oid) def from pg_constraint
          where connamespace = 'public'::regnamespace order by 1, 2`),
        policies: await rows('select tablename, policyname, cmd, roles::text, qual, with_check from pg_policies order by 1, 2'),
        functions: await rows(`select p.oid::regprocedure::text sig, pg_get_functiondef(p.oid) def, p.prosecdef, p.proconfig::text cfg
          from pg_proc p where p.pronamespace = 'public'::regnamespace and p.prokind = 'f' order by 1`),
        grants: await rows(`select table_name, grantee, privilege_type from information_schema.role_table_grants
          where table_schema = 'public' order by 1, 2, 3`),
        functionGrants: await rows(`select routine_name, grantee, privilege_type from information_schema.role_routine_grants
          where routine_schema = 'public' order by 1, 2, 3`),
        rls: await rows("select relname, relrowsecurity from pg_class where relnamespace = 'public'::regnamespace and relkind = 'r' order by 1"),
      };
    };
    try {
      const before = await snapshot(old);
      const after = await snapshot(db);
      for (const key of Object.keys(before)) {
        const missing = before[key].filter((x) => !after[key].includes(x));
        assert.deepEqual(missing, [], `${key}: an existing definition was changed or removed`);
      }
      const added = (key) => after[key].filter((x) => !before[key].includes(x)).map((x) => JSON.parse(x));
      assert.deepEqual(added('constraints').map((c) => c.t).filter((t) => t !== 'ueba_risk_pipeline_progress'), []);
      assert.deepEqual(added('policies'), []);
      assert.deepEqual(added('functions').map((x) => x.sig.split('(')[0]).sort(), NEW_FUNCTIONS.map((n) => `${n}`).sort());
      assert.deepEqual(added('rls'), [{ relname: 'ueba_risk_pipeline_progress', relrowsecurity: true }]);
    } finally {
      await old.close();
    }
  });

  test('indexes: only the three documented, on existing tables', async () => {
    const rows = await q(`select indexname, tablename from pg_indexes where schemaname = 'public' and indexname in
      ('ueba_anomaly_results_user_created_idx', 'ueba_persistent_anomalies_user_updated_idx', 'ueba_behavioral_alerts_created_idx') order by 1`);
    assert.equal(rows.length, 3);
  });
});

describe('migration 0055: access', () => {
  test('progress table: RLS on, no policy, no client privilege', async () => {
    assert.deepEqual(await q("select policyname from pg_policies where tablename = 'ueba_risk_pipeline_progress'"), []);
    const grants = await q(`select grantee from information_schema.role_table_grants where table_name = 'ueba_risk_pipeline_progress'
      and grantee in ('anon', 'authenticated', 'public', 'PUBLIC')`);
    assert.deepEqual(grants, []);
    await db.exec('set role authenticated');
    try {
      await assert.rejects(() => db.query('select * from public.ueba_risk_pipeline_progress'), /permission denied/);
      await assert.rejects(() => db.query("insert into public.ueba_risk_pipeline_progress (user_id, outcome, checked_at, completed_at, updated_at) values ('x', 'no_evidence', now(), now(), now())"), /permission denied/);
    } finally {
      await db.exec('reset role');
    }
  });

  test('every new function: caller rights, pinned search_path, executable by service_role only', async () => {
    const rows = await q(`select p.proname, p.prosecdef, p.proconfig::text cfg,
        has_function_privilege('service_role', p.oid, 'execute') svc,
        has_function_privilege('authenticated', p.oid, 'execute') auth,
        has_function_privilege('anon', p.oid, 'execute') anon
      from pg_proc p where p.pronamespace = 'public'::regnamespace and p.proname = any($1) order by 1`, [NEW_FUNCTIONS]);
    assert.equal(rows.length, NEW_FUNCTIONS.length);
    for (const r of rows) {
      assert.equal(r.prosecdef, false, `${r.proname}: no security definer`);
      assert.equal(r.cfg, '{"search_path=public, pg_temp"}', `${r.proname}: search_path`);
      assert.equal(r.svc, true, r.proname);
      assert.equal(r.auth, false, r.proname);
      assert.equal(r.anon, false, r.proname);
    }
  });
});

describe('job functions', () => {
  test('candidates: new users, then nothing once marked; new rows, unfinished snapshots and other configurations re-select', async () => {
    await result('acme\\a', 'file_access', '2026-10-01T00:00:00Z');
    await result('acme\\b', 'file_access', '2026-10-01T00:00:00Z');
    let c = await candidates();
    assert.deepEqual(c.users, ['acme\\a', 'acme\\b']);
    assert.equal(c.more, false);
    const sa = await store('acme\\a', '2026-10-01T00:00:00.000Z', 10);
    const sb = await store('acme\\b', '2026-10-01T00:00:00.000Z', 10);
    await mark('acme\\a', 'completed', sa, c.checkpoint);
    await mark('acme\\b', 'completed', sb, c.checkpoint);
    assert.deepEqual((await candidates()).users, []);

    // a newer snapshot nobody carried through (an interrupted run)
    await store('acme\\a', '2026-10-02T00:00:00.000Z', 30);
    assert.deepEqual((await candidates()).users, ['acme\\a']);
    // a re-derived snapshot (new revision) of the marked one
    await store('acme\\b', '2026-10-01T00:00:00.000Z', 12, { salt: 'late evidence' });
    assert.deepEqual((await candidates()).users, ['acme\\a', 'acme\\b']);
    // another active configuration
    const fresh = await candidates();
    const latestA = (await q("select latest_score_id from public.ueba_user_risk_state where user_id = 'acme\\a'"))[0].latest_score_id;
    await mark('acme\\a', 'completed', latestA, fresh.checkpoint);
    await mark('acme\\b', 'completed', sb, fresh.checkpoint);
    assert.deepEqual((await candidates()).users, []);
    assert.deepEqual((await candidates(null, 100, 1000, OTHER_HASH)).users, ['acme\\a', 'acme\\b']);
    // a new result row after the watermark
    await result('acme\\b', 'file_access', '2026-10-03T00:00:00Z');
    assert.deepEqual((await candidates()).users, ['acme\\b']);
  });

  test('candidates: bounded scan with a resumable cursor', async () => {
    for (const u of ['acme\\a', 'acme\\b', 'acme\\c']) await result(u, 'file_access', '2026-10-01T00:00:00Z'); // eslint-disable-line no-await-in-loop
    const p1 = await candidates(null, 100, 2);
    assert.deepEqual(p1.users, ['acme\\a', 'acme\\b']);
    assert.equal(p1.more, true);
    assert.equal(p1.next_after, 'acme\\b');
    const p2 = await candidates(p1.next_after, 100, 2);
    assert.deepEqual(p2.users, ['acme\\c']);
    assert.equal(p2.more, false);
    const l1 = await candidates(null, 1, 1000);
    assert.deepEqual(l1.users, ['acme\\a']);
    assert.equal(l1.more, true);
  });

  test('candidates and mark: invalid arguments are refused (22023); a foreign score is not found (P0002)', async () => {
    for (const args of [[null, 0, 10, 0, CONFIG_HASH], [null, 10, 0, 0, CONFIG_HASH], [null, 10, 10, 3601, CONFIG_HASH], [null, 10, 10, 0, 'x'], ['', 10, 10, 0, CONFIG_HASH]]) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await rpcError('select public.ueba_risk_pipeline_candidates($1, $2, $3, $4, $5)', args), '22023', JSON.stringify(args));
    }
    const s = await store('acme\\a', '2026-10-01T00:00:00.000Z', 10);
    assert.equal(await rpcError("select public.ueba_risk_pipeline_mark('acme\\a', 'completed', null, now(), now())"), '22023');
    assert.equal(await rpcError("select public.ueba_risk_pipeline_mark('acme\\a', 'no_evidence', $1, now(), now())", [s]), '22023');
    assert.equal(await rpcError("select public.ueba_risk_pipeline_mark('acme\\a', 'done', null, now(), now())"), '22023');
    assert.equal(await rpcError("select public.ueba_risk_pipeline_mark('acme\\b', 'completed', $1, now(), now())", [s]), 'P0002');
  });

  test('mark: records the score revision and configuration; the watermark never moves back', async () => {
    const s = await store('acme\\a', '2026-10-01T00:00:00.000Z', 10);
    await mark('acme\\a', 'completed', s, '2026-12-01T10:00:00Z');
    await mark('acme\\a', 'completed', s, '2026-11-01T10:00:00Z');
    const [p] = await q('select outcome, score_id, score_revision, config_hash, checked_at from public.ueba_risk_pipeline_progress');
    assert.equal(p.score_id, s);
    assert.equal(p.score_revision, 1);
    assert.equal(p.config_hash, CONFIG_HASH);
    assert.equal(p.checked_at.toISOString(), '2026-12-01T10:00:00.000Z');
  });

  test('users and back-fill instants: distinct, ordered, bounded', async () => {
    for (const d of ['03', '01', '02']) {
      // eslint-disable-next-line no-await-in-loop
      await result('acme\\a', 'file_access', `2026-10-${d}T00:00:00Z`);
      // eslint-disable-next-line no-await-in-loop
      await result('acme\\a', 'application_usage', `2026-10-${d}T00:00:00Z`);
    }
    await result('acme\\b', 'file_access', '2026-10-01T00:00:00Z');
    const users = (await q('select public.ueba_risk_pipeline_users(null, 1) r'))[0].r;
    assert.deepEqual(users, { users: ['acme\\a'], more: true });
    assert.deepEqual((await q("select public.ueba_risk_pipeline_users('acme\\a', 10) r"))[0].r, { users: ['acme\\b'], more: false });
    const inst = (await q("select public.ueba_risk_backfill_instants('acme\\a', '2026-10-01T00:00:00Z', '2026-10-03T00:00:00Z', 10) r"))[0].r;
    assert.equal(inst.more, false);
    assert.deepEqual(inst.instants.map((t) => new Date(t).toISOString()), ['2026-10-01T00:00:00.000Z', '2026-10-02T00:00:00.000Z']);
    const one = (await q("select public.ueba_risk_backfill_instants('acme\\a', '2026-09-01T00:00:00Z', '2026-11-01T00:00:00Z', 1) r"))[0].r;
    assert.equal(one.instants.length, 1);
    assert.equal(one.more, true);
    assert.equal(await rpcError("select public.ueba_risk_backfill_instants('acme\\a', '2025-01-01T00:00:00Z', '2026-11-01T00:00:00Z', 10)"), '22023');
    assert.equal(await rpcError("select public.ueba_risk_backfill_instants('acme\\a', '2026-11-01T00:00:00Z', '2026-10-01T00:00:00Z', 10)"), '22023');
  });
});

describe('read functions through the API read model', () => {
  let client;
  before(() => { client = supabaseOverDb(db); });

  async function alertAt(createdAt, i, over = {}) {
    return (await q(`insert into public.ueba_behavioral_alerts (user_id, trigger_type, activity_type, severity, title, summary,
        dedupe_key, first_seen_at, last_seen_at, status, created_at, updated_at)
      values ($1, 'extreme_anomaly', $2, $3, 't', 's', $4, $5, $5, $6, $5, $5) returning id`,
    [over.user || 'acme\\a', over.activity || `file_access:${i}`, over.severity || 'medium', `k-${i}-${createdAt}`, createdAt, over.status || 'open']))[0].id;
  }

  async function pageAll(fn) {
    const seen = [];
    let cursor;
    for (let i = 0; i < 20; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      const p = await fn(cursor);
      seen.push(...p.data.map((r) => r.id || r.user_id));
      if (!p.next_cursor) return seen;
      cursor = p.next_cursor;
    }
    throw new Error('did not terminate');
  }

  test('alerts: keyset pages visit every row once, including ties and microsecond-apart rows in one millisecond', async () => {
    const ids = [];
    for (const [i, t] of ['2026-10-01 00:00:00.000100+00', '2026-10-01 00:00:00.000200+00', '2026-10-01 00:00:00.000300+00',
      '2026-10-01 00:00:00.000300+00', '2026-10-02 00:00:00+00'].entries()) {
      ids.push(await alertAt(t, i)); // eslint-disable-line no-await-in-loop
    }
    const seen = await pageAll((cursor) => readModel.listAlerts(client, { limit: '1', cursor }));
    assert.equal(seen.length, 5);
    assert.deepEqual([...seen].sort(), [...ids].sort());
    assert.equal(seen[0], ids[4], 'newest first');
  });

  test('alerts: filters and validation', async () => {
    await alertAt('2026-10-01T00:00:00Z', 1, { severity: 'high' });
    await alertAt('2026-10-01T00:00:00Z', 2, { severity: 'low', user: 'acme\\b' });
    assert.equal((await readModel.listAlerts(client, { status: 'open' })).data.length, 2);
    assert.equal((await readModel.listAlerts(client, { status: 'resolved,dismissed' })).data.length, 0);
    assert.equal((await readModel.listAlerts(client, { severity: 'low,high' })).data.length, 2);
    assert.equal((await readModel.listAlerts(client, { user_id: 'ACME\\B' })).data.length, 1, 'user ids are canonicalised');
    assert.equal((await readModel.listAlerts(client, { trigger: 'risk_threshold' })).data.length, 0);
    for (const bad of [{ status: 'closed' }, { severity: 'urgent' }, { limit: '0' }, { limit: '501' }, { limit: 'x' },
      { cursor: 'garbage' }, { user_id: '   ' }, { trigger: 'x' }]) {
      // eslint-disable-next-line no-await-in-loop
      await assert.rejects(readModel.listAlerts(client, bad), readModel.UebaInputError, JSON.stringify(bad));
    }
  });

  test('leaderboard: score desc, ties by user id, every user once; insufficient data is not listed', async () => {
    for (const [u, s] of [['acme\\d', 40], ['acme\\b', 60], ['acme\\a', 60], ['acme\\c', 60], ['acme\\e', null]]) {
      await store(u, '2026-10-01T00:00:00.000Z', s); // eslint-disable-line no-await-in-loop
    }
    const seen = await pageAll((cursor) => readModel.listRiskUsers(client, { limit: '2', cursor }));
    assert.deepEqual(seen, ['acme\\a', 'acme\\b', 'acme\\c', 'acme\\d']);
    assert.deepEqual((await readModel.listRiskUsers(client, { level: 'medium' })).data.map((r) => r.user_id), ['acme\\d']);
    assert.deepEqual((await readModel.listRiskUsers(client, { min_score: '50' })).data.length, 3);
    await assert.rejects(readModel.listRiskUsers(client, { min_score: '101' }), readModel.UebaInputError);
    await assert.rejects(readModel.listRiskUsers(client, { level: 'severe' }), readModel.UebaInputError);
  });

  test('history: one user, newest first, window validated', async () => {
    for (const d of ['01', '02', '03']) await store('acme\\a', `2026-10-${d}T00:00:00.000Z`, 10); // eslint-disable-line no-await-in-loop
    await store('acme\\b', '2026-10-02T00:00:00.000Z', 10);
    const now = new Date('2026-10-10T00:00:00Z');
    const page = await readModel.listRiskHistory(client, 'acme\\a', { limit: '2' }, now);
    assert.equal(page.data.length, 2);
    assert.equal(page.data[0].components, undefined, 'the explanation is only in the single-user view');
    const all = await pageAll((cursor) => readModel.listRiskHistory(client, 'acme\\a', { limit: '2', cursor }, now));
    assert.equal(all.length, 3);
    await assert.rejects(readModel.listRiskHistory(client, 'acme\\a', { from: '2025-01-01T00:00:00Z' }, now), readModel.UebaInputError);
    await assert.rejects(readModel.listRiskHistory(client, 'acme\\a', { to: 'soon' }, now), readModel.UebaInputError);
  });

  test('anomalies: flagged only, family filter is exact, no source_event_id returned, window capped at 90 days', async () => {
    await result('acme\\a', 'file_access', '2026-10-01T00:00:00Z', 'ANOMALOUS');
    await result('acme\\a', 'file_access:operation:read', '2026-10-01T00:00:00Z', 'SUSPICIOUS');
    await result('acme\\a', 'file_accessx', '2026-10-01T00:00:00Z', 'ANOMALOUS');
    await result('acme\\a', 'clipboard_activity', '2026-10-01T00:00:00Z', 'NORMAL');
    const now = new Date('2026-10-05T00:00:00Z');
    const all = await readModel.listAnomalies(client, {}, now);
    assert.equal(all.data.length, 3, 'NORMAL rows are not listed');
    assert.ok(all.data.every((r) => !('source_event_id' in r)));
    const fam = await readModel.listAnomalies(client, { family: 'file_access' }, now);
    assert.deepEqual(fam.data.map((r) => r.activity_type).sort(), ['file_access', 'file_access:operation:read']);
    assert.equal((await readModel.listAnomalies(client, { level: 'suspicious' }, now)).data.length, 1);
    await assert.rejects(readModel.listAnomalies(client, { from: '2026-01-01T00:00:00Z' }, now), readModel.UebaInputError);
    await assert.rejects(readModel.listAnomalies(client, { level: 'NORMAL' }, now), readModel.UebaInputError);
    await assert.rejects(readModel.listAnomalies(client, { family: "x' or 1=1" }, now), readModel.UebaInputError);
  });

  test('overview: counts per level, stale configuration, open alerts, trend per UTC day', async () => {
    await store('acme\\a', '2026-10-04T00:00:00.000Z', 80);
    await store('acme\\b', '2026-10-04T00:00:00.000Z', 55);
    await store('acme\\c', '2026-10-04T00:00:00.000Z', 10, { config_hash: OTHER_HASH });
    await store('acme\\d', '2026-10-04T00:00:00.000Z', null);
    await alertAt('2026-10-04T00:00:00Z', 1, { severity: 'high' });
    const o = await readModel.riskOverview(client, { query: { trend_days: '3' }, now: new Date('2026-10-05T12:00:00Z') });
    assert.deepEqual(o.levels, { low: 1, medium: 0, high: 1, critical: 1 });
    assert.equal(o.users.total, 4);
    assert.equal(o.users.insufficient_data, 1);
    assert.equal(o.users.stale_config, 1);
    assert.equal(o.open_alerts.total, 1);
    assert.equal(o.open_alerts.high, 1);
    assert.deepEqual(o.trend, [
      { day: '2026-10-03', high: 0, critical: 0 },
      { day: '2026-10-04', high: 1, critical: 1 },
      { day: '2026-10-05', high: 0, critical: 0 },
    ]);
    await assert.rejects(readModel.riskOverview(client, { query: { trend_days: '91' } }), readModel.UebaInputError);
  });
});
