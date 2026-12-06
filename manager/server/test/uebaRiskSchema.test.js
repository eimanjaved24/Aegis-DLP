// Migration 0052 (UEBA user risk score): structure, constraints, indexes,
// row level security, grants. PGlite with every real migration applied.

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');

const FILE = '0052_ueba_user_risk_scores.sql';
const HASH = 'a'.repeat(64);
let db;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});

const BASE = {
  user_id: 'acme\\alice', as_of: '2026-10-20T00:00:00Z', window_start: '2026-10-06T00:00:00Z',
  status: 'scored', score: 18, risk_level: 'low',
  threshold_medium: 25, threshold_high: 50, threshold_critical: 75,
  raw_score: 1, anomaly_component: 1, persistence_component: 0, diversity_multiplier: 1,
  classified_count: 40, flagged_count: 1, anomalous_count: 1, suspicious_count: 0,
  persistent_episode_count: 0, family_count: 1, components: '{}',
  evidence_hash: HASH, scoring_version: 1, config_hash: HASH, calculated_at: '2026-10-20T06:00:00Z',
};

async function insert(over = {}) {
  const row = { ...BASE, ...over };
  const cols = Object.keys(row);
  return (await db.query(
    `insert into public.ueba_user_risk_scores (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')}) returning id`,
    cols.map((c) => row[c]),
  )).rows[0].id;
}

async function rejects(over, pattern) {
  await assert.rejects(() => insert(over), pattern, JSON.stringify(over));
}

describe('migration 0052: files and idempotency', () => {
  test('one 0052, applied after 0051', () => {
    const files = migrationFiles();
    assert.equal(files.filter((f) => f.startsWith('0052_')).length, 1);
    assert.ok(files.indexOf('0051_ueba_job_lock.sql') < files.indexOf(FILE));
  });

  test('re-applying it changes nothing and does not fail', async () => {
    const sql = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', FILE), 'utf8');
    await db.exec(sql);
    await db.exec(sql);
  });

  test('does not add a tenant column (single-tenant platform)', async () => {
    const cols = await q("select column_name from information_schema.columns where table_name in ('ueba_user_risk_scores','ueba_user_risk_state')");
    assert.ok(!cols.some((c) => /tenant|org/.test(c.column_name)));
  });
});

describe('migration 0052: constraints', () => {
  test('a complete row is accepted; the snapshot key is unique', async () => {
    await db.exec('truncate public.ueba_user_risk_state, public.ueba_user_risk_scores cascade');
    await insert();
    await rejects({}, /ueba_user_risk_scores_snapshot_key/);
    await insert({ config_hash: 'b'.repeat(64) }); // other configuration, same instant
    await insert({ as_of: '2026-10-21T00:00:00Z', window_start: '2026-10-07T00:00:00Z' });
  });

  test('score range, level band agreement and status completeness are enforced', async () => {
    await db.exec('truncate public.ueba_user_risk_state, public.ueba_user_risk_scores cascade');
    await rejects({ score: 101, risk_level: 'critical' }, /check/);
    await rejects({ score: -1 }, /check/);
    await rejects({ score: 30, risk_level: 'low' }, /level_matches_score/);
    await rejects({ score: 75, risk_level: 'high' }, /level_matches_score/);
    await rejects({ score: 24, risk_level: 'medium' }, /level_matches_score/);
    await rejects({ score: null }, /complete_check/);
    await rejects({ risk_level: null }, /complete_check/);
    await rejects({ status: 'insufficient_data' }, /complete_check/); // carries a score
    await rejects({ status: 'insufficient_data', score: null, risk_level: null, raw_score: 1 }, /complete_check/);
    await rejects({ risk_level: 'severe' }, /check/);
    await rejects({ status: 'other' }, /check/);
    // a valid insufficient row has no score and no evidence
    await insert({
      as_of: '2026-10-22T00:00:00Z', window_start: '2026-10-08T00:00:00Z', status: 'insufficient_data',
      score: null, risk_level: null, raw_score: 0, anomaly_component: 0, classified_count: 0,
      flagged_count: 0, anomalous_count: 0, family_count: 0,
    });
    // every band boundary
    for (const [score, level, d] of [[0, 'low', 1], [24, 'low', 2], [25, 'medium', 3], [49, 'medium', 4], [50, 'high', 5], [74, 'high', 6], [75, 'critical', 7], [100, 'critical', 8]]) {
      // eslint-disable-next-line no-await-in-loop
      await insert({ score, risk_level: level, as_of: `2026-11-0${d}T00:00:00Z`, window_start: '2026-10-20T00:00:00Z' });
    }
  });

  test('bands, counts, window, hashes and component size are checked', async () => {
    await rejects({ threshold_medium: 50, threshold_high: 50 }, /bands_check/);
    await rejects({ threshold_critical: 101 }, /bands_check/);
    await rejects({ threshold_medium: 0 }, /bands_check/);
    await rejects({ flagged_count: 2 }, /counts_check/);
    await rejects({ classified_count: 0 }, /counts_check/);
    await rejects({ window_start: '2026-10-20T00:00:00Z' }, /window_check/);
    await rejects({ evidence_hash: 'xyz' }, /check/);
    await rejects({ config_hash: 'A'.repeat(64) }, /check/);
    await rejects({ diversity_multiplier: 0.9 }, /check/);
    await rejects({ raw_score: -1 }, /check/);
    await rejects({ raw_score: 'NaN' }, /check/);
    await rejects({ components: '[]' }, /check/);
    await rejects({ components: JSON.stringify({ x: 'y'.repeat(9000) }) }, /check/);
    await rejects({ user_id: 'u'.repeat(129) }, /check/);
  });

  test('state rows: complete, never ahead of their own as_of, removed with their score', async () => {
    await db.exec('truncate public.ueba_user_risk_state, public.ueba_user_risk_scores cascade');
    const id = await insert();
    const state = (over = {}) => {
      const row = {
        user_id: 'acme\\alice', latest_score_id: id, status: 'scored', score: 18, risk_level: 'low',
        as_of: '2026-10-20T00:00:00Z', scoring_version: 1, config_hash: HASH, level_since: '2026-10-20T00:00:00Z',
        updated_at: '2026-10-20T06:00:00Z', ...over,
      };
      const cols = Object.keys(row);
      return db.query(`insert into public.ueba_user_risk_state (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`, cols.map((c) => row[c]));
    };
    await assert.rejects(() => state({ level_since: null }), /complete_check/);
    await assert.rejects(() => state({ status: 'insufficient_data' }), /complete_check/);
    await assert.rejects(() => state({ level_since: '2026-10-21T00:00:00Z' }), /level_since_check/);
    await assert.rejects(() => state({ previous_as_of: '2026-10-21T00:00:00Z' }), /previous_check/);
    await assert.rejects(() => state({ latest_score_id: '00000000-0000-4000-8000-000000000000' }), /foreign key/);
    await state();
    await assert.rejects(() => state(), /duplicate key/);
    await db.query('delete from public.ueba_user_risk_scores where id = $1', [id]);
    assert.equal((await q('select count(*)::int n from public.ueba_user_risk_state'))[0].n, 0);
  });
});

describe('migration 0052: indexes', () => {
  test('the queries have their indexes', async () => {
    const idx = (await q("select indexname from pg_indexes where tablename in ('ueba_user_risk_scores','ueba_user_risk_state')")).map((r) => r.indexname);
    for (const name of [
      'ueba_user_risk_scores_snapshot_key',
      'ueba_user_risk_scores_user_time_idx',
      'ueba_user_risk_scores_time_idx',
      'ueba_user_risk_state_pkey',
      'ueba_user_risk_state_score_idx',
      'ueba_user_risk_state_level_idx',
    ]) assert.ok(idx.includes(name), `missing index ${name}`);
  });
});

describe('migration 0052: access (UEBA roles only, server-only writes)', () => {
  test('RLS on; one SELECT policy each, restricted to admin/auditor/super_admin', async () => {
    const rls = await q("select relname, relrowsecurity from pg_class where relname in ('ueba_user_risk_scores','ueba_user_risk_state')");
    assert.equal(rls.length, 2);
    assert.ok(rls.every((r) => r.relrowsecurity));
    const policies = await q("select tablename, cmd, roles::text, qual from pg_policies where tablename in ('ueba_user_risk_scores','ueba_user_risk_state')");
    assert.equal(policies.length, 2);
    for (const p of policies) {
      assert.equal(p.cmd, 'SELECT');
      assert.match(p.roles, /authenticated/);
      assert.match(p.qual, /admin.*auditor.*super_admin/s);
      assert.match(p.qual, /session_meets_role_requirements/);
      assert.doesNotMatch(p.qual, /read_only/);
    }
  });

  test('anon/public have nothing; authenticated cannot write or truncate', async () => {
    for (const table of ['ueba_user_risk_scores', 'ueba_user_risk_state']) {
      for (const role of ['anon', 'public']) {
        const grants = await q('select privilege_type from information_schema.role_table_grants where table_name = $1 and grantee = $2', [table, role]);
        assert.deepEqual(grants, [], `${role} on ${table}`);
      }
      for (const priv of ['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) {
        // eslint-disable-next-line no-await-in-loop
        const ok = (await q(`select has_table_privilege('authenticated', 'public.${table}', '${priv}') as ok`))[0].ok;
        assert.equal(ok, false, `authenticated ${priv} on ${table}`);
      }
    }
  });

  test('functions are executable by the server role only', async () => {
    for (const sig of ['public.ueba_risk_inputs(text, timestamptz, integer, integer)', 'public.ueba_risk_store(jsonb, timestamptz)']) {
      const can = async (role) => (await q(`select has_function_privilege('${role}', '${sig}', 'execute') as ok`))[0].ok;
      assert.equal(await can('service_role'), true, sig);
      assert.equal(await can('anon'), false, sig);
      assert.equal(await can('authenticated'), false, sig);
    }
  });

  test('as a signed-in session: read_only sees nothing, auditor sees rows', async () => {
    await db.exec('truncate public.ueba_user_risk_state, public.ueba_user_risk_scores cascade');
    await insert();
    const users = {};
    for (const role of ['read_only', 'auditor']) {
      // eslint-disable-next-line no-await-in-loop
      const uid = (await q('insert into auth.users (email) values ($1) returning id', [`${role}@example.test`]))[0].id;
      // eslint-disable-next-line no-await-in-loop
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    // auth.uid() reads a session setting for this test only
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    const visible = async (role) => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec('set role authenticated');
      try {
        return (await q('select count(*)::int n from public.ueba_user_risk_scores'))[0].n;
      } finally {
        await db.exec('reset role');
      }
    };
    try {
      assert.equal(await visible('read_only'), 0, 'read_only must not read UEBA risk scores');
      assert.equal(await visible('auditor'), 1);
      await db.exec(`set test.uid = '${users.auditor}'`);
      await db.exec('set role authenticated');
      await assert.rejects(() => db.query('delete from public.ueba_user_risk_scores'), /permission denied/);
      await db.exec('reset role');
    } finally {
      await db.exec('reset role');
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
    }
  });
});
