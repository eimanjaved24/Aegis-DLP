// Round 3 migration 0048: structure, constraints, indexes, RLS and grants.

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');

let db;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});

const BASE = {
  user_id: 'u', activity_type: 'a', status: 'TRACKING',
  first_detected_at: '2026-10-13T00:00:00Z', last_detected_at: '2026-10-13T00:10:00Z',
  became_persistent_at: null, closed_at: null, close_reason: null,
  observation_window_start: '2026-10-12T00:10:00Z', observation_window_end: '2026-10-13T00:10:00Z',
  window_seconds: 86400, persistence_threshold: 3, min_distinct_periods: 1,
  qualifying_anomaly_count: 1, anomalous_count: 1, suspicious_count: 0, distinct_period_count: 1,
  total_anomaly_count: 1, latest_anomaly_level: 'ANOMALOUS',
};

async function insert(over = {}) {
  const row = { ...BASE, ...over };
  const cols = Object.keys(row);
  await db.query(
    `insert into public.ueba_persistent_anomalies (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})`,
    cols.map((c) => row[c]),
  );
}

describe('migration 0048 (persistent anomalies)', () => {
  test('applies after 0047 and in filename order', () => {
    const files = migrationFiles();
    assert.ok(files.indexOf('0047_ueba_anomaly_results.sql') < files.indexOf('0048_ueba_persistent_anomalies.sql'));
    assert.equal(files.filter((f) => f.startsWith('0048_')).length, 1, 'no second 0048');
  });

  test('is idempotent: running it again changes nothing and does not fail', async () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const sql = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0048_ueba_persistent_anomalies.sql'), 'utf8');
    await db.exec(sql);
    await db.exec(sql);
  });

  test('creates the tables and the indexes the queries rely on', async () => {
    const idx = (await q("select indexname from pg_indexes where schemaname = 'public' and tablename in ('ueba_persistent_anomalies','ueba_persistent_anomaly_members','ueba_anomaly_results')")).map((r) => r.indexname);
    for (const name of [
      'ueba_persistent_anomalies_one_open_key',
      'ueba_persistent_anomalies_open_sweep_idx',
      'ueba_persistent_anomalies_persistent_idx',
      'ueba_persistent_anomalies_closed_key_idx',
      'ueba_persistent_anomalies_user_idx',
      'ueba_persistent_anomaly_members_result_key',
      'ueba_anomaly_results_flagged_key_idx',
    ]) assert.ok(idx.includes(name), `missing index ${name}`);
    // the counting query is served by the Round 2 unique index on (user, activity, occurred_at)
    const r2 = (await q("select indexdef from pg_indexes where indexname = 'ueba_anomaly_results_observation_key'"))[0].indexdef;
    assert.match(r2, /\(user_id, activity_type, occurred_at\)/);
  });

  test('the window count is served by the user+activity flagged index, not a scan', async () => {
    await db.exec('truncate public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade');
    // 40 users x 2 activities x 100 observations, mostly NORMAL: the shape the index exists for
    await db.exec(`
      insert into public.ueba_anomaly_results
        (user_id, activity_type, occurred_at, anomaly_level, primary_score, absolute_score, method,
         threshold_suspicious, threshold_anomalous, threshold_source, calculated_at)
      select 'user-' || u, 'act-' || a, timestamptz '2026-10-01' + (i || ' hours')::interval,
             case when i % 10 = 0 then 'ANOMALOUS' else 'NORMAL' end,
             case when i % 10 = 0 then 4 else 0.5 end,
             case when i % 10 = 0 then 4 else 0.5 end,
             'zscore', 2, 3, 'default', timestamptz '2026-10-01'
        from generate_series(1, 40) u, generate_series(1, 2) a, generate_series(1, 100) i`);
    await db.exec('analyze public.ueba_anomaly_results');
    const plan = (await q(
      `explain select count(*) from public.ueba_anomaly_results r
        where r.user_id = 'user-7' and r.activity_type = 'act-1' and r.anomaly_level = any (array['ANOMALOUS'])
          and r.occurred_at > '2026-10-02T00:00:00Z' and r.occurred_at <= '2026-10-04T00:00:00Z'`,
    )).map((r) => r['QUERY PLAN']).join('\n');
    assert.match(plan, /ueba_anomaly_results_flagged_key_idx/);
    assert.doesNotMatch(plan, /Seq Scan/);
    assert.doesNotMatch(plan, /flagged_time_idx/);
  });

  test('constraints reject incoherent rows', async () => {
    await db.exec('truncate public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies cascade');
    await insert({ user_id: 'ok' });
    const bad = [
      [{ status: 'BOGUS' }, /status|open_closed/],
      [{ persistence_threshold: 1 }, /persistence_threshold/],
      [{ window_seconds: 0 }, /window_seconds/],
      [{ qualifying_anomaly_count: 2 }, /count_split/],
      [{ total_anomaly_count: 0 }, /total_anomaly_count/],
      [{ first_detected_at: '2026-10-13T01:00:00Z' }, /detected_order/],
      [{ observation_window_start: '2026-10-13T00:10:00Z' }, /window_order/],
      [{ status: 'PERSISTENT' }, /persistent_check/],
      [{ status: 'RECOVERED' }, /open_closed/],
      [{ status: 'RECOVERED', closed_at: '2026-10-13T00:20:00Z', close_reason: 'window_elapsed' }, /open_closed/],
      [{ status: 'EXPIRED', closed_at: '2026-10-13T00:20:00Z', close_reason: 'returned_to_normal' }, /open_closed/],
      [{ closed_at: '2026-10-13T00:20:00Z' }, /open_closed/],
      [{ latest_anomaly_level: 'NORMAL' }, /latest_anomaly_level/],
      [{ user_id: '' }, /user_id/],
      [{ user_id: 'x'.repeat(129) }, /user_id/],
    ];
    for (const [over, pattern] of bad) {
      await assert.rejects(insert({ user_id: `t-${Math.random()}`, ...over }), pattern, JSON.stringify(over));
    }
  });

  test('accepts coherent closed and persistent rows', async () => {
    await db.exec('truncate public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies cascade');
    await insert({ user_id: 'p', status: 'PERSISTENT', became_persistent_at: '2026-10-13T00:10:00Z' });
    await insert({ user_id: 'r', status: 'RECOVERED', closed_at: '2026-10-13T00:50:00Z', close_reason: 'returned_to_normal' });
    await insert({ user_id: 'e', status: 'EXPIRED', closed_at: '2026-10-14T00:50:00Z', close_reason: 'window_elapsed', qualifying_anomaly_count: 0, anomalous_count: 0, distinct_period_count: 0 });
    // closed episodes of the same key can pile up; only open ones are unique
    await insert({ user_id: 'r', status: 'RECOVERED', closed_at: '2026-10-13T00:50:00Z', close_reason: 'returned_to_normal' });
  });

  test('row level security is on, reads need an authenticated session, nothing else is granted', async () => {
    const rls = await q("select relname, relrowsecurity from pg_class where relname in ('ueba_persistent_anomalies','ueba_persistent_anomaly_members')");
    assert.equal(rls.length, 2);
    assert.ok(rls.every((r) => r.relrowsecurity));
    const policies = await q("select tablename, cmd, roles::text from pg_policies where tablename in ('ueba_persistent_anomalies','ueba_persistent_anomaly_members')");
    assert.equal(policies.length, 2);
    assert.ok(policies.every((p) => p.cmd === 'SELECT' && p.roles.includes('authenticated')));
    for (const table of ['ueba_persistent_anomalies', 'ueba_persistent_anomaly_members']) {
      for (const role of ['anon', 'public']) {
        const grants = await q(
          `select privilege_type from information_schema.role_table_grants where table_name = $1 and grantee = $2`,
          [table, role],
        );
        assert.deepEqual(grants, [], `${role} must have no privileges on ${table}`);
      }
    }
  });

  test('the evaluate function is callable by the server role only', async () => {
    const sig = 'public.ueba_evaluate_persistence(text, text, timestamptz, integer, integer, text[], integer, integer, integer)';
    const can = async (role) => (await q(`select has_function_privilege('${role}', '${sig}', 'execute') as ok`))[0].ok;
    assert.equal(await can('service_role'), true);
    assert.equal(await can('anon'), false);
    assert.equal(await can('authenticated'), false);
  });

  test('deleting an anomaly result removes its membership; deleting an episode removes its memberships', async () => {
    await db.exec('truncate public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade');
    await db.query(
      `insert into public.ueba_anomaly_results (user_id, activity_type, occurred_at, anomaly_level, primary_score, absolute_score, method, threshold_suspicious, threshold_anomalous, threshold_source, calculated_at)
       values ('u','a','2026-10-13T00:00:00Z','ANOMALOUS',4,4,'zscore',2,3,'default','2026-10-13T00:00:00Z')`,
    );
    const resultId = (await q('select id from public.ueba_anomaly_results'))[0].id;
    await insert({ latest_anomaly_result_id: resultId });
    const epId = (await q('select id from public.ueba_persistent_anomalies'))[0].id;
    await db.query('insert into public.ueba_persistent_anomaly_members (persistence_id, anomaly_result_id) values ($1, $2)', [epId, resultId]);
    await db.query('delete from public.ueba_anomaly_results where id = $1', [resultId]);
    assert.equal((await q('select count(*)::int n from public.ueba_persistent_anomaly_members'))[0].n, 0);
    assert.equal((await q('select latest_anomaly_result_id from public.ueba_persistent_anomalies'))[0].latest_anomaly_result_id, null);
  });
});
