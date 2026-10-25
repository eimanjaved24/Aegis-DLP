const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  detectAnomaly,
  anomalyResultToRow,
  saveAnomalyResult,
  listAnomalyResults,
  ANOMALY_LEVEL,
} = require('../src/lib/ueba');
const { TABLE, COLUMNS, DEFAULT_LIMIT, MAX_LIMIT } = require('../src/lib/ueba/anomalyStore');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');
const {
  FIXED_NOW,
  ACTIVITY_TYPES,
  resultWithScore,
  unclassifiedResult,
} = require('./helpers/uebaAnomalyFixtures');

const detect = (stat) => detectAnomaly(stat, { now: FIXED_NOW });
const detected = (score, overrides) => detect(resultWithScore(score, overrides));

// A stand-in for the supabase-js client that records what the store asked for.
function fakeSupabase({ upsertError = null, data = [], error = null } = {}) {
  const calls = [];
  return {
    calls,
    from(table) {
      const record = { table, ops: [] };
      calls.push(record);
      const b = {
        upsert: async (row, opts) => {
          record.ops.push(['upsert', row, opts]);
          return { error: upsertError };
        },
        select: (cols) => (record.ops.push(['select', cols]), b),
        eq: (c, v) => (record.ops.push(['eq', c, v]), b),
        in: (c, v) => (record.ops.push(['in', c, v]), b),
        gte: (c, v) => (record.ops.push(['gte', c, v]), b),
        lt: (c, v) => (record.ops.push(['lt', c, v]), b),
        order: (c, o) => (record.ops.push(['order', c, o]), b),
        limit: (n) => (record.ops.push(['limit', n]), b),
        then: (resolve, reject) => Promise.resolve({ data, error }).then(resolve, reject),
      };
      return b;
    },
  };
}

describe('anomalyResultToRow', () => {
  test('maps a classified result to the table columns', () => {
    const { row, reason } = anomalyResultToRow(detected(-3.5, { activity_type: 'file_access', observed_value: 2, deviation: -17.5 }));
    assert.equal(reason, null);
    assert.equal(row.user_id, 'user-a');
    assert.equal(row.activity_type, 'file_access');
    assert.equal(row.occurred_at, '2026-10-09T09:00:00.000Z');
    assert.equal(row.window_start, null);
    assert.equal(row.anomaly_level, 'ANOMALOUS');
    assert.equal(row.z_score, -3.5);
    assert.equal(row.primary_score, -3.5);
    assert.equal(row.absolute_score, 3.5);
    assert.equal(row.method, 'zscore');
    assert.equal(row.threshold_suspicious, 2);
    assert.equal(row.threshold_anomalous, 3);
    assert.equal(row.threshold_source, 'default');
    assert.equal(row.calculated_at, '2026-10-09T12:00:00.000Z');
    assert.equal(row.source_event_id, null);
  });
  test('only writes columns the table has', () => {
    const { row } = anomalyResultToRow(detected(3));
    for (const key of Object.keys(row)) assert.ok(COLUMNS.includes(key), `${key} is not a table column`);
  });
  test('uses the end of the observation window when there is no single time', () => {
    const win = { start: '2026-10-09T08:00:00.000Z', end: '2026-10-09T09:00:00.000Z' };
    const { row } = anomalyResultToRow(detected(2.5, { observed_at: null, observation_window: win }));
    assert.equal(row.occurred_at, win.end);
    assert.equal(row.window_start, win.start);
    assert.equal(row.window_end, win.end);
  });
  test('passes through a source event id when given', () => {
    const id = '0b7f0a62-1d6e-4a55-9d2a-111111111111';
    assert.equal(anomalyResultToRow(detected(3), { sourceEventId: id }).row.source_event_id, id);
  });
  test('non-classified results map with no score', () => {
    const { row } = anomalyResultToRow(detect(unclassifiedResult('INSUFFICIENT_DATA')));
    assert.equal(row.anomaly_level, 'INSUFFICIENT_DATA');
    assert.equal(row.primary_score, null);
    assert.equal(row.absolute_score, null);
    assert.equal(row.threshold_suspicious, null);
    assert.equal(row.reason, 'baseline_not_reliable_yet');
  });
  test('explains why a result cannot be stored instead of dropping it silently', () => {
    assert.equal(anomalyResultToRow(null).reason, 'not_an_anomaly_result');
    assert.equal(anomalyResultToRow({ anomaly_level: 'MAYBE' }).reason, 'not_an_anomaly_result');
    assert.equal(anomalyResultToRow(detect(null)).reason, 'no_identity');
    assert.equal(anomalyResultToRow(detected(3, { user_id: '' })).reason, 'no_identity');
    assert.equal(anomalyResultToRow(detected(3, { observed_at: null, observation_window: null })).reason, 'no_event_time');
  });
  test('an over-long reason is cut to the column limit', () => {
    const r = { ...detected(3), reason: 'x'.repeat(200) };
    assert.equal(anomalyResultToRow(r).row.reason.length, 80);
  });
});

describe('saveAnomalyResult', () => {
  test('upserts with the conflict key and ignoreDuplicates (idempotent)', async () => {
    const supabase = fakeSupabase();
    const res = await saveAnomalyResult(supabase, detected(3));
    assert.deepEqual(res, { saved: true, reason: null });
    assert.equal(supabase.calls.length, 1);
    assert.equal(supabase.calls[0].table, TABLE);
    const [op, row, opts] = supabase.calls[0].ops[0];
    assert.equal(op, 'upsert');
    assert.equal(row.anomaly_level, 'ANOMALOUS');
    assert.deepEqual(opts, { onConflict: 'user_id,activity_type,occurred_at', ignoreDuplicates: true });
  });
  test('a database error is reported, not thrown or swallowed', async () => {
    const supabase = fakeSupabase({ upsertError: { message: 'boom' } });
    const res = await saveAnomalyResult(supabase, detected(3));
    assert.deepEqual(res, { saved: false, reason: 'db_error', error: 'boom' });
  });
  test('an unstorable result never reaches the database', async () => {
    const supabase = fakeSupabase();
    const res = await saveAnomalyResult(supabase, detect(null));
    assert.deepEqual(res, { saved: false, reason: 'no_identity' });
    assert.equal(supabase.calls.length, 0);
  });
});

describe('listAnomalyResults', () => {
  const opsOf = (supabase) => supabase.calls[0].ops;

  test('minimal query: user filter, newest first, default limit', async () => {
    const supabase = fakeSupabase({ data: [{ id: 1 }] });
    const res = await listAnomalyResults(supabase, { userId: 'user-a' });
    assert.deepEqual(res, { rows: [{ id: 1 }], error: null });
    assert.equal(supabase.calls[0].table, TABLE);
    assert.deepEqual(opsOf(supabase), [
      ['select', COLUMNS.join(',')],
      ['eq', 'user_id', 'user-a'],
      ['order', 'occurred_at', { ascending: false }],
      ['limit', DEFAULT_LIMIT],
    ]);
  });
  test('every filter is applied; from is inclusive and to is exclusive', async () => {
    const supabase = fakeSupabase();
    await listAnomalyResults(supabase, {
      userId: 'user-a',
      activityType: 'file_access',
      levels: ['SUSPICIOUS', 'ANOMALOUS'],
      from: '2026-10-09T00:00:00Z',
      to: '2026-10-10T00:00:00+00:00',
      limit: 25,
    });
    assert.deepEqual(opsOf(supabase), [
      ['select', COLUMNS.join(',')],
      ['eq', 'user_id', 'user-a'],
      ['eq', 'activity_type', 'file_access'],
      ['in', 'anomaly_level', ['SUSPICIOUS', 'ANOMALOUS']],
      ['gte', 'occurred_at', '2026-10-09T00:00:00.000Z'],
      ['lt', 'occurred_at', '2026-10-10T00:00:00.000Z'],
      ['order', 'occurred_at', { ascending: false }],
      ['limit', 25],
    ]);
  });
  test('the query is always bounded: no user, bad limit or bad times throw', async () => {
    const supabase = fakeSupabase();
    const bad = [
      {},
      { userId: '' },
      { userId: 'u', limit: 0 },
      { userId: 'u', limit: MAX_LIMIT + 1 },
      { userId: 'u', limit: 1.5 },
      { userId: 'u', limit: '10' },
      { userId: 'u', activityType: '' },
      { userId: 'u', levels: [] },
      { userId: 'u', levels: ['NOPE'] },
      { userId: 'u', levels: 'ANOMALOUS' },
      { userId: 'u', from: 'yesterday' },
      { userId: 'u', to: '2026-10-09T00:00:00' },
      { userId: 'u', from: '2026-02-31T00:00:00Z' },
    ];
    for (const q of bad) await assert.rejects(() => listAnomalyResults(supabase, q), TypeError, JSON.stringify(q));
    assert.equal(supabase.calls.length, 0);
  });
  test('the largest allowed limit is accepted', async () => {
    const supabase = fakeSupabase();
    await listAnomalyResults(supabase, { userId: 'u', limit: MAX_LIMIT });
    assert.deepEqual(opsOf(supabase).at(-1), ['limit', MAX_LIMIT]);
  });
  test('a database error is returned, with no rows', async () => {
    const supabase = fakeSupabase({ error: { message: 'nope' } });
    assert.deepEqual(await listAnomalyResults(supabase, { userId: 'u' }), { rows: [], error: 'nope' });
  });
});

// ---------------------------------------------------------------------------
// The real schema: migration 0047 applied after every earlier migration.
// ---------------------------------------------------------------------------
describe('ueba_anomaly_results table (real migrated schema)', () => {
  let db;
  const MIGRATION = path.join(__dirname, '..', '..', 'supabase', 'migrations', '0047_ueba_anomaly_results.sql');

  before(async () => {
    ({ db } = await createMigratedDb());
  });
  after(async () => {
    await db.close();
  });

  async function insertRow(row, suffix = '') {
    const cols = Object.keys(row);
    const placeholders = cols.map((_, i) => `$${i + 1}`).join(', ');
    return db.query(
      `insert into public.ueba_anomaly_results (${cols.join(', ')}) values (${placeholders}) ${suffix}`,
      cols.map((c) => row[c]),
    );
  }
  const rowFor = (score, overrides = {}, resultOverrides = {}) => ({
    ...anomalyResultToRow(detected(score, resultOverrides)).row,
    ...overrides,
  });
  let seq = 0;
  const uniqueTime = () => new Date(Date.UTC(2026, 0, 1, 0, 0, seq++)).toISOString();
  async function assertRejected(row, pattern) {
    await assert.rejects(() => insertRow({ ...row, occurred_at: uniqueTime() }), pattern);
  }

  test('the migration is numbered 0047 and applied after the earlier ones', () => {
    const files = migrationFiles();
    assert.ok(files.includes('0047_ueba_anomaly_results.sql'));
    assert.ok(files.indexOf('0047_ueba_anomaly_results.sql') > files.indexOf('0036_email_phishing.sql'));
  });
  test('the migration is idempotent', async () => {
    const sql = fs.readFileSync(MIGRATION, 'utf8');
    await db.exec(sql);
    await db.exec(sql);
  });

  test('every level round-trips through the real table', async () => {
    const cases = [
      detected(0.5, { user_id: 'rt-user', activity_type: 'file_access' }),
      detected(2.5, { user_id: 'rt-user', activity_type: 'file_access', observed_at: '2026-10-09T09:01:00.000Z' }),
      detected(-3.5, { user_id: 'rt-user', activity_type: 'file_access', observed_at: '2026-10-09T09:02:00.000Z' }),
      detect(unclassifiedResult('INSUFFICIENT_DATA', { user_id: 'rt-user', activity_type: 'file_access', observed_at: '2026-10-09T09:03:00.000Z' })),
      detect(unclassifiedResult('ZERO_VARIANCE', { user_id: 'rt-user', activity_type: 'file_access', observed_at: '2026-10-09T09:04:00.000Z' })),
      detect(unclassifiedResult('INVALID_INPUT', { user_id: 'rt-user', activity_type: 'file_access', observed_at: '2026-10-09T09:05:00.000Z' })),
    ];
    for (const c of cases) await insertRow(anomalyResultToRow(c).row);
    const { rows } = await db.query(
      `select anomaly_level, primary_score, absolute_score, occurred_at from public.ueba_anomaly_results
       where user_id = 'rt-user' order by occurred_at`,
    );
    assert.deepEqual(rows.map((r) => r.anomaly_level), ['NORMAL', 'SUSPICIOUS', 'ANOMALOUS', 'INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT']);
    assert.deepEqual(rows.map((r) => r.primary_score), [0.5, 2.5, -3.5, null, null, null]);
    assert.deepEqual(rows.map((r) => r.absolute_score), [0.5, 2.5, 3.5, null, null, null]);
    assert.equal(rows[0].occurred_at.toISOString(), '2026-10-09T09:00:00.000Z');
  });

  test('every UEBA activity category can be stored', async () => {
    for (const [i, activity] of ACTIVITY_TYPES.entries()) {
      await insertRow(anomalyResultToRow(detected(3, { user_id: 'cat-user', activity_type: activity, observed_at: `2026-10-09T10:0${i}:00.000Z` })).row);
    }
    const { rows } = await db.query(`select count(*)::int as n from public.ueba_anomaly_results where user_id = 'cat-user'`);
    assert.equal(rows[0].n, ACTIVITY_TYPES.length);
  });

  test('a window-based result stores its window', async () => {
    const win = { start: '2026-10-09T08:00:00.000Z', end: '2026-10-09T09:00:00.000Z' };
    await insertRow(anomalyResultToRow(detected(2.5, { user_id: 'win-user', observed_at: null, observation_window: win })).row);
    const { rows } = await db.query(`select occurred_at, window_start, window_end from public.ueba_anomaly_results where user_id = 'win-user'`);
    assert.equal(rows[0].occurred_at.toISOString(), win.end);
    assert.equal(rows[0].window_start.toISOString(), win.start);
  });

  test('saving the same observation twice stores one row (first classification wins)', async () => {
    const first = anomalyResultToRow(detected(3.5, { user_id: 'dup-user' })).row;
    const second = anomalyResultToRow(detected(0.1, { user_id: 'dup-user' })).row; // same user/activity/time
    const conflict = 'on conflict (user_id, activity_type, occurred_at) do nothing';
    await insertRow(first, conflict);
    await insertRow(second, conflict);
    const { rows } = await db.query(`select anomaly_level from public.ueba_anomaly_results where user_id = 'dup-user'`);
    assert.deepEqual(rows, [{ anomaly_level: 'ANOMALOUS' }]);
    await assert.rejects(() => insertRow(second), /unique|duplicate/i); // a plain insert is refused
  });

  describe('constraints reject rows that contradict themselves', () => {
    const base = () => rowFor(3.5, { user_id: 'bad-user' });

    test('level must agree with score and thresholds', async () => {
      await assertRejected({ ...base(), anomaly_level: 'ANOMALOUS', primary_score: 2.5, absolute_score: 2.5 }, /level_matches_score/);
      await assertRejected({ ...base(), anomaly_level: 'SUSPICIOUS' }, /level_matches_score/); // score 3.5 >= anomalous 3
      await assertRejected({ ...base(), anomaly_level: 'NORMAL' }, /level_matches_score/);
      await assertRejected({ ...rowFor(0.5, { user_id: 'bad-user' }), anomaly_level: 'SUSPICIOUS' }, /level_matches_score/);
    });
    test('the boundary itself is accepted on the anomalous side', async () => {
      await insertRow({ ...rowFor(3, { user_id: 'edge-user' }), occurred_at: uniqueTime() });
      await insertRow({ ...rowFor(2, { user_id: 'edge-user' }), occurred_at: uniqueTime() });
    });
    test('classified rows must be complete and consistent', async () => {
      await assertRejected({ ...base(), primary_score: null, absolute_score: null }, /classified_complete/);
      await assertRejected({ ...base(), threshold_suspicious: null, threshold_anomalous: null }, /classified_complete/);
      await assertRejected({ ...base(), method: null }, /classified_complete/);
      await assertRejected({ ...base(), absolute_score: 9 }, /classified_complete/);
    });
    test('non-classified rows carry no score', async () => {
      const unclassified = anomalyResultToRow(detect(unclassifiedResult('INSUFFICIENT_DATA', { user_id: 'bad-user' }))).row;
      await assertRejected({ ...unclassified, primary_score: 3, absolute_score: 3 }, /unclassified_no_score/);
    });
    test('NaN and infinity cannot be stored in any number column', async () => {
      for (const col of ['observed_value', 'baseline_mean', 'deviation', 'z_score', 'primary_score']) {
        await assertRejected({ ...base(), [col]: 'NaN' }, /check|violat/i);
        await assertRejected({ ...base(), [col]: 'Infinity' }, /check|violat/i);
      }
      await assertRejected({ ...base(), baseline_standard_deviation: 'Infinity' }, /check|violat/i);
      await assertRejected({ ...base(), absolute_score: 'NaN' }, /check|violat/i);
    });
    test('windows are both ends or neither, and not backwards', async () => {
      await assertRejected({ ...base(), window_start: '2026-10-09T08:00:00Z', window_end: null }, /window_check/);
      await assertRejected({ ...base(), window_start: '2026-10-09T09:00:00Z', window_end: '2026-10-09T08:00:00Z' }, /window_check/);
    });
    test('thresholds are a positive, ordered pair', async () => {
      await assertRejected({ ...base(), threshold_suspicious: 3, threshold_anomalous: 3 }, /check|violat/i);
      await assertRejected({ ...base(), threshold_suspicious: 2, threshold_anomalous: null }, /check|violat/i);
      await assertRejected({ ...base(), threshold_suspicious: 0, threshold_anomalous: 3 }, /check|violat/i);
    });
    test('enumerated columns only take their allowed values', async () => {
      await assertRejected({ ...base(), anomaly_level: 'MAYBE' }, /check|violat/i);
      await assertRejected({ ...base(), method: 'median' }, /check|violat/i);
      await assertRejected({ ...base(), deviation_direction: 'sideways' }, /check|violat/i);
      await assertRejected({ ...base(), threshold_source: 'guess' }, /check|violat/i);
    });
    test('identity and counts are bounded', async () => {
      await assertRejected({ ...base(), user_id: '' }, /check|violat/i);
      await assertRejected({ ...base(), user_id: 'x'.repeat(129) }, /check|violat/i);
      await assertRejected({ ...base(), activity_type: '' }, /check|violat/i);
      await assertRejected({ ...base(), sample_count: -1 }, /check|violat/i);
      await assertRejected({ ...base(), baseline_standard_deviation: -1 }, /check|violat/i);
      await assertRejected({ ...base(), reason: 'x'.repeat(81) }, /check|violat/i);
    });
    test('required columns cannot be null', async () => {
      for (const col of ['user_id', 'activity_type', 'anomaly_level', 'calculated_at']) {
        await assertRejected({ ...base(), [col]: null }, /null value|not-null|violat/i);
      }
    });
  });

  test('indexes for the Round 3 query patterns exist', async () => {
    const { rows } = await db.query(
      `select indexname, indexdef from pg_indexes where schemaname = 'public' and tablename = 'ueba_anomaly_results'`,
    );
    const byName = Object.fromEntries(rows.map((r) => [r.indexname, r.indexdef]));
    assert.match(byName.ueba_anomaly_results_observation_key, /UNIQUE.*\(user_id, activity_type, occurred_at\)/);
    assert.match(byName.ueba_anomaly_results_user_time_idx, /\(user_id, occurred_at DESC\)/);
    assert.match(byName.ueba_anomaly_results_flagged_time_idx, /\(occurred_at DESC\).*WHERE/);
    assert.match(byName.ueba_anomaly_results_flagged_time_idx, /SUSPICIOUS/);
  });

  test('RLS is on, one authenticated read policy, nothing granted to anon/public', async () => {
    const rls = await db.query(`select relrowsecurity from pg_class where oid = 'public.ueba_anomaly_results'::regclass`);
    assert.equal(rls.rows[0].relrowsecurity, true);
    const policies = await db.query(
      `select cmd, roles::text from pg_policies where schemaname = 'public' and tablename = 'ueba_anomaly_results'`,
    );
    assert.deepEqual(policies.rows.map((p) => [p.cmd, p.roles]), [['SELECT', '{authenticated}']]);
    const grants = await db.query(
      `select grantee, privilege_type from information_schema.role_table_grants
       where table_schema = 'public' and table_name = 'ueba_anomaly_results' and grantee in ('anon', 'PUBLIC')`,
    );
    assert.deepEqual(grants.rows, []);
  });
});

describe('scope guard', () => {
  test('the stored model has no risk score, severity or streak columns', () => {
    const cols = COLUMNS.join(' ').toLowerCase();
    assert.doesNotMatch(cols, /risk|severity|alert|escalat|consecutive|streak/);
  });
  test('every anomaly level has a place in the table check', () => {
    const sql = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0047_ueba_anomaly_results.sql'), 'utf8');
    for (const level of Object.values(ANOMALY_LEVEL)) assert.ok(sql.includes(`'${level}'`), level);
  });
});
