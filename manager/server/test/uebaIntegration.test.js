// UEBA-Lite integration (integration/ueba-round-3): the two halves together.
//
//   * migrations: unique numbers, dependency order, re-applying is harmless,
//     and the hosted upgrade path (everything but 0048 already applied)
//   * the baseline -> detection adapter (pure)
//   * end to end on the REAL migrated schema (PGlite): source table -> sync ->
//     ueba_events -> baseline -> analyzeBehavior -> detectAnomaly ->
//     processAnomaly -> persistent anomaly record
//   * background jobs registered once; the sweeper never overlaps itself; the
//     heartbeat liveness write backs off after a failure
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, mock } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const {
  detectionActivityType, buildDetectionInputs, persistenceReachableDaily, scoreBaselineObservation,
} = require('../src/lib/ueba/detectionAdapter');
const { DEFAULT_PERSISTENCE_CONFIG, PERSISTENCE_STATUS, ANOMALY_LEVEL } = require('../src/lib/ueba');
const { syncAll } = require('../src/lib/ueba/sync');
const svc = require('../src/lib/ueba/baseline/service');
const { recordHeartbeat, RETRY_MS } = require('../src/lib/ueba/liveness');
const { startUebaPersistenceSweeper } = require('../src/lib/uebaPersistenceSweeper');

const MIGRATIONS_DIR = path.join(__dirname, '..', '..', 'supabase', 'migrations');
const UEBA_MIGRATIONS = [
  '0044_ueba_foundation.sql',
  '0045_ueba_baselines.sql',
  '0046_ueba_specialized_baselines.sql',
  '0047_ueba_anomaly_results.sql',
  '0048_ueba_persistent_anomalies.sql',
  '0049_ueba_daily_observation.sql',
  '0050_ueba_detection_access.sql',
  '0051_ueba_job_lock.sql',
  '0052_ueba_user_risk_scores.sql',
  '0053_ueba_behavioural_alerts.sql',
  '0054_ueba_risk_escalation.sql',
  '0055_ueba_risk_pipeline.sql',
];
const readMigration = (f) => fs.readFileSync(path.join(MIGRATIONS_DIR, f), 'utf8');

// supabase-js stand-in over PGlite: the baseline layer's rpc shape for its
// functions, the persistence helper for ueba_evaluate_persistence and tables.
function combinedClient(db) {
  const baseline = makeRpcClient(db);
  const persistence = supabaseOverDb(db);
  return {
    rpc: (name, args) => (name === 'ueba_evaluate_persistence' ? persistence.rpc(name, args) : baseline.rpc(name, args)),
    from: (table) => persistence.from(table),
  };
}

const ROW = Object.freeze({
  user_id: 'acme\\alice',
  activity_type: 'file_access',
  metric_key: 'total',
  baseline_mean: 20,
  baseline_standard_deviation: 2,
  sample_count: 30,
  observation_window: { start: '2026-10-02T00:00:00+00:00', end: '2026-11-01T00:00:00+00:00', days: 30, tz: 'UTC' },
});
const DAY = { start: '2026-11-01T00:00:00Z', end: '2026-11-02T00:00:00Z' };

describe('migrations after integration', () => {
  test('every migration number is used once (no collision with main)', () => {
    const prefixes = migrationFiles().map((f) => f.slice(0, 4));
    const dupes = prefixes.filter((p, i) => prefixes.indexOf(p) !== i);
    assert.deepEqual(dupes, []);
  });

  test('UEBA migrations follow every existing one, in dependency order', () => {
    const files = migrationFiles();
    // The UEBA migrations form one contiguous block, in dependency order,
    // after every migration that existed before UEBA. Later features may add
    // migrations after the block (e.g. 0056), but none may fall inside it.
    const start = files.indexOf(UEBA_MIGRATIONS[0]);
    assert.ok(start >= 0, `${UEBA_MIGRATIONS[0]} must exist`);
    assert.deepEqual(files.slice(start, start + UEBA_MIGRATIONS.length), UEBA_MIGRATIONS);
    assert.ok(files.slice(0, start).every((f) => f < UEBA_MIGRATIONS[0]), 'every pre-UEBA migration sorts before the UEBA block');
    assert.ok(files.slice(start + UEBA_MIGRATIONS.length).every((f) => f > UEBA_MIGRATIONS.at(-1)), 'later migrations sort after the UEBA block');
    assert.equal(files[start - 1], '0043_network_monitoring.sql');
    assert.ok(files.indexOf('0043_network_monitoring.sql') < files.indexOf('0044_ueba_foundation.sql'));
    for (const old of ['0036_ueba_foundation.sql', '0037_ueba_baselines.sql', '0039_ueba_anomaly_results.sql',
      '0040_ueba_persistent_anomalies.sql', '0043_ueba_specialized_baselines.sql']) {
      assert.equal(files.includes(old), false, `${old} must not exist any more`);
    }
  });

  test('hosted upgrade path: 0044-0047 applied (with data), then 0048-0055, then all of them re-applied', async () => {
    // The hosted state before the upgrade: every migration up to and
    // including 0047 -- nothing from 0048 on, UEBA or later features.
    const { db, applied } = await createMigratedDb((f) => f < UEBA_MIGRATIONS[4]);
    try {
      assert.equal(applied.at(-1), '0047_ueba_anomaly_results.sql');
      await db.query(
        `insert into public.ueba_anomaly_results (user_id, activity_type, occurred_at, anomaly_level, reason, calculated_at)
         values ('acme\\alice', 'file_access', '2026-10-01T00:00:00Z', 'INSUFFICIENT_DATA', 'baseline_not_reliable_yet', now())`,
      );
      for (const f of UEBA_MIGRATIONS.slice(4)) await db.exec(readMigration(f));
      for (const f of UEBA_MIGRATIONS) await db.exec(readMigration(f)); // a second, full run changes nothing
      const n = await db.query('select count(*)::int as n from public.ueba_anomaly_results');
      assert.equal(n.rows[0].n, 1, 'existing anomaly rows survive');
      const fns = await db.query(
        `select proname, pronargs from pg_proc where proname in ('ueba_baseline_store', 'ueba_baseline_candidates') order by 1`,
      );
      // 0045 re-run recreates its older signatures; 0046 drops them again, so
      // only the final ones remain -- re-applying in order is safe.
      assert.deepEqual(fns.rows.map((r) => `${r.proname}/${r.pronargs}`), ['ueba_baseline_candidates/4', 'ueba_baseline_store/20']);
    } finally {
      await db.close();
    }
  });
});

describe('baseline -> detection adapter', () => {
  test('detection activity type: total keeps the activity, breakdowns are qualified, long keys are stable', () => {
    assert.equal(detectionActivityType('file_access', 'total'), 'file_access');
    assert.equal(detectionActivityType('application_usage', 'app:excel.exe'), 'application_usage:app:excel.exe');
    const long = `app:${'x'.repeat(290)}`;
    const a = detectionActivityType('application_usage', long);
    assert.equal(a.length, 128);
    assert.equal(a, detectionActivityType('application_usage', long));
    assert.notEqual(a, detectionActivityType('application_usage', `${long}y`));
  });

  test('maps a baseline row and one completed local day to analyzeBehavior inputs', () => {
    const r = buildDetectionInputs(ROW, { observedValue: 31, window: DAY, now: new Date('2026-11-02T06:00:00Z') });
    assert.equal(r.ok, true);
    assert.deepEqual(r.observation, {
      user_id: 'acme\\alice', activity_type: 'file_access', observed_value: 31,
      window: { start: '2026-11-01T00:00:00.000Z', end: '2026-11-02T00:00:00.000Z' },
    });
    assert.equal(r.baseline.sample_count, 30);
    assert.deepEqual(r.baseline.baseline_window, { start: '2026-10-02T00:00:00.000Z', end: '2026-11-01T00:00:00.000Z' });
  });

  test('refuses what would be scored wrongly', () => {
    const now = new Date('2026-11-05T00:00:00Z');
    const why = (row, window, n = now) => buildDetectionInputs(row, { observedValue: 1, window, now: n }).reason;
    assert.equal(why(ROW, { start: '2026-10-20T00:00:00Z', end: '2026-10-21T00:00:00Z' }), 'window_inside_baseline');
    assert.equal(why(ROW, { start: '2026-11-01T00:00:00Z', end: '2026-11-01T12:00:00Z' }), 'window_not_one_local_day');
    assert.equal(why(ROW, { start: '2026-11-01T06:00:00Z', end: '2026-11-02T06:00:00Z' }), 'window_not_one_local_day');
    assert.equal(why(ROW, DAY, new Date('2026-11-01T18:00:00Z')), 'day_not_complete');
    assert.equal(why({ ...ROW, baseline_standard_deviation: null }, DAY), 'baseline_stddev_missing');
    assert.equal(why({ ...ROW, user_id: `x\\${'u'.repeat(140)}` }, DAY), 'user_id_too_long');
    assert.equal(why(ROW, { start: 'yesterday', end: 'today' }), 'window_invalid');
  });

  test('days follow the baseline time zone, including a 23-hour DST day', () => {
    const karachi = { ...ROW, observation_window: { ...ROW.observation_window, end: '2026-11-01T00:00:00+05:00', tz: 'Asia/Karachi' } };
    assert.equal(buildDetectionInputs(karachi, { observedValue: 1, window: DAY }).reason, 'window_not_one_local_day');
    assert.equal(buildDetectionInputs(karachi, { observedValue: 1, window: { start: '2026-11-01T00:00:00+05:00', end: '2026-11-02T00:00:00+05:00' } }).ok, true);
    const ny = { ...ROW, observation_window: { start: '2026-02-06T00:00:00-05:00', end: '2026-03-08T00:00:00-05:00', days: 30, tz: 'America/New_York' } };
    const dst = buildDetectionInputs(ny, { observedValue: 1, window: { start: '2026-03-08T00:00:00-05:00', end: '2026-03-09T00:00:00-04:00' } });
    assert.equal(dst.ok, true); // 2026-03-08 is 23 hours long in New York
  });

  test('the persistence defaults cannot be met by one observation per day', () => {
    assert.equal(persistenceReachableDaily(DEFAULT_PERSISTENCE_CONFIG.rules), false); // 3 in 24 h
    assert.equal(persistenceReachableDaily({ windowSeconds: 7 * 86400, minAnomalies: 3 }), true);
    assert.equal(persistenceReachableDaily({ windowSeconds: 2 * 86400, minAnomalies: 3 }), false);
  });
});

describe('end to end on the real schema: events -> baseline -> anomaly -> persistence', () => {
  const NOW = new Date('2026-11-01T06:00:00Z');
  const USER_AS_RECORDED = 'ACME\\Alice';
  const USER = 'acme\\alice';
  const DAILY_PERSISTENCE = { rules: { windowSeconds: 7 * 86400, minAnomalies: 3 } };
  const day = (d) => ({ start: `2026-11-0${d}T00:00:00Z`, end: `2026-11-0${d + 1}T00:00:00Z` });
  const at = (d) => new Date(`2026-11-0${d + 1}T06:00:00Z`); // scored the morning after
  let db; let client; let baseline;

  before(async () => {
    ({ db } = await createMigratedDb());
    client = combinedClient(db);
    const endpoint = await createEndpoint(db);
    // Oct 2-31: 18-22 .docx creations a day (mean 20) plus exactly one .pdf.
    for (let i = 0; i < 30; i += 1) {
      const d = new Date(Date.UTC(2026, 9, 2 + i)).toISOString().slice(0, 10);
      // eslint-disable-next-line no-await-in-loop
      await db.query(
        `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, synced_at, user_name)
         select $1, 'create', 'C:\\x\\f' || g || '.' || e, 'f' || g || '.' || e, e, 'desktop', t, t, $4
         from generate_series(1, $3::int) g,
              lateral (select case when g = 1 then 'pdf' else 'docx' end as e,
                              ($2::date + make_interval(hours => 9, mins => g)) at time zone 'UTC' as t) x`,
        [endpoint, d, 18 + (i % 5) + 1, USER_AS_RECORDED],
      );
    }
  });
  after(async () => { await db.close(); });

  test('the sync normalizes the source rows once, under the canonical user id', async () => {
    const first = await syncAll({ client, now: NOW, backfillDays: 60 });
    assert.equal(first.find((r) => r.source === 'file_events').inserted, 630);
    const again = await syncAll({ client, now: NOW, backfillDays: 60 });
    assert.equal(again.reduce((n, r) => n + r.inserted, 0), 0, 'a second sync adds nothing');
    const users = await db.query('select distinct user_id from public.ueba_events');
    assert.deepEqual(users.rows.map((r) => r.user_id), [USER]);
  });

  test('a ready baseline over whole days, in the units the detector expects', async () => {
    baseline = await svc.refreshBaseline(USER_AS_RECORDED, { client, now: NOW });
    assert.equal(baseline.status, 'ready');
    const inputs = await svc.getStatisticalInputs(USER, { activityType: 'file_access', metricKey: 'total' }, { client });
    const row = inputs.statistics[0];
    assert.equal(row.baseline_mean, 21);
    assert.equal(row.sample_count, 30); // days, matching the detector's minimum sample count of 10
    assert.equal(new Date(row.observation_window.end).toISOString(), '2026-11-01T00:00:00.000Z');
  });

  test('a normal day is NORMAL; three extreme days become one PERSISTENT episode', async () => {
    const opts = (d) => ({ now: at(d), persistenceConfig: DAILY_PERSISTENCE });
    const obs = (d, v) => ({ userId: USER_AS_RECORDED, activityType: 'file_access', metricKey: 'total', observedValue: v, window: day(d) });

    const normal = await scoreBaselineObservation(client, obs(1, 21), opts(1));
    assert.equal(normal.scored, true);
    assert.equal(normal.anomaly.anomaly_level, ANOMALY_LEVEL.NORMAL);
    assert.equal(normal.persistence_reachable, true);

    const results = [];
    for (const d of [2, 3, 4]) results.push(await scoreBaselineObservation(client, obs(d, 400), opts(d))); // eslint-disable-line no-await-in-loop
    assert.deepEqual(results.map((r) => r.anomaly.anomaly_level), ['ANOMALOUS', 'ANOMALOUS', 'ANOMALOUS']);
    assert.deepEqual(results.map((r) => r.outcome.persistence.status), ['TRACKING', 'TRACKING', PERSISTENCE_STATUS.PERSISTENT]);
    const ep = results[2].outcome.persistence;
    assert.equal(ep.user_id, USER);
    assert.equal(ep.activity_type, 'file_access');
    assert.equal(ep.anomalous_count, 3);

    // The same day delivered again: no new row, no extra count.
    const replay = await scoreBaselineObservation(client, obs(4, 999), opts(4));
    assert.equal(replay.outcome.changed, false);
    assert.equal(replay.outcome.persistence.anomalous_count, 3);
    const stored = await db.query(`select anomaly_level, observed_value, sample_count from public.ueba_anomaly_results
                                   where activity_type = 'file_access' and occurred_at = '2026-11-05T00:00:00Z'`);
    assert.equal(stored.rows.length, 1);
    assert.equal(stored.rows[0].observed_value, 400, 'first classification wins');
    assert.equal(stored.rows[0].sample_count, 30);
  });

  test('breakdown metrics are scored under their own key and never touch the total episode', async () => {
    const r = await scoreBaselineObservation(client, {
      userId: USER, activityType: 'file_access', metricKey: 'type:docx', observedValue: 300, window: day(2),
    }, { now: at(2), persistenceConfig: DAILY_PERSISTENCE });
    assert.equal(r.detection_activity_type, 'file_access:type:docx');
    assert.equal(r.anomaly.anomaly_level, 'ANOMALOUS');
    assert.equal(r.outcome.persistence.status, 'TRACKING');
    const episodes = await db.query('select activity_type, status from public.ueba_persistent_anomalies order by activity_type');
    assert.deepEqual(episodes.rows, [
      { activity_type: 'file_access', status: 'PERSISTENT' },
      { activity_type: 'file_access:type:docx', status: 'TRACKING' },
    ]);
  });

  test('statistics that cannot be classified are stored as such and never counted', async () => {
    // Exactly one .pdf every day: zero variance.
    const r = await scoreBaselineObservation(client, {
      userId: USER, activityType: 'file_access', metricKey: 'type:pdf', observedValue: 50, window: day(2),
    }, { now: at(2), persistenceConfig: DAILY_PERSISTENCE });
    assert.equal(r.statistical.statistical_status, 'ZERO_VARIANCE');
    assert.equal(r.anomaly.anomaly_level, 'ZERO_VARIANCE');
    assert.equal(r.outcome.stored, true);
    assert.equal(r.outcome.persistence, null);
    const ep = await db.query(`select count(*)::int as n from public.ueba_persistent_anomalies where activity_type = 'file_access:type:pdf'`);
    assert.equal(ep.rows[0].n, 0);
  });

  test('no score without a ready baseline, and never for a day inside the baseline', async () => {
    const profile = await scoreBaselineObservation(client, {
      userId: USER, activityType: 'customer_profile_access', metricKey: 'total', observedValue: 5, window: day(2),
    }, { now: at(2) });
    assert.deepEqual(profile, { scored: false, reason: 'baseline_not_ready', baseline_status: 'ready', module_status: 'unavailable' });
    const unknown = await scoreBaselineObservation(client, {
      userId: 'acme\\nobody', activityType: 'file_access', metricKey: 'total', observedValue: 5, window: day(2),
    }, { now: at(2) });
    assert.deepEqual(unknown, { scored: false, reason: 'no_baseline' });
    const inside = await scoreBaselineObservation(client, {
      userId: USER, activityType: 'file_access', metricKey: 'total', observedValue: 5,
      window: { start: '2026-10-20T00:00:00Z', end: '2026-10-21T00:00:00Z' },
    }, { now: at(2) });
    assert.deepEqual(inside, { scored: false, reason: 'window_inside_baseline' });
  });

  test('with the default persistence rules the result says the episode can never become persistent', async () => {
    const r = await scoreBaselineObservation(client, {
      userId: USER, activityType: 'application_usage', metricKey: 'total', observedValue: 1, window: day(2),
    }, { now: at(2) });
    // No application events at all -> no application_usage statistics row.
    assert.equal(r.scored, false);
    const t = await scoreBaselineObservation(client, {
      userId: USER, activityType: 'overall_activity', metricKey: 'total', observedValue: 500, window: day(2),
    }, { now: at(2) });
    assert.equal(t.scored, true);
    assert.equal(t.persistence_reachable, false);
  });
});

describe('background jobs and the heartbeat hook', () => {
  test('index.js mounts each UEBA router and starts each UEBA job exactly once', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.js'), 'utf8');
    const once = (re) => assert.equal((src.match(re) || []).length, 1, String(re));
    once(/app\.use\('\/api', uebaRouter\)/g);
    once(/app\.use\('\/api', uebaBaselinesRouter\)/g);
    once(/app\.use\('\/api', uebaWorkingHoursRouter\)/g);
    once(/^\s*startUebaSync\(\);/gm);
    once(/^\s*startUebaBaselineRefresh\(/gm);
    once(/startUebaDetectionJob\(supabase,/g); // opt-in; also drives the baseline refresh when on
    once(/^\s*startUebaPersistenceSweeper\(supabase\);/gm);
    once(/^\s*startNetworkRetention\(\);/gm);
  });

  test('the persistence sweeper never runs over itself', async (t) => {
    t.mock.timers.enable({ apis: ['setInterval'] });
    let calls = 0;
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    const client = {
      from() {
        calls += 1;
        const b = {
          select: () => b, in: () => b, order: () => b, limit: () => b,
          then: (resolve, reject) => gate.then(() => ({ data: [], error: null })).then(resolve, reject),
        };
        return b;
      },
    };
    const handle = startUebaPersistenceSweeper(client, {
      UEBA_PERSISTENCE_SWEEPER_ENABLED: 'true', UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS: '10',
    });
    try {
      assert.equal(calls, 1);
      t.mock.timers.tick(10_000);
      t.mock.timers.tick(10_000);
      assert.equal(calls, 1, 'ticks while a run is in flight are skipped');
      release();
      await new Promise((r) => setImmediate(r));
      t.mock.timers.tick(10_000);
      assert.equal(calls, 2);
    } finally {
      clearInterval(handle);
    }
  });

  test('a failed liveness write is retried after a back-off, not on every heartbeat', async () => {
    let attempts = 0;
    const broken = { from() { attempts += 1; throw new Error('db down'); } };
    const cache = new Map();
    const t0 = new Date('2026-10-06T10:00:00Z');
    const errors = mock.method(console, 'error', () => {});
    try {
      assert.equal(await recordHeartbeat('e1', { client: broken, cache, now: t0 }), false);
      assert.equal(await recordHeartbeat('e1', { client: broken, cache, now: new Date(t0.getTime() + 30_000) }), false);
      assert.equal(attempts, 1, 'the next heartbeat inside the back-off does not retry');
      assert.equal(await recordHeartbeat('e2', { client: broken, cache, now: new Date(t0.getTime() + 30_000) }), false);
      assert.equal(attempts, 2, 'other endpoints are unaffected');
      assert.equal(await recordHeartbeat('e1', { client: broken, cache, now: new Date(t0.getTime() + RETRY_MS) }), false);
      assert.equal(attempts, 3, 'retried once the back-off has passed');
      assert.equal(errors.mock.callCount(), 3, 'each real failure is logged');
    } finally {
      errors.mock.restore();
    }
  });
});