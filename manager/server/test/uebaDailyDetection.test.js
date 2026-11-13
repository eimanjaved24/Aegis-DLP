// UEBA daily pipeline, Round 2 (daily detection) against the REAL migrated
// schema (PGlite, every migration): ueba_events -> Round 1 daily observation
// -> READY baseline -> detectionAdapter -> anomaly results -> persistence
// episode, through runDailyDetection. Nothing in the chain is mocked; the only
// stand-in is the supabase-js client shape, plus failure hooks for the
// "database fails" cases.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';
for (const k of Object.keys(process.env)) if (k.startsWith('UEBA_')) delete process.env[k];

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { addEvents, addLiveness, daysBetween } = require('./helpers/uebaBaselineDb');
const svc = require('../src/lib/ueba/baseline/service');
const { loadConfig } = require('../src/lib/ueba/baseline/config');
const { SOURCES } = require('../src/lib/ueba/constants');
const { runDailyDetection, processUserDays, baselineRowProblem, observationProblem } = require('../src/lib/ueba/detection/dailyDetection');
const detection = require('../src/lib/ueba/detection');

const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';
const CARA = 'acme\\cara';
const BASE_NOW = new Date('2026-10-06T12:00:00.000Z'); // baseline window ends Oct 6 00:00Z
const RUN1 = new Date('2026-10-07T12:00:00.000Z'); // Oct 6 is complete
const RUN2 = new Date('2026-10-08T12:00:00.000Z'); // Oct 6 and 7 are complete
const RUN3 = new Date('2026-10-09T12:00:00.000Z');
// A week-long window can hold daily anomalies; the 24 h default cannot.
const WEEK = { rules: { windowSeconds: 7 * 86400, minAnomalies: 2 } };
const quiet = null; // no log output in tests

let db; let endpoint; let rpcClient; let sdb;

// One client with both halves the pipeline needs; hooks simulate trouble.
function makeClient(hooks = {}) {
  const over = supabaseOverDb(db, hooks);
  return {
    async rpc(name, args) {
      if (hooks.onRpc) {
        const injected = hooks.onRpc(name, args);
        if (injected) return { data: null, error: injected.error };
      }
      return name.startsWith('ueba_evaluate') ? over.rpc(name, args) : rpcClient.rpc(name, args);
    },
    from: (t) => over.from(t),
  };
}

async function reset() {
  await db.exec(`
    delete from public.ueba_persistent_anomaly_members; delete from public.ueba_persistent_anomalies;
    delete from public.ueba_anomaly_results;
    delete from public.ueba_baseline_modules; delete from public.ueba_baseline_stats;
    delete from public.ueba_user_baselines; delete from public.ueba_events;
    delete from public.ueba_working_hours; delete from public.ueba_endpoint_liveness;
    delete from public.ueba_sync_state; delete from public.file_events; delete from public.print_events;`);
}

async function markSynced(at = '2026-10-12T00:00:00Z') {
  for (const s of SOURCES) {
    // eslint-disable-next-line no-await-in-loop
    await db.query(`insert into public.ueba_sync_state (source, cursor_ts, cursor_id, enabled_at)
      values ($1, $2, gen_random_uuid(), '2026-08-01T00:00:00Z') on conflict (source) do update set cursor_ts = excluded.cursor_ts`, [s, at]);
  }
}

const HIST = daysBetween('2026-09-20', '2026-10-01');
// Varied history: file events 3-6/day, a few other kinds.
async function history(user, device) {
  for (const [i, day] of HIST.entries()) {
    const mix = [
      { count: 3 + (i % 4), category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device },
      { count: 1 + (i % 3), category: 'file_access', type: 'file.copy', loc: 'usb', ext: 'pdf', device },
      { count: 2 + (i % 2), category: 'application_usage', type: 'screen_text.detected', app: 'excel.exe', source: 'screen_text_events', device },
      { count: 1 + (i % 5), category: 'application_usage', type: 'screen_text.detected', app: 'chrome.exe', source: 'screen_text_events', device },
      { count: 1, category: 'application_usage', type: 'screen_text.detected', app: 'slack.exe', source: 'screen_text_events', device },
      { count: 1 + (i % 2), category: 'clipboard_activity', type: 'clipboard.copy', source: 'clipboard_events', hour: 21, device },
    ];
    for (const m of mix) {
      // eslint-disable-next-line no-await-in-loop
      await addEvents(db, { ...m, user, day });
    }
  }
}

// Exactly 5 file events every day: standard deviation 0.
async function constantHistory(user, device) {
  for (const day of daysBetween('2026-09-20', '2026-10-05')) { // through the window end: no zero-filled days
    // eslint-disable-next-line no-await-in-loop
    await addEvents(db, { user, day, count: 5, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device });
  }
}

const abnormalDay = (user, day, device) => addEvents(db, { user, day, count: 40, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device });
const normalDay = (user, day, device) => addEvents(db, { user, day, count: 5, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device });

async function readyBaseline(user, makeHistory = history) {
  await makeHistory(user, endpoint);
  await markSynced();
  const b = await svc.createBaseline(user, { client: rpcClient, now: BASE_NOW, config: { ...loadConfig(), minRecalcSeconds: 0 } });
  assert.equal(b.status, 'ready', `baseline of ${user} must be ready for this test`);
  return b;
}

const run = (over = {}) => runDailyDetection(makeClient(), { now: RUN1, persistenceConfig: WEEK, logger: quiet, ...over });
const results = async (user = ALICE, activity = 'file_access') => (await db.query(
  'select activity_type, anomaly_level, occurred_at from public.ueba_anomaly_results where user_id = $1 and activity_type = $2 order by occurred_at', [user, activity])).rows;
const countAll = async () => (await db.query('select count(*)::int as n from public.ueba_anomaly_results')).rows[0].n;
const episodes = async (user = ALICE, activity = 'file_access') => (await db.query(
  'select status, qualifying_anomaly_count, total_anomaly_count from public.ueba_persistent_anomalies where user_id = $1 and activity_type = $2', [user, activity])).rows;

before(async () => {
  ({ db } = await createMigratedDb());
  rpcClient = makeRpcClient(db);
  sdb = supabaseOverDb(db);
  endpoint = await createEndpoint(db);
});
after(async () => { await db.close(); });
beforeEach(reset);

describe('validation (pure)', () => {
  const good = {
    user_id: ALICE, activity_type: 'file_access', metric_key: 'total', baseline_mean: 5, baseline_standard_deviation: 1.2, sample_count: 16,
    observation_window: { start: '2026-09-06T00:00:00.000Z', end: '2026-10-06T00:00:00.000Z', tz: 'UTC', days: 30 },
  };
  test('a complete baseline row is usable', () => assert.equal(baselineRowProblem(good), null));
  test('each broken field is named', () => {
    const bad = (patch) => baselineRowProblem({ ...good, ...patch });
    assert.equal(bad({ baseline_mean: NaN }), 'baseline_mean_invalid');
    assert.equal(bad({ baseline_mean: -1 }), 'baseline_mean_invalid');
    assert.equal(bad({ baseline_standard_deviation: null }), 'baseline_stddev_missing');
    assert.equal(bad({ baseline_standard_deviation: -0.5 }), 'baseline_stddev_invalid');
    assert.equal(bad({ sample_count: 0 }), 'baseline_sample_count_invalid');
    assert.equal(bad({ sample_count: 2.5 }), 'baseline_sample_count_invalid');
    assert.equal(bad({ metric_key: '' }), 'baseline_identity_invalid');
    assert.equal(bad({ observation_window: { ...good.observation_window, tz: 'Nowhere/Land' } }), 'baseline_window_invalid');
    assert.equal(bad({ observation_window: { ...good.observation_window, end: good.observation_window.start } }), 'baseline_window_invalid');
    assert.equal(baselineRowProblem(null), 'baseline_row_invalid');
  });

  const meta = { user_id: ALICE, window: { start: '2026-10-06T00:00:00.000Z', end: '2026-10-07T00:00:00.000Z' } };
  const map = new Map([['file_access\u0000total', { row: good, problem: null }]]);
  const obs = (patch = {}) => ({ scoreable: true, observation: { userId: ALICE, activityType: 'file_access', metricKey: 'total', observedValue: 40, window: meta.window, ...patch } });
  const check = (m, day = '2026-10-06') => observationProblem(day, meta, m, map, Date.parse('2026-10-06T00:00:00Z'), 'UTC');
  test('an observation is checked against identity, value, window, date and baseline', () => {
    assert.equal(check(obs()), null);
    assert.equal(check(obs({ userId: BOB })), 'identity_mismatch');
    assert.equal(check(obs({ metricKey: 'nope' })), 'metric_not_in_baseline');
    assert.equal(check(obs({ observedValue: -1 })), 'observed_value_invalid');
    assert.equal(check(obs({ observedValue: Infinity })), 'observed_value_invalid');
    assert.equal(check(obs({ window: { start: '2026-10-06T00:00:00.000Z', end: '2026-10-06T06:00:00.000Z' } })), 'window_not_one_local_day');
    assert.equal(check(obs(), '2026-10-05'), 'date_mismatch');
    assert.equal(observationProblem('2026-10-05', { ...meta, window: { start: '2026-10-05T00:00:00.000Z', end: '2026-10-06T00:00:00.000Z' } },
      obs({ window: { start: '2026-10-05T00:00:00.000Z', end: '2026-10-06T00:00:00.000Z' } }), map, Date.parse('2026-10-06T00:00:00Z'), 'UTC'), 'window_inside_baseline');
  });
  test('a metric whose baseline row is invalid is blocked by that row\'s own reason', () => {
    const m2 = new Map([['file_access\u0000total', { row: good, problem: 'baseline_mean_invalid' }]]);
    assert.equal(observationProblem('2026-10-06', meta, obs(), m2, 0, 'UTC'), 'baseline_mean_invalid');
  });
  test('bad options are programmer errors', async () => {
    await assert.rejects(() => runDailyDetection(makeClient(), { batchSize: 0 }), TypeError);
    await assert.rejects(() => runDailyDetection(makeClient(), { now: 'yesterday' }), TypeError);
    await assert.rejects(() => runDailyDetection(makeClient(), { userIds: [] }), TypeError);
    await assert.rejects(() => runDailyDetection(null, {}), TypeError);
    assert.equal(typeof detection.runDailyDetection, 'function');
  });
});

describe('daily detection: normal and abnormal days', () => {
  test('a normal day is scored NORMAL and starts no episode', async () => {
    await readyBaseline(ALICE);
    await normalDay(ALICE, '2026-10-06', endpoint);
    const r = await run();
    assert.equal(r.ok, true);
    assert.equal(r.users_completed, 1);
    assert.ok(r.metrics_scored > 0);
    const rows = await results();
    assert.equal(rows.length, 1);
    assert.equal(rows[0].anomaly_level, 'NORMAL');
    assert.equal((await episodes()).length, 0);
  });

  test('an abnormal day is ANOMALOUS and opens a TRACKING episode (one is never persistent)', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const r = await run();
    assert.equal(r.ok, true);
    assert.ok(r.levels.ANOMALOUS >= 1);
    const rows = await results();
    assert.equal(rows[0].anomaly_level, 'ANOMALOUS');
    assert.equal(new Date(rows[0].occurred_at).toISOString(), '2026-10-07T00:00:00.000Z'); // the day's end
    const ep = await episodes();
    assert.equal(ep.length, 1);
    assert.equal(ep[0].status, 'TRACKING');
  });

  test('normal day, then repeated abnormal days: the episode becomes PERSISTENT and then holds', async () => {
    await readyBaseline(ALICE);
    await normalDay(ALICE, '2026-10-06', endpoint);
    await abnormalDay(ALICE, '2026-10-07', endpoint);
    await abnormalDay(ALICE, '2026-10-08', endpoint);

    await run({ now: RUN1 }); // Oct 6: normal
    assert.equal((await episodes()).length, 0);
    await run({ now: RUN2 }); // Oct 7: first abnormal day
    assert.equal((await episodes())[0].status, 'TRACKING');
    await run({ now: RUN3 }); // Oct 8: second abnormal day
    const ep = await episodes();
    assert.equal(ep[0].status, 'PERSISTENT');
    assert.equal(ep[0].qualifying_anomaly_count, 2);
    const rows = await results();
    assert.deepEqual(rows.map((x) => x.anomaly_level), ['NORMAL', 'ANOMALOUS', 'ANOMALOUS']);
  });

  test('unclassified results are reported and never counted toward persistence', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const r = await run();
    // Metrics whose baseline cannot classify (e.g. a zero-variance share) are stored, not confirmed.
    const unclassified = Object.entries(r.levels).filter(([k]) => !['NORMAL', 'SUSPICIOUS', 'ANOMALOUS'].includes(k)).reduce((a, [, v]) => a + v, 0);
    assert.equal(r.unclassified, unclassified);
    const counted = (await db.query(
      `select count(*)::int as n from public.ueba_persistent_anomaly_members m
         join public.ueba_anomaly_results a on a.id = m.anomaly_result_id
        where a.anomaly_level not in ('SUSPICIOUS','ANOMALOUS')`)).rows[0].n;
    assert.equal(counted, 0);
  });
});

describe('daily detection: zero variance', () => {
  test('a constant baseline gives ZERO_VARIANCE, stored but never an anomaly or an episode', async () => {
    await readyBaseline(BOB, constantHistory);
    await abnormalDay(BOB, '2026-10-06', endpoint);
    const r = await run({ userIds: [BOB] });
    assert.equal(r.ok, true);
    const rows = await results(BOB);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].anomaly_level, 'ZERO_VARIANCE');
    assert.ok(r.unclassified >= 1);
    assert.equal((await episodes(BOB)).length, 0);
    assert.equal(r.levels.ANOMALOUS || 0, 0);
  });
});

describe('daily detection: duplicates, reruns and late events', () => {
  test('running twice scores each user/metric/day once and changes no count', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const a = await run();
    const stored = await countAll();
    const epA = await episodes();
    const b = await run();
    assert.ok(a.metrics_scored > 0);
    assert.equal(b.metrics_scored, 0);
    assert.equal(b.metrics_already_scored, a.metrics_scored);
    assert.equal(await countAll(), stored);
    assert.deepEqual(await episodes(), epA);
    const c = await run();
    assert.equal(await countAll(), stored);
    assert.equal(c.ok, true);
  });

  test('later runs resume at the last reached day and add only new days', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    await abnormalDay(ALICE, '2026-10-07', endpoint);
    await run({ now: RUN1 });
    const first = await countAll();
    const r2 = await run({ now: RUN2 });
    assert.ok(r2.metrics_scored > 0);
    assert.ok(r2.metrics_already_scored > 0); // Oct 6 is only re-checked
    assert.ok(await countAll() > first);
    const rows = await results();
    assert.equal(rows.length, 2);
    assert.equal(new Set(rows.map((x) => new Date(x.occurred_at).toISOString())).size, 2);
  });

  test('events that arrive late never rewrite an already scored day', async () => {
    await readyBaseline(ALICE);
    await normalDay(ALICE, '2026-10-06', endpoint);
    await run();
    const before = await results();
    await abnormalDay(ALICE, '2026-10-06', endpoint); // late, out of order
    const r = await run();
    assert.equal(r.metrics_scored, 0);
    assert.deepEqual(await results(), before);
    assert.equal(before[0].anomaly_level, 'NORMAL');
  });

  test('duplicate batches through the pipeline do not inflate the episode', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    await abnormalDay(ALICE, '2026-10-07', endpoint);
    await run({ now: RUN2 });
    const ep = await episodes();
    for (let i = 0; i < 3; i += 1) await run({ now: RUN2 }); // eslint-disable-line no-await-in-loop
    assert.deepEqual(await episodes(), ep);
    assert.equal(ep[0].qualifying_anomaly_count, 2);
  });
});

describe('daily detection: what is never scored', () => {
  test('only ready baselines are read', async () => {
    await readyBaseline(ALICE);
    await addEvents(db, { user: CARA, day: '2026-10-01', count: 3, device: endpoint });
    await svc.createBaseline(CARA, { client: rpcClient, now: BASE_NOW, config: { ...loadConfig(), minRecalcSeconds: 0 } });
    assert.notEqual((await svc.getBaseline(CARA, { client: rpcClient })).status, 'ready');
    const r = await run();
    assert.equal(r.users_considered, 1); // CARA is not even listed
    const direct = await run({ userIds: [CARA] });
    assert.equal(direct.users[0].status, 'skipped');
    assert.equal(direct.users[0].stopped_reason, 'baseline_not_ready');
    const nobody = await run({ userIds: ['acme\\ghost'] });
    assert.equal(nobody.users[0].stopped_reason, 'no_baseline');
    assert.equal((await results(CARA)).length, 0);
  });

  test('a day that is not complete is not scored', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const r = await run({ now: BASE_NOW }); // Oct 6 is in progress
    assert.equal(r.users[0].stopped_reason, 'no_eligible_days');
    assert.equal(await countAll(), 0);
    // yesterday has ended, but not settled yet
    const r2 = await run({ now: new Date('2026-10-07T00:30:00Z') });
    assert.equal(r2.users[0].stopped_reason, 'no_eligible_days');
    assert.equal(await countAll(), 0);
  });

  test('days a refreshed baseline was built from are never scored against it', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    await svc.refreshBaseline(ALICE, { client: rpcClient, now: RUN2, config: { ...loadConfig(), minRecalcSeconds: 0 } });
    const r = await run({ now: RUN2 });
    assert.equal(r.users[0].stopped_reason, 'no_eligible_days');
    assert.equal(await countAll(), 0);
  });

  test('a quiet day without evidence is missing data, not zero activity', async () => {
    await readyBaseline(ALICE);
    const r = await run();
    assert.equal(r.ok, true);
    assert.equal(r.metrics_scored, 0);
    assert.ok(r.skipped_reasons.no_evidence > 0);
    assert.equal(await countAll(), 0);
    assert.equal((await episodes()).length, 0);
  });

  test('with liveness evidence the same quiet day is a real zero and is scored', async () => {
    await readyBaseline(ALICE);
    await addLiveness(db, endpoint, ['2026-10-06'], { hours: 8 });
    const r = await run();
    assert.ok(r.metrics_scored > 0);
    assert.ok((await countAll()) > 0);
  });

  test('a day whose telemetry has not fully synced is retried, not scored', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    await db.query("update public.ueba_sync_state set last_error = 'sync failed' where source = $1", [SOURCES[0]]);
    const r = await run();
    assert.equal(r.ok, false);
    assert.equal(r.users[0].retryable, true);
    assert.equal(r.users[0].stopped_reason, 'sync_incomplete');
    assert.equal(await countAll(), 0);
    await db.query('update public.ueba_sync_state set last_error = null');
    const again = await run();
    assert.equal(again.ok, true);
    assert.ok(again.metrics_scored > 0);
  });
});

describe('daily detection: failures are contained and recoverable', () => {
  test('an unreadable user list ends the run safely', async () => {
    const r = await runDailyDetection(makeClient({ onSelect: (t) => (t === 'ueba_user_baselines' ? { error: { message: 'down' } } : undefined) }),
      { now: RUN1, logger: quiet });
    assert.equal(r.ok, false);
    assert.equal(r.started, false);
    assert.equal(r.reason, 'baseline_list_failed');
  });

  test('a database error storing a result is retryable and a rerun completes with no duplicates', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    let fail = true;
    const failing = makeClient({ onUpsert: (t) => (fail && t === 'ueba_anomaly_results' ? { error: { message: 'boom' } } : undefined) });
    const r = await runDailyDetection(failing, { now: RUN1, persistenceConfig: WEEK, logger: quiet });
    assert.equal(r.ok, false);
    assert.equal(r.users_failed, 1);
    assert.equal(r.users[0].retryable, true);
    assert.equal(await countAll(), 0);
    fail = false;
    const ok = await run();
    assert.equal(ok.ok, true);
    const n = await countAll();
    assert.ok(n > 0);
    await run();
    assert.equal(await countAll(), n);
  });

  test('a failure on one day stops the user there, so a later day is never scored past a gap', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    await abnormalDay(ALICE, '2026-10-07', endpoint);
    const failing = makeClient({ onUpsert: (t, row) => (t === 'ueba_anomaly_results' && String(row.occurred_at).startsWith('2026-10-07') ? { error: { message: 'boom' } } : undefined) });
    const r = await runDailyDetection(failing, { now: RUN2, persistenceConfig: WEEK, logger: quiet });
    assert.equal(r.ok, false);
    assert.equal(r.users[0].stopped_at_day, '2026-10-06');
    const days = (await db.query('select distinct occurred_at from public.ueba_anomaly_results')).rows;
    assert.equal(days.length, 0); // Oct 6 failed first, Oct 7 was not attempted
    const ok = await run({ now: RUN2 });
    assert.equal(ok.ok, true);
    assert.equal((await db.query('select distinct occurred_at from public.ueba_anomaly_results')).rows.length, 2);
  });

  test('a stored result whose persistence evaluation failed is repaired by the next run', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    let fail = true;
    const flaky = makeClient({ onRpc: (name, args) => (fail && name === 'ueba_evaluate_persistence' && args.p_activity_type === 'file_access' ? { error: { message: 'boom' } } : undefined) });
    const r = await runDailyDetection(flaky, { now: RUN1, persistenceConfig: WEEK, logger: quiet });
    assert.equal(r.ok, false);
    assert.equal(r.users[0].retryable, true);
    const storedFirst = await countAll();
    assert.ok(storedFirst >= 1); // the result that failed to evaluate is on record
    assert.equal((await episodes()).length, 0); // but its episode is missing
    fail = false;
    const fixed = await run();
    assert.equal(fixed.ok, true);
    assert.ok(fixed.persistence_repaired >= 1);
    assert.equal((await episodes())[0].status, 'TRACKING');
    const total = await countAll();
    assert.ok(total >= storedFirst);
    await run();
    assert.equal(await countAll(), total); // no duplicates from the repair
  });

  test('a failing observation read does not crash the batch; other users still complete', async () => {
    await readyBaseline(ALICE);
    await readyBaseline(BOB, constantHistory);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    await abnormalDay(BOB, '2026-10-06', endpoint);
    const client = makeClient({ onRpc: (name, args) => (name === 'ueba_daily_observation' && args.p_user_id === ALICE ? { error: { message: 'boom' } } : undefined) });
    const r = await runDailyDetection(client, { now: RUN1, persistenceConfig: WEEK, logger: quiet });
    assert.equal(r.users_failed, 1);
    assert.equal(r.users_completed, 1);
    assert.equal(r.users.find((u) => u.status === 'failed').retryable, true);
    assert.equal((await results(ALICE)).length, 0);
    assert.equal((await results(BOB)).length, 1);
  });
});

describe('daily detection: configuration and batching', () => {
  test('with the 24 h default persistence window the run reports that daily anomalies cannot persist', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const r = await runDailyDetection(makeClient(), { now: RUN1, logger: quiet }); // env cleared: defaults
    assert.ok(r.persistence_unreachable_metrics > 0);
    const week = await run();
    assert.equal(week.persistence_unreachable_metrics, 0);
  });

  test('batches page through ready users with a cursor', async () => {
    await readyBaseline(ALICE);
    await readyBaseline(BOB, constantHistory);
    const one = await run({ batchSize: 1 });
    assert.equal(one.users_considered, 1);
    assert.equal(one.more, true);
    const two = await run({ batchSize: 1, afterUserId: one.next_cursor });
    assert.equal(two.users_considered, 1);
    assert.notEqual(two.next_cursor, one.next_cursor);
    const rest = await run({ batchSize: 1, afterUserId: two.next_cursor });
    assert.equal(rest.users_considered, 0);
    assert.equal(rest.more, false);
  });

  test('logs carry codes and counts only, never identities', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const lines = [];
    await run({ logger: (event, fields) => lines.push(JSON.stringify({ event, fields })) });
    assert.ok(lines.length >= 2);
    for (const l of lines) assert.ok(!l.includes('alice') && !l.includes('acme'), l);
  });

  test('processUserDays reports one user directly', async () => {
    await readyBaseline(ALICE);
    await abnormalDay(ALICE, '2026-10-06', endpoint);
    const rep = await processUserDays(makeClient(), ALICE, { now: RUN1, persistenceConfig: WEEK, logger: quiet });
    assert.equal(rep.status, 'completed');
    assert.equal(rep.days_scored, 1);
  });
});