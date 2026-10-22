// Round 3: persistent anomaly detection, run against the REAL schema (PGlite
// with every migration applied) through the real engine. The clock is always
// injected; nothing here waits.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const {
  analyzeBehavior,
  detectAnomaly,
  processAnomaly,
  evaluatePersistence,
  evaluateOpenPersistence,
  getPersistenceState,
  listActivePersistentAnomalies,
  getAnomalyActivity,
  toPersistenceRecord,
  PERSISTENCE_RECORD_FIELDS,
  TRANSITION,
} = require('../src/lib/ueba');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { resultWithScore, unclassifiedResult } = require('./helpers/uebaAnomalyFixtures');
const { makeObservation, makeBaseline } = require('./helpers/uebaFixtures');

const T0 = Date.parse('2026-10-13T00:00:00.000Z');
const at = (min) => new Date(T0 + min * 60000).toISOString();
const clock = (min) => () => new Date(T0 + min * 60000);

const ANOM = 4; // default z thresholds 2 / 3
const SUSP = 2.5;
const NORM = 0.5;

// A real Round 2 result for an observation made at minute `min`.
function result(score, min, { user = 'user-a', activity = 'clipboard_activity' } = {}) {
  return detectAnomaly(
    resultWithScore(score, { user_id: user, activity_type: activity, observed_at: at(min) }),
    { now: clock(min) },
  );
}

let db;
let sb;

// Delivers a result at `deliveredMin` (default: when it happened).
function feed(score, min, opts = {}) {
  const { deliveredMin = min, config, client = sb, ...who } = opts;
  return processAnomaly(client, result(score, min, who), { now: clock(deliveredMin), config });
}

const q = async (sql, params = []) => (await db.query(sql, params)).rows;

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});
beforeEach(async () => {
  await db.exec('truncate public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade');
  sb = supabaseOverDb(db);
});

describe('basic persistence', () => {
  test('one anomaly stays below the threshold: TRACKING, not persistent', async () => {
    const out = await feed(ANOM, 0);
    assert.equal(out.processed, true);
    assert.equal(out.transition, TRANSITION.CREATED);
    assert.equal(out.persistence.status, 'TRACKING');
    assert.equal(out.persistence.is_active, true);
    assert.equal(out.persistence.is_persistent, false);
    assert.equal(out.persistence.qualifying_anomaly_count, 1);
    assert.equal(out.persistence.persistence_threshold, 3);
  });

  test('repeated anomalies reach the threshold', async () => {
    const a = await feed(ANOM, 0);
    const b = await feed(ANOM, 10);
    const c = await feed(ANOM, 20);
    assert.equal(b.persistence.status, 'TRACKING');
    assert.equal(b.persistence.qualifying_anomaly_count, 2);
    assert.equal(c.persistence.status, 'PERSISTENT');
    assert.equal(c.transition, TRANSITION.BECAME_PERSISTENT);
    assert.equal(c.persistence.qualifying_anomaly_count, 3);
    assert.equal(c.persistence.became_persistent_at, at(20));
    assert.equal(c.persistence.first_detected_at, at(0));
    assert.equal(c.persistence.last_detected_at, at(20));
    assert.equal(c.persistence.persistence_id, a.persistence.persistence_id, 'one episode, not three');
  });

  test('anomalies outside the rolling window do not count', async () => {
    const cfg = { rules: { windowSeconds: 3600, minAnomalies: 2 } };
    await feed(ANOM, 0, { config: cfg });
    const second = await feed(ANOM, 90, { config: cfg });
    assert.equal(second.persistence.status, 'TRACKING');
    assert.equal(second.persistence.qualifying_anomaly_count, 1, 'the first one aged out of the window');
    assert.equal(second.persistence.total_anomaly_count, 2, 'but stays part of the episode history');
  });

  test('activity categories are tracked independently', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m, { activity: 'clipboard_activity' });
    await feed(ANOM, 5, { activity: 'file_access' });
    const state = await getPersistenceState(sb, 'user-a');
    const byActivity = Object.fromEntries(state.records.map((r) => [r.activity_type, r]));
    assert.equal(byActivity.clipboard_activity.status, 'PERSISTENT');
    assert.equal(byActivity.file_access.status, 'TRACKING');
    assert.equal(byActivity.file_access.qualifying_anomaly_count, 1);
  });

  test('users are tracked independently', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m, { user: 'user-a' });
    await feed(ANOM, 5, { user: 'user-b' });
    await feed(ANOM, 15, { user: 'user-b' });
    const a = await getPersistenceState(sb, 'user-a');
    const b = await getPersistenceState(sb, 'user-b');
    assert.equal(a.records.length, 1);
    assert.equal(a.records[0].status, 'PERSISTENT');
    assert.equal(b.records.length, 1);
    assert.equal(b.records[0].status, 'TRACKING');
    assert.equal(b.records[0].qualifying_anomaly_count, 2, "user-a's anomalies are not mixed in");
  });

  test('SUSPICIOUS does not count by default, counts when configured, and is split out', async () => {
    await feed(ANOM, 0);
    const ignored = await feed(SUSP, 5);
    assert.equal(ignored.evaluated, false);
    assert.equal(ignored.reason, 'level_not_counted');
    assert.equal(ignored.persistence, null);
    assert.equal((await q('select count(*)::int n from public.ueba_anomaly_results'))[0].n, 2, 'still stored');

    const cfg = { rules: { countedLevels: ['SUSPICIOUS', 'ANOMALOUS'] } };
    await feed(SUSP, 10, { config: cfg });
    const third = await feed(ANOM, 15, { config: cfg });
    // the SUSPICIOUS observation at minute 5 was stored earlier and now qualifies
    assert.equal(third.persistence.status, 'PERSISTENT');
    assert.equal(third.persistence.qualifying_anomaly_count, 4);
    assert.equal(third.persistence.anomalous_count, 2);
    assert.equal(third.persistence.suspicious_count, 2);
  });

  test('per-activity rules override the defaults', async () => {
    const cfg = { activityRules: { file_access: { minAnomalies: 2 } } };
    await feed(ANOM, 0, { activity: 'file_access', config: cfg });
    const two = await feed(ANOM, 10, { activity: 'file_access', config: cfg });
    await feed(ANOM, 0, { activity: 'clipboard_activity', config: cfg });
    const other = await feed(ANOM, 10, { activity: 'clipboard_activity', config: cfg });
    assert.equal(two.persistence.status, 'PERSISTENT');
    assert.equal(other.persistence.status, 'TRACKING');
  });

  test('recurrence across periods: a burst inside one period is not sustained', async () => {
    const cfg = { rules: { periodSeconds: 3600, minDistinctPeriods: 2 } };
    await feed(ANOM, 0, { config: cfg });
    await feed(ANOM, 10, { config: cfg });
    const burst = await feed(ANOM, 20, { config: cfg });
    assert.equal(burst.persistence.qualifying_anomaly_count, 3);
    assert.equal(burst.persistence.distinct_period_count, 1);
    assert.equal(burst.persistence.status, 'TRACKING');
    const spread = await feed(ANOM, 70, { config: cfg });
    assert.equal(spread.persistence.distinct_period_count, 2);
    assert.equal(spread.persistence.status, 'PERSISTENT');
  });
});

describe('time behavior', () => {
  const cfg = { rules: { windowSeconds: 3600, minAnomalies: 2 } };

  test('window boundaries: lower bound exclusive, upper bound inclusive', async () => {
    await feed(ANOM, 0, { config: cfg });
    const exactly = await feed(ANOM, 60, { config: cfg });
    assert.equal(exactly.persistence.qualifying_anomaly_count, 1, 'an anomaly exactly one window old is out');
    assert.equal(exactly.persistence.status, 'TRACKING');

    await db.exec('truncate public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade');
    await feed(ANOM, 0, { config: cfg });
    const inside = await feed(ANOM, 59, { config: cfg });
    assert.equal(inside.persistence.qualifying_anomaly_count, 2);
    assert.equal(inside.persistence.status, 'PERSISTENT');
  });

  test('an event stamped exactly at evaluation time counts (upper bound inclusive)', async () => {
    const out = await feed(ANOM, 30, { config: cfg });
    assert.equal(out.persistence.qualifying_anomaly_count, 1);
  });

  test('a future-stamped result is stored but not counted until its time arrives', async () => {
    const future = processAnomaly(sb, result(ANOM, 120), { now: clock(60), config: cfg });
    const out = await future;
    assert.equal(out.processed, true);
    assert.equal(out.persistence, null, 'nothing to track yet');
    const later = await evaluatePersistence(sb, { userId: 'user-a', activityType: 'clipboard_activity' }, { now: clock(121), config: cfg });
    assert.equal(later.persistence.qualifying_anomaly_count, 1);
  });

  test('a TRACKING episode expires when the window has no qualifying anomaly left, keeping its evidence', async () => {
    const c = { rules: { minAnomalies: 3 } }; // 24 h window
    await feed(ANOM, 0, { config: c });
    await feed(ANOM, 10, { config: c });
    const stillOpen = await evaluatePersistence(sb, { userId: 'user-a', activityType: 'clipboard_activity' }, { now: clock(1000), config: c });
    assert.equal(stillOpen.changed, false);
    assert.equal(stillOpen.persistence.status, 'TRACKING');

    const expired = await evaluatePersistence(sb, { userId: 'user-a', activityType: 'clipboard_activity' }, { now: clock(1451), config: c });
    assert.equal(expired.transition, TRANSITION.EXPIRED);
    assert.equal(expired.persistence.status, 'EXPIRED');
    assert.equal(expired.persistence.is_active, false);
    assert.equal(expired.persistence.close_reason, 'window_elapsed');
    assert.equal(expired.persistence.closed_at, at(1451));
    assert.equal(expired.persistence.qualifying_anomaly_count, 0);
    assert.equal(expired.persistence.total_anomaly_count, 2);
    assert.equal(expired.persistence.first_detected_at, at(0));
    assert.equal(expired.persistence.last_detected_at, at(10));
    assert.equal((await q('select count(*)::int n from public.ueba_persistent_anomaly_members'))[0].n, 2, 'evidence kept');
    assert.deepEqual((await listActivePersistentAnomalies(sb, { includeTracking: true })).records, []);
  });

  test('a PERSISTENT episode also expires when events stop, and is then not active', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    assert.equal((await listActivePersistentAnomalies(sb)).records.length, 1);
    const out = await evaluatePersistence(sb, { userId: 'user-a', activityType: 'clipboard_activity' }, { now: clock(20 + 1441) });
    assert.equal(out.persistence.status, 'EXPIRED');
    assert.equal((await listActivePersistentAnomalies(sb)).records.length, 0);
  });

  test('recovery: enough NORMAL observations close a persistent episode without erasing it', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    const one = await feed(NORM, 30);
    const two = await feed(NORM, 40);
    assert.equal(one.persistence.status, 'PERSISTENT');
    assert.equal(two.persistence.status, 'PERSISTENT', 'two normals are not enough');
    const three = await feed(NORM, 50);
    assert.equal(three.transition, TRANSITION.RECOVERED);
    assert.equal(three.persistence.status, 'RECOVERED');
    assert.equal(three.persistence.close_reason, 'returned_to_normal');
    assert.equal(three.persistence.is_active, false);
    assert.equal(three.persistence.last_detected_at, at(20));
    assert.equal(three.persistence.total_anomaly_count, 3);
    assert.equal((await q('select count(*)::int n from public.ueba_persistent_anomaly_members'))[0].n, 3);
  });

  test('after recovery a new anomaly starts a NEW episode and never reuses old evidence', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    for (const m of [30, 40, 50]) await feed(NORM, m);
    const fresh = await feed(ANOM, 60);
    assert.equal(fresh.transition, TRANSITION.CREATED);
    assert.equal(fresh.persistence.status, 'TRACKING');
    assert.equal(fresh.persistence.qualifying_anomaly_count, 1, 'the recovered episode\'s anomalies are not counted again');
    const all = await getPersistenceState(sb, 'user-a');
    assert.equal(all.records.length, 2);
    assert.deepEqual(all.records.map((r) => r.status).sort(), ['RECOVERED', 'TRACKING']);
  });

  test('a never-persistent episode is not "recovered" by normals; it simply expires later', async () => {
    await feed(ANOM, 0);
    for (const m of [10, 20, 30, 40, 50]) await feed(NORM, m);
    const state = await getPersistenceState(sb, 'user-a');
    assert.equal(state.records[0].status, 'TRACKING');
    const expired = await evaluatePersistence(sb, { userId: 'user-a', activityType: 'clipboard_activity' }, { now: clock(2000) });
    assert.equal(expired.persistence.status, 'EXPIRED');
  });

  test('anomalies with normals in between still add up inside the window', async () => {
    await feed(ANOM, 0);
    await feed(NORM, 10);
    await feed(NORM, 20);
    await feed(ANOM, 30);
    await feed(NORM, 40);
    const third = await feed(ANOM, 50);
    assert.equal(third.persistence.status, 'PERSISTENT');
  });

  test('insufficient-data, zero-variance and invalid results neither count nor recover', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    for (const [i, status] of ['INSUFFICIENT_DATA', 'ZERO_VARIANCE', 'INVALID_INPUT', 'INSUFFICIENT_DATA'].entries()) {
      const stat = unclassifiedResult(status, { user_id: 'user-a', activity_type: 'clipboard_activity', observed_at: at(30 + i) });
      const out = await processAnomaly(sb, detectAnomaly(stat, { now: clock(30 + i) }), { now: clock(30 + i) });
      assert.equal(out.processed, true);
      assert.equal(out.evaluated, false);
      assert.equal(out.reason, 'unclassified_level');
    }
    const state = await getPersistenceState(sb, 'user-a');
    assert.equal(state.records[0].status, 'PERSISTENT');
    assert.equal(state.records[0].qualifying_anomaly_count, 3);
  });

  test('insufficient data alone never creates an episode', async () => {
    const stat = unclassifiedResult('INSUFFICIENT_DATA', { observed_at: at(5) });
    const out = await processAnomaly(sb, detectAnomaly(stat, { now: clock(5) }), { now: clock(5) });
    assert.equal(out.persistence, null);
    assert.equal((await getPersistenceState(sb, 'user-a')).records.length, 0);
  });

  test('delayed event inside the window still counts and can complete the threshold', async () => {
    await feed(ANOM, 10);
    await feed(ANOM, 20);
    const late = await feed(ANOM, 5, { deliveredMin: 40 });
    assert.equal(late.persistence.status, 'PERSISTENT');
    assert.equal(late.persistence.qualifying_anomaly_count, 3);
    assert.equal(late.persistence.first_detected_at, at(5), 'a delayed event can only widen the episode');
    assert.equal(late.persistence.last_detected_at, at(20), 'and never moves the last detection backwards');
  });

  test('a delayed event already outside the window is stored but starts nothing', async () => {
    const cfg = { rules: { windowSeconds: 3600 } };
    const out = await feed(ANOM, 0, { deliveredMin: 120, config: cfg });
    assert.equal(out.processed, true);
    assert.equal(out.stored, true);
    assert.equal(out.persistence, null);
    assert.equal((await q('select count(*)::int n from public.ueba_anomaly_results'))[0].n, 1);
  });

  test('out-of-order delivery gives the same episode as in-order delivery', async () => {
    for (const m of [10, 20, 30]) await feed(ANOM, m, { user: 'in-order' });
    let last;
    // delivery order is shuffled, but the clock only moves forward: everything arrives at minute 30
    for (const m of [30, 10, 20]) last = await feed(ANOM, m, { user: 'shuffled', deliveredMin: 30 });
    const ordered = (await getPersistenceState(sb, 'in-order')).records[0];
    const shuffled = (await getPersistenceState(sb, 'shuffled')).records[0];
    const pick = (r) => [r.status, r.qualifying_anomaly_count, r.total_anomaly_count, r.first_detected_at, r.last_detected_at, r.latest_anomaly_level];
    assert.deepEqual(pick(shuffled), pick(ordered));
    assert.equal(last.persistence.status, 'PERSISTENT');
  });

  test('a late anomaly older than a closed episode does not start a new one', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    for (const m of [30, 40, 50]) await feed(NORM, m);
    const late = await feed(ANOM, 15, { deliveredMin: 60 });
    assert.equal(late.processed, true);
    assert.equal(late.persistence, null);
    assert.equal((await getPersistenceState(sb, 'user-a')).records.length, 1);
  });
});

describe('reliability', () => {
  test('the same anomaly processed many times counts once', async () => {
    const r = result(ANOM, 0);
    let last;
    for (let i = 0; i < 5; i += 1) last = await processAnomaly(sb, r, { now: clock(0) });
    assert.equal(last.persistence.qualifying_anomaly_count, 1);
    assert.equal(last.persistence.total_anomaly_count, 1);
    assert.equal(last.changed, false, 'a re-delivery changes nothing');
    assert.equal((await q('select count(*)::int n from public.ueba_anomaly_results'))[0].n, 1);
    assert.equal((await q('select count(*)::int n from public.ueba_persistent_anomaly_members'))[0].n, 1);
  });

  test('duplicates of a counted anomaly never push an episode over the threshold', async () => {
    const first = result(ANOM, 0);
    const second = result(ANOM, 10);
    for (let i = 0; i < 4; i += 1) {
      await processAnomaly(sb, first, { now: clock(10) });
      await processAnomaly(sb, second, { now: clock(10) });
    }
    const state = (await getPersistenceState(sb, 'user-a')).records[0];
    assert.equal(state.qualifying_anomaly_count, 2);
    assert.equal(state.status, 'TRACKING');
  });

  test('the same observation re-sent with another classification keeps the first one', async () => {
    await feed(ANOM, 0);
    const second = await feed(NORM, 0);
    assert.equal(second.processed, true);
    const rows = await q("select anomaly_level from public.ueba_anomaly_results where user_id = 'user-a'");
    assert.deepEqual(rows.map((r) => r.anomaly_level), ['ANOMALOUS']);
    assert.equal(second.persistence.qualifying_anomaly_count, 1);
  });

  test('an evaluation that changes nothing writes nothing', async () => {
    await feed(ANOM, 0);
    const before = (await getPersistenceState(sb, 'user-a')).records[0];
    const key = { userId: 'user-a', activityType: 'clipboard_activity' };
    const again = await evaluatePersistence(sb, key, { now: clock(30) });
    assert.equal(again.changed, false);
    assert.equal(again.transition, null);
    const after = (await getPersistenceState(sb, 'user-a')).records[0];
    assert.equal(after.updated_at, before.updated_at);
    assert.equal(after.observation_window_end, before.observation_window_end);
  });

  test('a process restart loses nothing: a new client continues the same episode', async () => {
    await feed(ANOM, 0);
    await feed(ANOM, 10);
    const restarted = supabaseOverDb(db); // no state survives in the process
    const third = await feed(ANOM, 20, { client: restarted });
    assert.equal(third.persistence.status, 'PERSISTENT');
    assert.equal(third.persistence.qualifying_anomaly_count, 3);
  });

  test('evaluation fails after the result was stored: reported, then repaired by retry', async () => {
    await feed(ANOM, 0);
    await feed(ANOM, 10);
    const failing = supabaseOverDb(db, { onRpc: () => ({ error: { message: 'connection reset' } }) });
    const out = await feed(ANOM, 20, { client: failing });
    assert.equal(out.processed, false);
    assert.equal(out.stored, true);
    assert.equal(out.stage, 'evaluate');
    assert.equal(out.reason, 'db_error');
    assert.equal((await getPersistenceState(sb, 'user-a')).records[0].status, 'TRACKING', 'episode is stale, nothing is corrupt');

    const retry = await feed(ANOM, 20);
    assert.equal(retry.persistence.status, 'PERSISTENT');
    assert.equal(retry.persistence.qualifying_anomaly_count, 3);
  });

  test('the next scheduled evaluation also repairs a stale episode, without a retry', async () => {
    await feed(ANOM, 0);
    await feed(ANOM, 10);
    const failing = supabaseOverDb(db, { onRpc: () => ({ error: { message: 'timeout' } }) });
    await feed(ANOM, 20, { client: failing });
    const sweep = await evaluateOpenPersistence(sb, { now: clock(21) });
    assert.equal(sweep.evaluated, 1);
    assert.equal(sweep.transitions.became_persistent, 1);
    assert.equal((await getPersistenceState(sb, 'user-a')).records[0].status, 'PERSISTENT');
  });

  test('storing fails: nothing is evaluated and the reason says where', async () => {
    const failing = supabaseOverDb(db, { onUpsert: () => ({ error: { message: 'disk full' } }) });
    const out = await feed(ANOM, 0, { client: failing });
    assert.equal(out.processed, false);
    assert.equal(out.stored, false);
    assert.equal(out.stage, 'store');
    assert.equal(failing.stats.rpcCalls, 0);
  });

  test('concurrent deliveries for one user and activity produce exactly one open episode', async () => {
    const results = [0, 5, 10, 15, 20, 25].map((m) => result(ANOM, m));
    await Promise.all(results.map((r) => processAnomaly(sb, r, { now: clock(30) })));
    const open = await q("select count(*)::int n from public.ueba_persistent_anomalies where status in ('TRACKING','PERSISTENT')");
    assert.equal(open[0].n, 1);
    const state = (await getPersistenceState(sb, 'user-a')).records[0];
    assert.equal(state.qualifying_anomaly_count, 6);
    assert.equal(state.status, 'PERSISTENT');
  });

  test('the database itself refuses a second open episode and a double-claimed anomaly', async () => {
    await feed(ANOM, 0);
    await assert.rejects(
      db.query(`insert into public.ueba_persistent_anomalies
        (user_id, activity_type, status, first_detected_at, last_detected_at, observation_window_start, observation_window_end,
         window_seconds, persistence_threshold, qualifying_anomaly_count, anomalous_count, suspicious_count, distinct_period_count,
         total_anomaly_count, latest_anomaly_level)
        values ('user-a','clipboard_activity','TRACKING', now(), now(), now() - interval '1 hour', now(), 3600, 3, 1, 1, 0, 1, 1, 'ANOMALOUS')`),
      /ueba_persistent_anomalies_one_open_key/,
    );
    const member = (await q('select persistence_id, anomaly_result_id from public.ueba_persistent_anomaly_members'))[0];
    await db.exec('truncate public.ueba_persistent_anomaly_members');
    await db.query('insert into public.ueba_persistent_anomaly_members (persistence_id, anomaly_result_id) values ($1, $2)', [member.persistence_id, member.anomaly_result_id]);
    await assert.rejects(
      db.query(
        `insert into public.ueba_persistent_anomalies
          (user_id, activity_type, status, first_detected_at, last_detected_at, observation_window_start, observation_window_end,
           window_seconds, persistence_threshold, qualifying_anomaly_count, anomalous_count, suspicious_count, distinct_period_count,
           total_anomaly_count, latest_anomaly_level, closed_at, close_reason)
          values ('user-z','x','EXPIRED', now(), now(), now() - interval '1 hour', now(), 3600, 3, 0, 0, 0, 0, 1, 'ANOMALOUS', now(), 'window_elapsed')`,
      ).then(async () => {
        const other = (await q("select id from public.ueba_persistent_anomalies where user_id = 'user-z'"))[0].id;
        await db.query('insert into public.ueba_persistent_anomaly_members (persistence_id, anomaly_result_id) values ($1, $2)', [other, member.anomaly_result_id]);
      }),
      /ueba_persistent_anomaly_members_result_key/,
    );
  });
});

describe('data quality', () => {
  const stored = async () => (await q('select count(*)::int n from public.ueba_anomaly_results'))[0].n;

  test('missing user id', async () => {
    const r = { ...result(ANOM, 0), user_id: null };
    const out = await processAnomaly(sb, r, { now: clock(0) });
    assert.equal(out.processed, false);
    assert.equal(out.reason, 'no_identity');
    assert.equal(await stored(), 0);
  });

  test('missing activity type', async () => {
    const out = await processAnomaly(sb, { ...result(ANOM, 0), activity_type: '' }, { now: clock(0) });
    assert.equal(out.reason, 'no_identity');
  });

  test('missing timestamp', async () => {
    const out = await processAnomaly(sb, { ...result(ANOM, 0), observed_at: null, observation_window: null }, { now: clock(0) });
    assert.equal(out.processed, false);
    assert.equal(out.reason, 'no_event_time');
    assert.equal(await stored(), 0);
  });

  test('invalid anomaly status', async () => {
    for (const bad of ['WEIRD', '', null, undefined, 3, 'anomalous']) {
      const out = await processAnomaly(sb, { ...result(ANOM, 0), anomaly_level: bad }, { now: clock(0) });
      assert.equal(out.processed, false);
      assert.equal(out.reason, 'invalid_anomaly_status');
    }
    assert.equal(await stored(), 0);
  });

  test('not an object', async () => {
    for (const bad of [null, undefined, 'x', 7, []]) {
      const out = await processAnomaly(sb, bad, { now: clock(0) });
      assert.equal(out.processed, false);
      assert.equal(out.reason, 'not_an_anomaly_result');
    }
  });

  test('bad options are programmer errors and throw', async () => {
    await assert.rejects(() => processAnomaly(sb, result(ANOM, 0), { now: 'noon' }), TypeError);
    await assert.rejects(() => processAnomaly(sb, result(ANOM, 0), { config: { rules: { minAnomalies: 1 } } }), TypeError);
    await assert.rejects(() => processAnomaly(sb, result(ANOM, 0), null), TypeError);
    await assert.rejects(() => evaluatePersistence(sb, { userId: '', activityType: 'x' }), TypeError);
    assert.equal(await stored(), 0);
  });

  test('the database function refuses invalid parameters too', async () => {
    const call = (over = {}) => sb.rpc('ueba_evaluate_persistence', {
      p_user_id: 'u', p_activity_type: 'a', p_now: at(0), p_window_seconds: 3600, p_min_anomalies: 3,
      p_counted_levels: ['ANOMALOUS'], p_recovery_normals: 3, p_period_seconds: 3600, p_min_distinct_periods: 1,
      ...over,
    });
    assert.equal((await call()).error, null);
    for (const over of [
      { p_min_anomalies: 1 },
      { p_window_seconds: 0 },
      { p_counted_levels: ['NORMAL'] },
      { p_counted_levels: [] },
      { p_recovery_normals: 0 },
      { p_period_seconds: 0 },
      { p_min_distinct_periods: 0 },
      { p_user_id: '' },
    ]) {
      assert.ok((await call(over)).error, `should refuse ${JSON.stringify(over)}`);
    }
  });
});

describe('integration with Round 2 and the next round', () => {
  test('consumes real Round 1 -> Round 2 output end to end', async () => {
    const run = (value, min) => {
      const stat = analyzeBehavior(
        makeObservation({ observed_value: value, observed_at: at(min) }),
        makeBaseline(),
        { now: clock(min) },
      );
      return processAnomaly(sb, detectAnomaly(stat, { now: clock(min) }), { now: clock(min) });
    };
    await run(35, 0); // z = 3 -> ANOMALOUS
    await run(40, 10); // z = 4
    const third = await run(50, 20); // z = 6
    assert.equal(third.persistence.status, 'PERSISTENT');
    const normal = await run(20, 30); // z = 0
    assert.equal(normal.persistence.status, 'PERSISTENT');
  });

  test('the record has exactly the documented fields, is frozen, and uses UTC ISO times', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    const rec = (await getPersistenceState(sb, 'user-a')).records[0];
    assert.deepEqual(Object.keys(rec).sort(), [...PERSISTENCE_RECORD_FIELDS].sort());
    assert.ok(Object.isFrozen(rec));
    for (const f of ['first_detected_at', 'last_detected_at', 'became_persistent_at', 'observation_window_start', 'observation_window_end', 'created_at', 'updated_at']) {
      assert.match(rec[f], /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/, f);
    }
    assert.equal(rec.closed_at, null);
    assert.equal(rec.close_reason, null);
    assert.equal(rec.observation_window_end, at(20));
    assert.equal(rec.observation_window_start, at(20 - 1440));
    assert.equal(typeof rec.persistence_id, 'string');
    assert.equal(typeof rec.latest_anomaly_result_id, 'string');
  });

  test('a risk-scoring consumer can read active persistent anomalies and what they point at', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m);
    await feed(ANOM, 5, { user: 'user-b' }); // tracking only
    const active = await listActivePersistentAnomalies(sb);
    assert.deepEqual(active.records.map((r) => r.user_id), ['user-a']);

    // the shape a scorer needs: who, what, how bad, how long, evidence
    const rec = active.records[0];
    const evidence = await q(
      'select r.anomaly_level, r.occurred_at from public.ueba_persistent_anomaly_members m join public.ueba_anomaly_results r on r.id = m.anomaly_result_id where m.persistence_id = $1 order by r.occurred_at',
      [rec.persistence_id],
    );
    assert.equal(evidence.length, rec.total_anomaly_count);
    const durationMinutes = (Date.parse(rec.last_detected_at) - Date.parse(rec.first_detected_at)) / 60000;
    assert.equal(durationMinutes, 20);
    assert.equal(rec.latest_anomaly_level, 'ANOMALOUS');
    assert.equal(rec.latest_anomaly_result_id, (await q("select id from public.ueba_anomaly_results where user_id = 'user-a' order by occurred_at desc limit 1"))[0].id);

    const withTracking = await listActivePersistentAnomalies(sb, { includeTracking: true });
    assert.equal(withTracking.records.length, 2);
  });

  test('toPersistenceRecord tolerates junk', () => {
    assert.equal(toPersistenceRecord(null), null);
    assert.equal(toPersistenceRecord('x'), null);
  });
});

describe('reads and window counts', () => {
  test('getPersistenceState filters by activity and status and is bounded', async () => {
    for (const m of [0, 10, 20]) await feed(ANOM, m, { activity: 'file_access' });
    await feed(ANOM, 5, { activity: 'clipboard_activity' });
    assert.equal((await getPersistenceState(sb, 'user-a', { activityType: 'file_access' })).records.length, 1);
    assert.equal((await getPersistenceState(sb, 'user-a', { statuses: ['TRACKING'] })).records[0].activity_type, 'clipboard_activity');
    assert.equal((await getPersistenceState(sb, 'nobody')).records.length, 0);
    await assert.rejects(() => getPersistenceState(sb, 'user-a', { limit: 0 }), TypeError);
    await assert.rejects(() => getPersistenceState(sb, 'user-a', { limit: 1001 }), TypeError);
    await assert.rejects(() => getPersistenceState(sb, 'user-a', { statuses: ['BOGUS'] }), TypeError);
    await assert.rejects(() => getPersistenceState(sb, ''), TypeError);
  });

  test('a read error is returned, not thrown', async () => {
    const broken = supabaseOverDb(db, { onSelect: () => ({ error: { message: 'down' } }) });
    const out = await getPersistenceState(broken, 'user-a');
    assert.deepEqual(out.records, []);
    assert.equal(out.error, 'down');
  });

  test('getAnomalyActivity counts independent observations in the window', async () => {
    await feed(ANOM, 0);
    await feed(ANOM, 20);
    await feed(ANOM, 20); // duplicate delivery
    await feed(SUSP, 30);
    await feed(NORM, 35);
    await feed(ANOM, 50, { user: 'user-b' });
    const hour = await getAnomalyActivity(sb, { userId: 'user-a', windowSeconds: 3600, now: clock(60) });
    assert.equal(hour.count, 1, 'minute 0 is exactly one hour old and is out; duplicates are one observation');
    assert.equal(hour.most_recent_at, at(20));
    assert.equal(hour.window_end, at(60));
    const day = await getAnomalyActivity(sb, { userId: 'user-a', windowSeconds: 86400, now: clock(60) });
    assert.equal(day.count, 2);
    const both = await getAnomalyActivity(sb, { userId: 'user-a', windowSeconds: 86400, levels: ['SUSPICIOUS', 'ANOMALOUS'], now: clock(60) });
    assert.equal(both.count, 3);
    assert.equal(both.most_recent_at, at(30));
    const none = await getAnomalyActivity(sb, { userId: 'user-a', windowSeconds: 60, now: clock(600) });
    assert.equal(none.count, 0);
    assert.equal(none.most_recent_at, null);
    await assert.rejects(() => getAnomalyActivity(sb, { userId: 'user-a', windowSeconds: 0 }), TypeError);
    await assert.rejects(() => getAnomalyActivity(sb, { userId: 'user-a', windowSeconds: 60, levels: ['NORMAL'] }), TypeError);
  });

  test('the sweep is bounded and reports what it did', async () => {
    for (let i = 0; i < 5; i += 1) await feed(ANOM, i, { user: `user-${i}` });
    const sweep = await evaluateOpenPersistence(sb, { limit: 3, now: clock(10) });
    assert.equal(sweep.listed, 3);
    assert.equal(sweep.evaluated, 3);
    assert.equal(sweep.changed, 0);
    await assert.rejects(() => evaluateOpenPersistence(sb, { limit: 0 }), TypeError);
    await assert.rejects(() => evaluateOpenPersistence(sb, { limit: 5000 }), TypeError);
  });

  test('the sweep expires stale episodes and leaves fresh ones, one failure does not stop the rest', async () => {
    await feed(ANOM, 0, { user: 'stale' });
    await feed(ANOM, 1700, { user: 'fresh' });
    await feed(ANOM, 0, { user: 'broken' });
    const flaky = supabaseOverDb(db, { onRpc: (name, args) => (args.p_user_id === 'broken' ? { error: { message: 'boom' } } : undefined) });
    const sweep = await evaluateOpenPersistence(flaky, { now: clock(1800) });
    assert.equal(sweep.listed, 3);
    assert.equal(sweep.failed, 1);
    assert.equal(sweep.evaluated, 2);
    assert.equal(sweep.transitions.expired, 1);
    assert.equal((await getPersistenceState(sb, 'stale')).records[0].status, 'EXPIRED');
    assert.equal((await getPersistenceState(sb, 'fresh')).records[0].status, 'TRACKING');
    assert.equal((await getPersistenceState(sb, 'broken')).records[0].status, 'TRACKING');
  });

  test('a listing failure in the sweep is reported', async () => {
    const broken = supabaseOverDb(db, { onSelect: () => ({ error: { message: 'down' } }) });
    const sweep = await evaluateOpenPersistence(broken, { now: clock(10) });
    assert.equal(sweep.error, 'down');
    assert.equal(sweep.evaluated, 0);
  });
});
