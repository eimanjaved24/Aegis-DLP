// UEBA user risk score -- evidence reads, storage and scoreUser() against a
// PGlite database with every real migration applied. Episodes are produced by
// the real persistence function (ueba_evaluate_persistence), not hand-written,
// so the "persistent as of" rule is tested against what the pipeline stores.
// Synthetic users and values only.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const {
  scoreUser,
  computeUserRisk,
  loadRiskInputs,
  resolveLatestAsOf,
  storeRiskSnapshot,
  getRiskState,
  listRiskHistory,
  listRiskLeaderboard,
  resolveRiskConfig,
  configHash,
} = require('../src/lib/ueba/risk');
const { evaluatePersistence, evaluateOpenPersistence, resolvePersistenceConfig } = require('../src/lib/ueba');

const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';
const CONFIG = resolveRiskConfig();
// Daily detection: 3 ANOMALOUS days in a 7-day window, in 2+ distinct days.
const PERSISTENCE = resolvePersistenceConfig({
  rules: { windowSeconds: 7 * 86400, minAnomalies: 3, periodSeconds: 86400, minDistinctPeriods: 2 },
});

let db;
let client;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;
const dayEnd = (d) => `2026-10-${String(d).padStart(2, '0')}T00:00:00.000Z`; // end of the local day before
const at = (iso, hours = 0) => () => new Date(Date.parse(iso) + hours * 3600000);

before(async () => {
  ({ db } = await createMigratedDb());
  client = supabaseOverDb(db);
});
after(async () => {
  await db.close();
});
beforeEach(async () => {
  await db.exec(`truncate public.ueba_user_risk_state, public.ueba_user_risk_scores,
    public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade`);
});

// One stored observation, as the daily pipeline writes it.
async function observe(user, activity, occurredAt, level, abs = level === 'ANOMALOUS' ? 3.6 : level === 'SUSPICIOUS' ? 2.4 : 0.4) {
  const classified = ['NORMAL', 'SUSPICIOUS', 'ANOMALOUS'].includes(level);
  return (await q(
    `insert into public.ueba_anomaly_results
       (user_id, activity_type, occurred_at, anomaly_level, primary_score, absolute_score, method,
        threshold_suspicious, threshold_anomalous, threshold_source, sample_count, reason, calculated_at)
     values ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9, 30, $10, $3) returning id`,
    [user, activity, occurredAt, level, classified ? abs : null, classified ? 'zscore' : null,
      classified ? 2 : null, classified ? 3 : null, classified ? 'default' : null, classified ? null : 'no_baseline'],
  ))[0].id;
}

// Stores an ANOMALOUS day and runs the real persistence evaluation 2 h after it.
async function anomalousDay(user, activity, d) {
  await observe(user, activity, dayEnd(d), 'ANOMALOUS');
  const r = await evaluatePersistence(client, { userId: user, activityType: activity }, { config: PERSISTENCE, now: at(dayEnd(d), 2) });
  assert.equal(r.evaluated, true);
  return r;
}

async function count(table) {
  return (await q(`select count(*)::int n from public.${table}`))[0].n;
}

describe('scoreUser: no evidence, no record', () => {
  test('a user never observed is not scored and nothing is written', async () => {
    const r = await scoreUser(client, ALICE, { now: at(dayEnd(10)) });
    assert.deepEqual(r, { ok: true, scored: false, reason: 'no_evidence' });
    assert.equal(await count('ueba_user_risk_scores'), 0);
    assert.equal(await count('ueba_user_risk_state'), 0);
  });

  test('only unclassified observations: stored as insufficient_data with no score', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'INSUFFICIENT_DATA');
    const r = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.ok, true);
    assert.equal(r.snapshot.status, 'insufficient_data');
    assert.equal(r.snapshot.score, null);
    assert.equal(r.current.status, 'insufficient_data');
    assert.equal(r.current.level_since, null);
  });

  test('observed and normal: a real 0', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'NORMAL');
    const r = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.snapshot.status, 'scored');
    assert.equal(r.snapshot.score, 0);
    assert.equal(r.snapshot.risk_level, 'low');
  });
});

describe('scoreUser: end to end with the real persistence function', () => {
  test('three anomalous days become a persistent episode and a high score', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    const ep = (await q('select status, became_persistent_at from public.ueba_persistent_anomalies'))[0];
    assert.equal(ep.status, 'PERSISTENT');

    const r = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.ok, true);
    assert.equal(Date.parse(r.snapshot.as_of), Date.parse(dayEnd(5)), 'as_of is the latest scored day end');
    assert.equal(r.snapshot.persistent_episode_count, 1);
    assert.equal(r.snapshot.flagged_count, 3);
    // magnitude 3.6/3 = 1.2, full confidence, ages 0/1/2 days (3.27, over the
    // family cap of 3), + persistence 1.5
    const raw = Math.min(1.2 * (1 + 0.5 ** (1 / 7) + 0.5 ** (2 / 7)), 3) + 1.5;
    assert.equal(r.snapshot.components.families[0].capped, true);
    assert.ok(Math.abs(r.snapshot.raw_score - raw) < 1e-9);
    assert.equal(r.snapshot.score, Math.round(100 * (1 - Math.exp(-raw / 5))));
    assert.equal(r.snapshot.risk_level, 'high');
    assert.equal(r.snapshot.config_hash, configHash(CONFIG));
    assert.equal(r.snapshot.scoring_version, 1);
    assert.equal(r.snapshot.revision, 1);
    assert.equal(r.previous, null);
    assert.equal(r.current.risk_level, 'high');
    assert.equal(Date.parse(r.current.level_since), Date.parse(dayEnd(5)));
    // the explanation names the stored anomaly rows
    const ids = new Set((await q("select id from public.ueba_anomaly_results where anomaly_level = 'ANOMALOUS'")).map((x) => x.id));
    assert.ok(r.snapshot.components.top_contributors.every((t) => ids.has(t.anomaly_result_id)));
  });

  test('the episode only counts from the day whose evidence made it persistent', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    const atDay4 = await scoreUser(client, ALICE, { asOf: dayEnd(4), now: at(dayEnd(5), 3) });
    assert.equal(atDay4.snapshot.persistent_episode_count, 0, 'not yet persistent on day 4');
    const atDay5 = await scoreUser(client, ALICE, { asOf: dayEnd(5), now: at(dayEnd(5), 3) });
    assert.equal(atDay5.snapshot.persistent_episode_count, 1);
  });

  test('recovery: a closed episode stops counting once the instant passes its closure', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    for (const d of [6, 7, 8]) await observe(ALICE, 'file_access', dayEnd(d), 'NORMAL'); // eslint-disable-line no-await-in-loop
    const closed = await evaluatePersistence(client, { userId: ALICE, activityType: 'file_access' }, { config: PERSISTENCE, now: at(dayEnd(8), 2) });
    assert.equal(closed.transition, 'recovered');
    // closed at day 8 + 2 h (an evaluation time): still counted at day 8's end, not at day 9's
    const day8 = await scoreUser(client, ALICE, { asOf: dayEnd(8), now: at(dayEnd(9), 3) });
    assert.equal(day8.snapshot.persistent_episode_count, 1);
    await observe(ALICE, 'file_access', dayEnd(9), 'NORMAL');
    const day9 = await scoreUser(client, ALICE, { now: at(dayEnd(9), 3) });
    assert.equal(day9.snapshot.persistent_episode_count, 0);
    assert.ok(day9.snapshot.score < day8.snapshot.score);
  });
});

describe('storage: idempotent, never inflated, never backwards', () => {
  test('rerunning over the same evidence writes nothing', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    const first = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    const stateBefore = (await q('select * from public.ueba_user_risk_state'))[0];
    for (let i = 0; i < 3; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      const again = await scoreUser(client, ALICE, { now: at(dayEnd(5), 4 + i) });
      assert.equal(again.snapshotChanged, false);
      assert.equal(again.stateChanged, false);
      assert.equal(again.snapshot.score, first.snapshot.score);
      assert.equal(again.snapshot.revision, 1);
    }
    assert.equal(await count('ueba_user_risk_scores'), 1);
    assert.deepEqual((await q('select * from public.ueba_user_risk_state'))[0], stateBefore, 'state untouched');
  });

  test('concurrent scoring of one user produces one snapshot', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    const results = await Promise.all([1, 2, 3, 4, 5].map((h) => scoreUser(client, ALICE, { now: at(dayEnd(5), h) })));
    assert.ok(results.every((r) => r.ok));
    assert.equal(results.filter((r) => r.snapshotChanged).length, 1);
    assert.equal(await count('ueba_user_risk_scores'), 1);
    assert.equal(await count('ueba_user_risk_state'), 1);
  });

  test('late evidence for the same instant re-derives the row (revision 2), previous state unchanged', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    const first = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    await observe(ALICE, 'clipboard_activity', dayEnd(5), 'ANOMALOUS'); // arrives later, same day
    const second = await scoreUser(client, ALICE, { now: at(dayEnd(5), 6) });
    assert.equal(second.snapshotChanged, true);
    assert.equal(second.snapshot.id, first.snapshot.id);
    assert.equal(second.snapshot.revision, 2);
    assert.ok(second.snapshot.score > first.snapshot.score);
    assert.equal(await count('ueba_user_risk_scores'), 1);
    assert.equal(second.current.score, second.snapshot.score);
    assert.equal(second.current.previous_score, null, 'same instant: no previous state');
  });

  test('a new day moves the state forward and records the previous one; an older instant never moves it back', async () => {
    await observe(ALICE, 'file_access', dayEnd(4), 'NORMAL');
    const d4 = await scoreUser(client, ALICE, { now: at(dayEnd(4), 3) });
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    await observe(ALICE, 'clipboard_activity', dayEnd(5), 'ANOMALOUS');
    const d5 = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(d5.stateChanged, true);
    assert.equal(d5.current.previous_score, d4.snapshot.score);
    assert.equal(d5.current.previous_level, 'low');
    assert.equal(Date.parse(d5.current.previous_as_of), Date.parse(dayEnd(4)));
    assert.equal(d5.current.risk_level, 'medium');
    assert.equal(Date.parse(d5.current.level_since), Date.parse(dayEnd(5)));

    // back-fill an older instant: history grows, state stays on day 5
    const old = await scoreUser(client, ALICE, { asOf: dayEnd(3), now: at(dayEnd(5), 5) });
    assert.equal(old.snapshotChanged, true);
    assert.equal(old.stateChanged, false);
    const state = (await getRiskState(client, ALICE)).state;
    assert.equal(Date.parse(state.as_of), Date.parse(dayEnd(5)));
    assert.equal(state.latest_score_id, d5.snapshot.id);
    assert.equal(await count('ueba_user_risk_scores'), 3);
  });

  test('level_since is kept while the level does not change', async () => {
    await observe(ALICE, 'file_access', dayEnd(4), 'NORMAL');
    await scoreUser(client, ALICE, { now: at(dayEnd(4), 3) });
    await observe(ALICE, 'file_access', dayEnd(5), 'NORMAL');
    const d5 = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(d5.current.risk_level, 'low');
    assert.equal(Date.parse(d5.current.level_since), Date.parse(dayEnd(4)));
  });

  test('a configuration change is a new snapshot for the same instant, and the state follows it', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    const a = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    const strict = resolveRiskConfig({ levels: { medium: 10, high: 15, critical: 20 } });
    const b = await scoreUser(client, ALICE, { now: at(dayEnd(5), 4), config: strict });
    assert.notEqual(b.snapshot.id, a.snapshot.id);
    assert.equal(b.snapshot.config_hash, configHash(strict));
    assert.equal(b.current.latest_score_id, b.snapshot.id);
    assert.equal(b.current.risk_level, 'critical');
    assert.equal(await count('ueba_user_risk_scores'), 2);
  });

  test('users are independent', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    await observe(BOB, 'file_access', dayEnd(5), 'NORMAL');
    const a = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    const b = await scoreUser(client, BOB, { now: at(dayEnd(5), 3) });
    assert.ok(a.snapshot.score > 0);
    assert.equal(b.snapshot.score, 0);
    assert.equal(b.snapshot.flagged_count, 0, "bob's score never sees alice's evidence");
  });
});

describe('evidence reads', () => {
  test('the window is (as_of - windowDays, as_of]; rows are capped and the cap is reported', async () => {
    await observe(ALICE, 'file_access', dayEnd(1), 'ANOMALOUS'); // exactly window_start for as_of day 15: excluded
    for (let i = 0; i < 5; i += 1) await observe(ALICE, `file_access:type:t${i}`, dayEnd(15), 'ANOMALOUS'); // eslint-disable-line no-await-in-loop
    await observe(ALICE, 'file_access', dayEnd(16), 'ANOMALOUS'); // after as_of: excluded
    const small = resolveRiskConfig({ maxEvidenceRows: 2 });
    const r = await loadRiskInputs(client, ALICE, { asOf: dayEnd(15), config: small });
    assert.equal(r.ok, true);
    assert.equal(r.inputs.flagged_total, 5);
    assert.equal(r.inputs.flagged.length, 2);
    assert.equal(r.inputs.truncated, true);
    assert.equal(r.inputs.classified_count, 5);
    assert.equal(r.inputs.window_start, '2026-10-01T00:00:00.000Z');
    const snap = computeUserRisk(r.inputs, small, { now: at(dayEnd(15)) });
    assert.equal(snap.components.truncated, true);
    assert.equal(snap.components.flagged_total, 5);
  });

  test('resolveLatestAsOf: newest observation not after the limit', async () => {
    await observe(ALICE, 'file_access', dayEnd(4), 'NORMAL');
    await observe(ALICE, 'file_access', dayEnd(6), 'NORMAL');
    assert.deepEqual(await resolveLatestAsOf(client, ALICE, { notAfter: dayEnd(5) }), { ok: true, asOf: dayEnd(4) });
    assert.deepEqual(await resolveLatestAsOf(client, BOB, { notAfter: dayEnd(5) }), { ok: true, asOf: null });
  });

  test('the database rejects out-of-range arguments', async () => {
    const r = await client.rpc('ueba_risk_inputs', { p_user_id: ALICE, p_as_of: dayEnd(5), p_window_seconds: 60, p_max_rows: 10 });
    assert.match(r.error.message, /window must be 1 to 90 days/);
    const s = await client.rpc('ueba_risk_store', { p_snapshot: { user_id: ALICE }, p_now: dayEnd(5) });
    assert.match(s.error.message, /required/);
  });
});

describe('reads for later phases', () => {
  test('history newest first, leaderboard highest score first and scored users only', async () => {
    await observe(ALICE, 'file_access', dayEnd(4), 'NORMAL');
    await scoreUser(client, ALICE, { now: at(dayEnd(4), 3) });
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    await observe(BOB, 'file_access', dayEnd(5), 'NORMAL');
    await scoreUser(client, BOB, { now: at(dayEnd(5), 3) });
    await observe('acme\\carol', 'file_access', dayEnd(5), 'ZERO_VARIANCE');
    await scoreUser(client, 'acme\\carol', { now: at(dayEnd(5), 3) });

    const h = await listRiskHistory(client, ALICE);
    assert.equal(h.rows.length, 2);
    assert.ok(Date.parse(h.rows[0].as_of) > Date.parse(h.rows[1].as_of));
    const lb = await listRiskLeaderboard(client, { limit: 10 });
    assert.deepEqual(lb.rows.map((r) => r.user_id), [ALICE, BOB], 'insufficient_data users are not ranked');
    const onlyLow = await listRiskLeaderboard(client, { levels: ['low'] });
    assert.deepEqual(onlyLow.rows.map((r) => r.user_id).sort(), [ALICE, BOB].sort());
    await assert.rejects(() => listRiskLeaderboard(client, { levels: ['severe'] }), TypeError);
    await assert.rejects(() => listRiskHistory(client, ALICE, { limit: 501 }), TypeError);
  });
});

describe('failures are reported, not thrown', () => {
  test('each stage reports its own failure', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    const failSelect = supabaseOverDb(db, { onSelect: () => ({ error: { message: 'boom' } }) });
    assert.deepEqual(
      (({ ok, stage, reason }) => ({ ok, stage, reason }))(await scoreUser(failSelect, ALICE, { now: at(dayEnd(5), 3) })),
      { ok: false, stage: 'as_of', reason: 'db_error' },
    );
    const failInputs = supabaseOverDb(db, { onRpc: (name) => (name === 'ueba_risk_inputs' ? { error: { message: 'boom' } } : undefined) });
    assert.equal((await scoreUser(failInputs, ALICE, { now: at(dayEnd(5), 3) })).stage, 'inputs');
    const failStore = supabaseOverDb(db, { onRpc: (name) => (name === 'ueba_risk_store' ? { error: { message: 'boom' } } : undefined) });
    assert.equal((await scoreUser(failStore, ALICE, { now: at(dayEnd(5), 3) })).stage, 'store');
    assert.equal(await count('ueba_user_risk_scores'), 0);
  });

  test('programmer errors throw', async () => {
    await assert.rejects(() => scoreUser(client, '', {}), TypeError);
    await assert.rejects(() => scoreUser(client, ALICE, { asOf: 'tomorrow' }), TypeError);
    await assert.rejects(() => scoreUser(client, ALICE, { asOf: dayEnd(9), now: at(dayEnd(5)) }), /future/);
    // an INVALID config (an empty object is a valid partial config since N1)
    await assert.rejects(() => scoreUser(client, ALICE, { config: { curveK: 0 } }), TypeError);
    await assert.rejects(() => storeRiskSnapshot(client, { user_id: ALICE }), /missing/);
  });
});

describe('configuration is resolved before anything else (N1)', () => {
  test('a partial config is completed with the defaults and hashed as the applied config', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    const r = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3), config: { curveK: 6 } });
    assert.equal(r.ok, true);
    assert.equal(r.snapshot.config_hash, configHash(resolveRiskConfig({ curveK: 6 })));
    assert.equal(r.snapshot.score, Math.round(100 * (1 - Math.exp(-r.snapshot.raw_score / 6))));
    assert.ok(Number.isInteger(r.snapshot.score));
    // {} and no config at all are the same configuration
    const empty = await scoreUser(client, ALICE, { now: at(dayEnd(5), 4), config: {} });
    assert.equal(empty.snapshot.config_hash, configHash(CONFIG));
  });

  test('an invalid config fails at resolution with a clear message, before any database access', async () => {
    const counted = supabaseOverDb(db);
    const bad = [
      [{ curveK: 0 }, /curveK/],
      [{ curveK: NaN }, /curveK must be a finite number/],
      [{ levels: { medium: 60 } }, /ascending/],
      [{ diversityMinContribution: -1 }, /diversityMinContribution/],
      [{ notASetting: 1 }, /unknown setting/],
      ['strict', /must be an object/],
    ];
    for (const [config, message] of bad) {
      // eslint-disable-next-line no-await-in-loop
      await assert.rejects(() => scoreUser(counted, ALICE, { now: at(dayEnd(5), 3), config }), (err) => err instanceof TypeError && message.test(err.message));
    }
    assert.deepEqual(counted.stats, { rpcCalls: 0, upserts: 0, selects: 0 });
  });
});

describe('C1: an episode nothing re-evaluates stops counting when its own window expires', () => {
  test('activity stops being observed, others continue, sweeper never runs', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    // file_access is never observed again; clipboard_activity is, every day.
    const byDay = {};
    for (let d = 6; d <= 14; d += 1) {
      await observe(ALICE, 'clipboard_activity', dayEnd(d), 'NORMAL'); // eslint-disable-line no-await-in-loop
      byDay[d] = await scoreUser(client, ALICE, { now: at(dayEnd(d), 3) }); // eslint-disable-line no-await-in-loop
      assert.equal(Date.parse(byDay[d].snapshot.as_of), Date.parse(dayEnd(d)), 'scores keep advancing');
    }
    // The episode is still open in the database: nothing closed it.
    const ep = (await q('select status, closed_at, last_detected_at, window_seconds from public.ueba_persistent_anomalies'))[0];
    assert.equal(ep.status, 'PERSISTENT');
    assert.equal(ep.closed_at, null);
    assert.equal(ep.window_seconds, 7 * 86400);
    // last_detected_at = day 5 end; window 7 days -> counts while as_of < day 12 end
    for (let d = 6; d <= 11; d += 1) assert.equal(byDay[d].snapshot.persistent_episode_count, 1, `day ${d}`);
    for (let d = 12; d <= 14; d += 1) {
      assert.equal(byDay[d].snapshot.persistent_episode_count, 0, `day ${d}: expired by its own window`);
      assert.equal(byDay[d].snapshot.persistence_component, 0);
    }
    assert.ok(byDay[12].snapshot.score < byDay[11].snapshot.score);
  });

  test('the same scores with the sweeper enabled: the result does not depend on it', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    for (let d = 6; d <= 14; d += 1) await observe(ALICE, 'clipboard_activity', dayEnd(d), 'NORMAL'); // eslint-disable-line no-await-in-loop
    const noSweep = {};
    for (const d of [11, 12, 14]) noSweep[d] = (await scoreUser(client, ALICE, { asOf: dayEnd(d), now: at(dayEnd(14), 3) })).snapshot; // eslint-disable-line no-await-in-loop
    // the sweeper closes the episode late (day 14 + 2 h): EXPIRED
    const swept = await evaluateOpenPersistence(client, { config: PERSISTENCE, now: at(dayEnd(14), 2) });
    assert.equal(swept.transitions.expired, 1);
    const closed = (await q('select status, close_reason from public.ueba_persistent_anomalies'))[0];
    assert.deepEqual({ ...closed }, { status: 'EXPIRED', close_reason: 'window_elapsed' });
    await db.exec('truncate public.ueba_user_risk_state, public.ueba_user_risk_scores cascade');
    for (const d of [11, 12, 14]) {
      // eslint-disable-next-line no-await-in-loop
      const s = (await scoreUser(client, ALICE, { asOf: dayEnd(d), now: at(dayEnd(14), 3) })).snapshot;
      assert.equal(s.persistent_episode_count, noSweep[d].persistent_episode_count, `day ${d}`);
      assert.equal(s.score, noSweep[d].score, `day ${d}`);
      assert.equal(s.evidence_hash, noSweep[d].evidence_hash, `day ${d}`);
    }
  });
});

describe('EXPIRED lifecycle', () => {
  test('an episode closed as EXPIRED counts until its closure and never after', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    // the sweeper runs on time: day 12 + 1 h, the first evaluation after the window empties
    const swept = await evaluateOpenPersistence(client, { config: PERSISTENCE, now: at(dayEnd(12), 1) });
    assert.equal(swept.transitions.expired, 1);
    for (const d of [6, 11, 12, 13]) await observe(ALICE, 'clipboard_activity', dayEnd(d), 'NORMAL'); // eslint-disable-line no-await-in-loop
    const count = async (d) => (await scoreUser(client, ALICE, { asOf: dayEnd(d), now: at(dayEnd(13), 3) })).snapshot.persistent_episode_count;
    assert.equal(await count(6), 1);
    assert.equal(await count(11), 1);
    assert.equal(await count(12), 0, 'window expired at day 12 (and closed 1 h later)');
    assert.equal(await count(13), 0);
  });
});

describe('SQL and JavaScript apply the same episode rules at the boundaries', () => {
  // Hand-built PERSISTENT/closed episodes whose fields sit exactly on each
  // boundary; ueba_risk_inputs (SQL) and acceptEpisode (JS) must agree.
  test('trigger, closure and own-window boundaries', async () => {
    const T = dayEnd(20);
    const W = 7 * 86400;
    const ms = (iso, deltaMs) => new Date(Date.parse(iso) + deltaMs).toISOString();
    const cases = [
      { name: 'last exactly T - window: expired', last: ms(T, -W * 1000), want: false },
      { name: 'last 1 ms after T - window: counts', last: ms(T, -W * 1000 + 1), want: true },
      { name: 'last 1 s after T - window: counts', last: ms(T, -W * 1000 + 1000), want: true },
      { name: 'closed exactly at T: not counted', last: T, closed: T, want: false },
      { name: 'closed 1 ms after T: counts', last: T, closed: ms(T, 1), want: true },
      { name: 'trigger exactly T: counts', last: T, trigger: T, want: true },
      { name: 'trigger 1 ms after T: not yet persistent', last: ms(T, 1), trigger: ms(T, 1), want: false },
    ];
    const expected = new Map();
    for (const [i, c] of cases.entries()) {
      const activity = `act${i}`;
      const trigger = c.trigger || ms(T, -86400000);
      // first detection precedes both the trigger and the last detection (0048 checks)
      const first = ms(Date.parse(trigger) < Date.parse(c.last) ? trigger : c.last, -2 * 86400000);
      // eslint-disable-next-line no-await-in-loop
      const rid = await observe(ALICE, activity, trigger, 'ANOMALOUS');
      // eslint-disable-next-line no-await-in-loop
      const eid = (await q(
        `insert into public.ueba_persistent_anomalies
           (user_id, activity_type, status, first_detected_at, last_detected_at, became_persistent_at, closed_at, close_reason,
            observation_window_start, observation_window_end, window_seconds, persistence_threshold, min_distinct_periods,
            qualifying_anomaly_count, anomalous_count, suspicious_count, distinct_period_count, total_anomaly_count, latest_anomaly_level)
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 3, 1, 1, 1, 0, 1, 3, 'ANOMALOUS') returning id`,
        [ALICE, activity, c.closed ? 'EXPIRED' : 'PERSISTENT', first, c.last,
          ms(trigger, 3600000), c.closed || null, c.closed ? 'window_elapsed' : null,
          ms(c.last, -W * 1000), ms(c.last, 1000), W],
      ))[0].id;
      // eslint-disable-next-line no-await-in-loop
      await db.query('insert into public.ueba_persistent_anomaly_members (persistence_id, anomaly_result_id, added_at) values ($1, $2, $3)', [eid, rid, ms(trigger, 3600000)]);
      expected.set(eid, c);
    }
    const loaded = await loadRiskInputs(client, ALICE, { asOf: T, config: CONFIG });
    const sqlIds = new Set(loaded.inputs.episodes.map((e) => e.id));
    // JS over EVERY episode (bypassing the SQL filter) must accept the same set
    const all = await q(
      `select p.id, p.activity_type, p.closed_at, p.last_detected_at, p.window_seconds,
              (select max(r.occurred_at) from public.ueba_persistent_anomaly_members m
                 join public.ueba_anomaly_results r on r.id = m.anomaly_result_id
                where m.persistence_id = p.id and m.added_at <= p.became_persistent_at) as persistence_trigger_at
         from public.ueba_persistent_anomalies p`,
    );
    const jsInputs = {
      ...loaded.inputs,
      episodes: all.map((e) => ({
        id: e.id, activity_type: e.activity_type, window_seconds: e.window_seconds,
        closed_at: e.closed_at ? e.closed_at.toISOString() : null,
        last_detected_at: e.last_detected_at.toISOString(),
        persistence_trigger_at: e.persistence_trigger_at.toISOString(),
      })),
    };
    const jsIds = new Set(computeUserRisk(jsInputs, CONFIG, { now: at(T) }).components.persistent_episodes.map((e) => e.persistence_id));
    for (const [eid, c] of expected) {
      assert.equal(sqlIds.has(eid), c.want, `SQL: ${c.name}`);
      assert.equal(jsIds.has(eid), c.want, `JS: ${c.name}`);
    }
  });
});

describe('scored -> insufficient_data', () => {
  test('the current state becomes insufficient; the scored history row is kept', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    const scored = await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(scored.current.status, 'scored');
    // 20 days later only unclassified observations exist (baseline lost): the
    // 14-day window holds nothing classifiable.
    await observe(ALICE, 'file_access', dayEnd(25), 'INSUFFICIENT_DATA');
    const later = await scoreUser(client, ALICE, { now: at(dayEnd(25), 3) });
    assert.equal(later.snapshot.status, 'insufficient_data');
    assert.equal(later.current.status, 'insufficient_data');
    assert.equal(later.current.score, null);
    assert.equal(later.current.risk_level, null);
    assert.equal(later.current.level_since, null);
    assert.equal(later.current.previous_status, 'scored');
    assert.equal(later.current.previous_score, scored.snapshot.score);
    assert.equal(later.current.previous_level, scored.snapshot.risk_level);
    const history = (await listRiskHistory(client, ALICE)).rows;
    assert.equal(history.length, 2);
    const old = history.find((h) => h.id === scored.snapshot.id);
    assert.equal(old.status, 'scored');
    assert.equal(old.score, scored.snapshot.score);
    // the leaderboard no longer ranks the user
    assert.deepEqual((await listRiskLeaderboard(client)).rows, []);
  });
});
