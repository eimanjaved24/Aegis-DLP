// UEBA completion Phase 5: the per-user pipeline and the back-fill, end to
// end on PGlite with every real migration and the real Phase 2-4 engines
// (scoreUser -> evaluateUserAlerts -> evaluateUserEscalations). Synthetic
// users and values only.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { ALICE, BOB, dayEnd, at, TRUNCATE_ALL, fixtures } = require('./helpers/uebaPipelineFixtures');
const { runUserRiskPipeline, backfillUserRisk } = require('../src/lib/ueba/pipeline');
const { scoreUser, evaluateUserAlerts, evaluateUserEscalations, resolveRiskConfig, riskConfigHash } = require('../src/lib/ueba');

let db;
let client;
let f;

before(async () => {
  ({ db } = await createMigratedDb());
  client = supabaseOverDb(db);
  f = fixtures(db, client);
});
after(async () => {
  await db.close();
});
beforeEach(async () => {
  await db.exec(TRUNCATE_ALL);
});

// A client whose rpc fails for the calls `failWhen(name, args)` selects.
function failingClient(failWhen) {
  return supabaseOverDb(db, {
    onRpc: (name, args) => (failWhen(name, args) ? { error: { message: 'injected failure', code: 'XX000' } } : undefined),
  });
}

const escalationRows = () => f.q(`select e.trigger_type, e.alert_effect, e.alert_id, e.to_score_id, e.from_score_id,
  s.as_of as to_as_of from public.ueba_risk_escalations e join public.ueba_user_risk_scores s on s.id = e.to_score_id
  order by s.as_of, e.trigger_type`);
const snapshotIds = async (user) => (await f.q('select id, as_of from public.ueba_user_risk_scores where user_id = $1 order by as_of', [user]));

// The daily production order, one call per day.
async function runDaily(user, days) {
  const results = [];
  for (const d of days) {
    // eslint-disable-next-line no-await-in-loop
    const r = await runUserRiskPipeline(client, user, { now: at(dayEnd(d), 3) });
    assert.equal(r.ok, true, JSON.stringify(r));
    results.push(r);
  }
  return results;
}

describe('one user, three stages in order', () => {
  test('score, alerts, escalation: a covered escalation links to the risk_threshold alert raised just before it', async () => {
    await f.escalatingUser(ALICE, [3]);
    await runDaily(ALICE, [3]);
    await f.anomalousDay(ALICE, 'file_access', 4);
    await f.anomalousDay(ALICE, 'clipboard_activity', 4, 7);
    const [r] = await runDaily(ALICE, [4]);
    assert.equal(r.outcome, 'completed');
    assert.equal(r.current, true);
    assert.ok(r.alerts.created >= 1, 'Phase 3 alerts were evaluated');
    assert.ok(r.escalation.recorded >= 1, 'Phase 4 escalation was evaluated');

    const [threshold] = await f.q("select id from public.ueba_behavioral_alerts where trigger_type = 'risk_threshold'");
    assert.ok(threshold, 'a risk_threshold alert exists');
    const covered = (await escalationRows()).filter((e) => e.alert_effect === 'covered');
    assert.ok(covered.length >= 1);
    for (const e of covered) assert.equal(e.alert_id, threshold.id, 'covered escalation is linked (alerts ran first)');
    assert.equal((await f.footprint()).incidents, 0, 'no endpoint incident is created');
  });

  test('the same transition with escalation evaluated BEFORE alerts loses the link (why the order is fixed)', async () => {
    await f.escalatingUser(ALICE, [3]);
    await runDaily(ALICE, [3]);
    await f.anomalousDay(ALICE, 'file_access', 4);
    await f.anomalousDay(ALICE, 'clipboard_activity', 4, 7);
    const s = await scoreUser(client, ALICE, { now: at(dayEnd(4), 3) });
    assert.equal(s.ok, true);
    await evaluateUserEscalations(client, ALICE, { now: at(dayEnd(4), 3) });
    await evaluateUserAlerts(client, ALICE, { now: at(dayEnd(4), 3) });
    const covered = (await escalationRows()).filter((e) => e.alert_effect === 'covered');
    assert.ok(covered.length >= 1);
    for (const e of covered) assert.equal(e.alert_id, null);
  });

  test('a user with no observation at or before now: no_evidence, nothing written', async () => {
    const r = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.deepEqual(r, { ok: true, outcome: 'no_evidence', recovered: false, recovery: null });
    assert.deepEqual(await f.footprint(), { scores: 0, escalations: 0, alerts: 0, occurrences: 0, notifications: 0, incidents: 0 });
  });

  test('observed, nothing unusual: score 0, no alert, no escalation', async () => {
    await f.normalDay(ALICE, 'file_access', 5);
    const r = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.outcome, 'completed');
    assert.equal(r.status, 'scored');
    const fp = await f.footprint();
    assert.equal(fp.scores, 1);
    assert.equal(fp.alerts + fp.escalations + fp.notifications, 0);
  });

  test('insufficient data is stored as such (no score), never as low risk', async () => {
    await f.observe(ALICE, 'file_access', dayEnd(5), 'INSUFFICIENT_DATA');
    const r = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.outcome, 'completed');
    assert.equal(r.status, 'insufficient_data');
    const [state] = await f.q('select status, score, risk_level from public.ueba_user_risk_state where user_id = $1', [ALICE]);
    assert.deepEqual(state, { status: 'insufficient_data', score: null, risk_level: null });
    assert.equal((await f.footprint()).escalations, 0);
  });

  test('bad arguments throw before any database access', async () => {
    const touched = supabaseOverDb(db);
    await assert.rejects(runUserRiskPipeline(touched, ''), TypeError);
    await assert.rejects(runUserRiskPipeline(touched, ALICE, { riskConfig: { curveK: -1 } }), TypeError);
    await assert.rejects(runUserRiskPipeline(touched, ALICE, { policy: { jumpPoints: 0 } }), TypeError);
    await assert.rejects(runUserRiskPipeline(touched, ALICE, { alertConfig: { nope: 1 } }), TypeError);
    await assert.rejects(runUserRiskPipeline(touched, ALICE, { asOf: 'yesterday' }), TypeError);
    assert.equal(touched.stats.rpcCalls + touched.stats.selects, 0);
  });
});

describe('retries and idempotency', () => {
  test('re-running the same day writes nothing new: no duplicate score, alert, occurrence, escalation or notification', async () => {
    await f.escalatingUser(ALICE);
    await runDaily(ALICE, [5]);
    const first = await f.footprint();
    assert.ok(first.notifications > 0);
    for (let i = 0; i < 3; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      const r = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), 9 + i) });
      assert.equal(r.ok, true);
      assert.equal(r.snapshot_changed, false);
      assert.equal(r.alerts.created, 0);
      assert.equal(r.escalation.recorded, 0);
    }
    assert.deepEqual(await f.footprint(), first);
  });

  test('concurrent pipelines for the same user produce exactly what one run produces', async () => {
    await f.escalatingUser(ALICE);
    const results = await Promise.all([1, 2, 3, 4].map((h) => runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), h) })));
    for (const r of results) assert.equal(r.ok, true, JSON.stringify(r));
    const concurrent = await f.footprint();
    await db.exec(TRUNCATE_ALL);
    await f.escalatingUser(ALICE);
    await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), 1) });
    assert.deepEqual(concurrent, await f.footprint());
  });

  test('two users run side by side without interfering', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    const [a, b] = await Promise.all([ALICE, BOB].map((u) => runUserRiskPipeline(client, u, { now: at(dayEnd(5), 3) })));
    assert.equal(a.ok && b.ok, true);
    const perUser = await f.q('select user_id, count(*)::int n from public.ueba_behavioral_alerts group by 1 order by 1');
    assert.equal(perUser.length, 2);
    assert.equal(perUser[0].n, perUser[1].n);
  });

  test('a failure in the escalation stage is reported with its stage; the retry records the escalation once', async () => {
    await f.escalatingUser(ALICE, [3]);
    await runDaily(ALICE, [3]);
    await f.anomalousDay(ALICE, 'file_access', 4);
    await f.anomalousDay(ALICE, 'clipboard_activity', 4, 7);
    const broken = failingClient((name) => name === 'ueba_escalation_record');
    const r = await runUserRiskPipeline(broken, ALICE, { now: at(dayEnd(4), 3) });
    assert.equal(r.ok, false);
    assert.equal(r.stage, 'escalation');
    assert.equal(r.reason, 'candidate_failed');
    assert.ok(r.failures.every((x) => typeof x.trigger_type === 'string' && x.reason === 'db_error'));
    assert.equal((await f.footprint()).escalations, 0, 'the failed escalation rolled back entirely');
    const alertsAfterFailure = (await f.footprint()).alerts;

    const retry = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(4), 4) });
    assert.equal(retry.ok, true);
    const fp = await f.footprint();
    assert.ok(fp.escalations >= 1);
    assert.equal(fp.alerts, alertsAfterFailure, 'alerts were not duplicated by the retry');
    const again = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(4), 5) });
    assert.equal(again.escalation.recorded, 0);
    assert.deepEqual(await f.footprint(), fp);
  });

  test('a failure in the alert stage stops before escalation (no escalation without its alerts)', async () => {
    await f.escalatingUser(ALICE);
    const broken = failingClient((name) => name === 'ueba_alert_upsert');
    const r = await runUserRiskPipeline(broken, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.ok, false);
    assert.equal(r.stage, 'alerts');
    const fp = await f.footprint();
    assert.equal(fp.scores, 1, 'the score is stored');
    assert.equal(fp.escalations, 0, 'escalation did not run');
  });

  test('a failure while scoring is reported as the score stage and writes nothing', async () => {
    await f.escalatingUser(ALICE);
    const broken = failingClient((name) => name === 'ueba_risk_store');
    const r = await runUserRiskPipeline(broken, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.ok, false);
    assert.equal(r.stage, 'score');
    assert.deepEqual(await f.footprint(), { scores: 0, escalations: 0, alerts: 0, occurrences: 0, notifications: 0, incidents: 0 });
  });

  test('interrupted after scoring, then a newer day arrives: the unfinished snapshot is escalated first', async () => {
    await f.escalatingUser(ALICE, [3]);
    await runDaily(ALICE, [3]);
    await f.anomalousDay(ALICE, 'file_access', 4);
    await f.anomalousDay(ALICE, 'clipboard_activity', 4, 7);
    // day 4: scored, alerts evaluated, escalation lost (crash)
    const broken = failingClient((name) => name === 'ueba_escalation_record');
    assert.equal((await runUserRiskPipeline(broken, ALICE, { now: at(dayEnd(4), 3) })).ok, false);
    const [, day4] = await snapshotIds(ALICE);

    await f.anomalousDay(ALICE, 'file_access', 5);
    const r = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(5), 3) });
    assert.equal(r.ok, true);
    assert.equal(r.recovered, true);
    assert.equal(r.recovery.score_id, day4.id);
    assert.ok(r.recovery.escalation.recorded >= 1);
    const rows = await escalationRows();
    assert.ok(rows.some((e) => e.to_score_id === day4.id), 'the day-4 transition was not lost');

    // the same history as an uninterrupted run
    const recovered = rows.map((e) => `${e.to_as_of.toISOString()}:${e.trigger_type}:${e.alert_effect}`);
    await db.exec(TRUNCATE_ALL);
    await f.escalatingUser(ALICE, [3]);
    await runDaily(ALICE, [3]);
    await f.anomalousDay(ALICE, 'file_access', 4);
    await f.anomalousDay(ALICE, 'clipboard_activity', 4, 7);
    await runDaily(ALICE, [4]);
    await f.anomalousDay(ALICE, 'file_access', 5);
    await runDaily(ALICE, [5]);
    assert.deepEqual((await escalationRows()).map((e) => `${e.to_as_of.toISOString()}:${e.trigger_type}:${e.alert_effect}`), recovered);
  });
});

describe('existing behaviour is preserved', () => {
  test('an inactive user is not decayed: a later run keeps the last snapshot and records nothing', async () => {
    await f.escalatingUser(ALICE);
    await runDaily(ALICE, [5]);
    const before = await f.footprint();
    const [stateBefore] = await f.q('select latest_score_id, score, as_of from public.ueba_user_risk_state');
    const r = await runUserRiskPipeline(client, ALICE, { now: at(dayEnd(25), 3) });
    assert.equal(r.ok, true);
    assert.equal(r.snapshot_changed, false);
    const [stateAfter] = await f.q('select latest_score_id, score, as_of from public.ueba_user_risk_state');
    assert.deepEqual(stateAfter, stateBefore);
    assert.deepEqual(await f.footprint(), before);
  });

  test('a configuration change starts a new escalation history (first score under the new hash)', async () => {
    await f.escalatingUser(ALICE);
    await runDaily(ALICE, [3, 4, 5]);
    const other = resolveRiskConfig({ curveK: 6 });
    const r = await runUserRiskPipeline(client, ALICE, { riskConfig: other, now: at(dayEnd(5), 6) });
    assert.equal(r.ok, true);
    const [state] = await f.q('select config_hash from public.ueba_user_risk_state');
    assert.equal(state.config_hash, riskConfigHash(other));
    const newHistory = await f.q('select from_score_id from public.ueba_risk_escalations where config_hash = $1', [riskConfigHash(other)]);
    for (const e of newHistory) assert.equal(e.from_score_id, null);
  });
});

describe('back-fill', () => {
  const tags = async () => (await escalationRows()).map((e) => `${e.to_as_of.toISOString()}:${e.trigger_type}:${e.alert_effect}:${e.alert_id ? 'linked' : '-'}`);

  test('a back-fill over unscored history reproduces exactly the history of daily runs', async () => {
    await f.escalatingUser(ALICE, [3, 4, 5, 6]);
    const r = await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)) });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.instants, 4);
    assert.equal(r.processed, 4);
    assert.equal(r.current, 4);
    const backfilled = { tags: await tags(), fp: await f.footprint() };

    // every escalation compares against the snapshot immediately before it
    const snaps = await snapshotIds(ALICE);
    for (const e of await escalationRows()) {
      const i = snaps.findIndex((s) => s.id === e.to_score_id);
      assert.equal(e.from_score_id, i === 0 ? null : snaps[i - 1].id);
    }

    await db.exec(TRUNCATE_ALL);
    for (const d of [3, 4, 5, 6]) {
      // eslint-disable-next-line no-await-in-loop
      await f.anomalousDay(ALICE, 'file_access', d);
      // eslint-disable-next-line no-await-in-loop
      if (d === 4) await f.anomalousDay(ALICE, 'clipboard_activity', d, 7);
      // eslint-disable-next-line no-await-in-loop
      await runDaily(ALICE, [d]);
    }
    assert.deepEqual({ tags: await tags(), fp: await f.footprint() }, backfilled);
  });

  test('running the same back-fill again changes nothing', async () => {
    await f.escalatingUser(ALICE, [3, 4, 5, 6]);
    await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)) });
    const fp = await f.footprint();
    const r = await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)) });
    assert.equal(r.ok, true);
    assert.equal(r.snapshots_changed, 0);
    assert.equal(r.escalations_recorded, 0);
    assert.deepEqual(await f.footprint(), fp);
  });

  test('history older than the current state: scored and escalated, not alert-evaluated, state never moves back', async () => {
    await f.escalatingUser(ALICE, [3, 4, 5, 6]);
    await runDaily(ALICE, [6]); // only the latest day was ever scored
    const [stateBefore] = await f.q('select latest_score_id, as_of from public.ueba_user_risk_state');
    const phase3Alerts = () => f.q(`select id, severity, occurrence_count, last_seen_at from public.ueba_behavioral_alerts
      where trigger_type <> 'risk_escalation' order by id`);
    const alertsBefore = await phase3Alerts();
    assert.ok(alertsBefore.length > 0);

    const r = await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(6), now: at(dayEnd(10)) });
    assert.equal(r.ok, true, JSON.stringify(r));
    assert.equal(r.instants, 3);
    assert.equal(r.historical, 3);
    assert.equal(r.current, 0);
    assert.equal(r.alerts_created, 0);
    const [stateAfter] = await f.q('select latest_score_id, as_of from public.ueba_user_risk_state');
    assert.deepEqual(stateAfter, stateBefore);
    assert.equal((await snapshotIds(ALICE)).length, 4);
    // escalations only through Phase 4 rules; none can be sustained_critical (needs the current snapshot)
    const rows = await f.q("select count(*)::int n from public.ueba_risk_escalations where trigger_type = 'sustained_critical'");
    assert.equal(rows[0].n, 0);
    // Phase 3 alerts were not evaluated for history: exactly the same rows, untouched
    assert.deepEqual(await phase3Alerts(), alertsBefore);
  });

  test('stops at the first failing instant and resumes on the next run with the same result as a clean run', async () => {
    await f.escalatingUser(ALICE, [3, 4, 5, 6]);
    const broken = failingClient((name, args) => name === 'ueba_risk_store' && args.p_snapshot.as_of.startsWith('2026-10-05'));
    const r = await backfillUserRisk(broken, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)) });
    assert.equal(r.ok, false);
    assert.equal(r.processed, 2);
    assert.equal(Date.parse(r.stopped_at), Date.parse(dayEnd(5)));
    assert.deepEqual(r.failure, { stage: 'score', reason: 'db_error' });
    assert.equal((await snapshotIds(ALICE)).length, 2, 'nothing after the failing instant was processed');

    const resumed = await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)) });
    assert.equal(resumed.ok, true);
    const after = { tags: await tags(), fp: await f.footprint() };
    await db.exec(TRUNCATE_ALL);
    await f.escalatingUser(ALICE, [3, 4, 5, 6]);
    await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)) });
    assert.deepEqual({ tags: await tags(), fp: await f.footprint() }, after);
  });

  test('pages through more instants than one page, oldest first', async () => {
    await f.escalatingUser(ALICE, [3, 4, 5, 6]);
    const r = await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(10), now: at(dayEnd(10)), pageSize: 1 });
    assert.equal(r.ok, true);
    assert.equal(r.instants, 4);
    assert.equal(r.processed, 4);
    assert.equal(r.current, 4, 'each instant was newer than the state when processed');
  });

  test('never asks for an instant in the future, and validates its arguments', async () => {
    await f.escalatingUser(ALICE, [3, 4, 5]);
    const r = await backfillUserRisk(client, ALICE, { from: dayEnd(1), to: dayEnd(30), now: at(dayEnd(4), 1) });
    assert.equal(r.ok, true);
    assert.equal(r.instants, 2, 'day 5 is after now');
    await assert.rejects(backfillUserRisk(client, ALICE, { to: dayEnd(3) }), TypeError);
    await assert.rejects(backfillUserRisk(client, ALICE, { from: dayEnd(5), to: dayEnd(3) }), TypeError);
    await assert.rejects(backfillUserRisk(client, ALICE, { from: '2025-01-01T00:00:00Z', to: dayEnd(3) }), TypeError);
    await assert.rejects(backfillUserRisk(client, ALICE, { from: dayEnd(1), pageSize: 0 }), TypeError);
  });
});
