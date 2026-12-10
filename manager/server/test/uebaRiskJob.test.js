// UEBA completion Phase 5: the scheduled risk pipeline job
// (lib/ueba/risk/scheduler.js) on PGlite with every real migration: settings,
// activation, the lease, candidate selection and watermark (0055), progress,
// recovery, per-user failure isolation, batching and graceful stop.
// Synthetic users and values only.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { ALICE, BOB, CAROL, dayEnd, at, TRUNCATE_ALL, fixtures } = require('./helpers/uebaPipelineFixtures');
const {
  JOB, readRiskJobSettings, loadPipelineConfigFromEnv, createRiskJob, startUebaRiskJob,
} = require('../src/lib/ueba/risk/scheduler');
const { runUserRiskPipeline } = require('../src/lib/ueba/pipeline');
const { resolveRiskConfig } = require('../src/lib/ueba');
const { acquireLock } = require('../src/lib/ueba/detection/lock');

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

const SETTINGS = Object.freeze({
  enabled: true, intervalSeconds: 3600, initialDelaySeconds: 0, userBatch: 25, maxBatches: 4, lockTtlSeconds: 900, stopTimeoutSeconds: 5,
});
const CONFIG = loadPipelineConfigFromEnv({});

function capture() {
  const lines = [];
  return { lines, log: (level, event, fields = {}) => lines.push({ level, event, ...fields }) };
}

function job(overrides = {}, deps = {}) {
  const { log } = capture();
  return createRiskJob(deps.client || client, { ...SETTINGS, ...overrides }, deps.config || CONFIG, {
    now: deps.now || at(dayEnd(6), 3), log: deps.log || log, overlapSeconds: 0, pipeline: deps.pipeline, owner: deps.owner,
  });
}

const progressRows = () => f.q('select user_id, outcome, score_id, score_revision from public.ueba_risk_pipeline_progress order by user_id');

describe('settings and activation', () => {
  test('defaults: off, hourly (master plan section 15), batches like the detection job', () => {
    assert.deepEqual(readRiskJobSettings({}), {
      enabled: false, intervalSeconds: 3600, initialDelaySeconds: 45, userBatch: 25, maxBatches: 4, lockTtlSeconds: 900, stopTimeoutSeconds: 30,
    });
    assert.equal(readRiskJobSettings({ UEBA_RISK_JOB_ENABLED: 'true' }).enabled, true);
    assert.equal(readRiskJobSettings({ UEBA_RISK_JOB_ENABLED: 'yes' }).enabled, false);
  });

  test('every invalid number throws', () => {
    for (const [name, value] of [['UEBA_RISK_INTERVAL_SECONDS', '59'], ['UEBA_RISK_USER_BATCH', '0'], ['UEBA_RISK_MAX_BATCHES', '1.5'],
      ['UEBA_RISK_LOCK_TTL_SECONDS', 'abc'], ['UEBA_RISK_INITIAL_DELAY_SECONDS', '-1'], ['UEBA_RISK_STOP_TIMEOUT_SECONDS', '601']]) {
      assert.throws(() => readRiskJobSettings({ [name]: value }), TypeError, name);
    }
  });

  test('not enabled by default: nothing is started', () => {
    const { lines, log } = capture();
    assert.equal(startUebaRiskJob(client, { env: {}, log }), null);
    assert.equal(lines[0].event, 'disabled');
  });

  test('an invalid setting or engine configuration refuses to start and says why (never a crash)', () => {
    for (const env of [
      { UEBA_RISK_JOB_ENABLED: 'true', UEBA_RISK_USER_BATCH: '9999' },
      { UEBA_RISK_JOB_ENABLED: 'true', UEBA_RISK_CURVE_K: 'abc' },
      { UEBA_RISK_JOB_ENABLED: 'true', UEBA_ALERT_RISK_MIN_LEVEL: 'medium' },
      { UEBA_RISK_JOB_ENABLED: 'true', UEBA_RISK_ESCALATION_POLICY: '{"jumpPoints":0}' },
    ]) {
      const { lines, log } = capture();
      assert.equal(startUebaRiskJob(client, { env, log }), null, JSON.stringify(env));
      assert.equal(lines[0].event, 'not_started');
    }
  });

  test('enabled: warns when the detection job or the persistence sweeper is off, starts, and stops cleanly', async () => {
    const { lines, log } = capture();
    const scheduled = [];
    const timers = { setTimeout: (fn, ms) => { scheduled.push(ms); return { unref() {} }; }, clearTimeout: () => {} };
    const handle = startUebaRiskJob(client, { env: { UEBA_RISK_JOB_ENABLED: 'true' }, log, timers });
    assert.ok(handle);
    const codes = lines.filter((l) => l.event === 'warning').map((l) => l.code).sort();
    assert.deepEqual(codes, ['detection_job_disabled', 'persistence_sweeper_disabled']);
    assert.equal(lines.at(-1).event, 'started');
    assert.deepEqual(scheduled, [45000]);
    assert.deepEqual(await handle.stop(), { stopped: true, forced: false });

    const quiet = capture();
    startUebaRiskJob(client, {
      env: { UEBA_RISK_JOB_ENABLED: 'true', UEBA_DETECTION_JOB_ENABLED: 'true', UEBA_PERSISTENCE_SWEEPER_ENABLED: 'true' }, log: quiet.log, timers,
    }).stop();
    assert.equal(quiet.lines.filter((l) => l.event === 'warning').length, 0);
  });

  test('log lines carry codes and counts, never a user id', async () => {
    await f.escalatingUser(ALICE);
    const { lines, log } = capture();
    await job({}, { log }).runOnce();
    const text = JSON.stringify(lines);
    assert.ok(!text.includes('alice'), text);
    assert.equal(lines.at(-1).event, 'run_done');
  });
});

describe('one run', () => {
  test('processes every user with evidence, records progress, and a second run finds nothing to do', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await f.normalDay(CAROL, 'file_access', 5);
    const first = await job().runOnce();
    assert.equal(first.status, 'completed');
    assert.equal(first.drained, true);
    assert.equal(first.candidates, 3);
    assert.equal(first.users_completed, 3);
    assert.equal(first.users_failed, 0);
    const progress = await progressRows();
    assert.equal(progress.length, 3);
    const states = await f.q('select user_id, latest_score_id from public.ueba_user_risk_state order by user_id');
    assert.deepEqual(progress.map((p) => [p.user_id, p.score_id]), states.map((s) => [s.user_id, s.latest_score_id]));
    const fp = await f.footprint();

    const second = await job().runOnce();
    assert.equal(second.candidates, 0);
    assert.deepEqual(await f.footprint(), fp);
    assert.equal((await f.q('select count(*)::int n from public.ueba_job_locks'))[0].n, 0, 'lease released');
  });

  test('new evidence after the watermark makes only that user a candidate again', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await job().runOnce();
    await f.anomalousDay(ALICE, 'file_access', 6);
    const r = await job().runOnce();
    assert.equal(r.candidates, 1);
    assert.equal(r.users_completed, 1);
    const [state] = await f.q('select as_of from public.ueba_user_risk_state where user_id = $1', [ALICE]);
    assert.equal(Date.parse(state.as_of), Date.parse(dayEnd(6)));
  });

  test('an episode changed after the watermark (e.g. by the sweeper) makes its user a candidate', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await job().runOnce();
    await db.query("update public.ueba_persistent_anomalies set updated_at = clock_timestamp() + interval '1 second' where user_id = $1", [BOB]);
    const r = await job().runOnce();
    assert.equal(r.candidates, 1);
  });

  test('the watermark overlap re-selects recent users once; re-processing them changes nothing', async () => {
    await f.escalatingUser(ALICE);
    const overlapping = createRiskJob(client, SETTINGS, CONFIG, { now: at(dayEnd(6), 3), log: () => {}, overlapSeconds: 3600 });
    await overlapping.runOnce();
    const fp = await f.footprint();
    const again = await overlapping.runOnce();
    assert.equal(again.candidates, 1, 'within the overlap margin');
    assert.equal(again.users_completed, 1);
    assert.deepEqual(await f.footprint(), fp);
  });

  test('a snapshot stored outside the job (or by an interrupted run) is carried through on the next run', async () => {
    await f.escalatingUser(ALICE, [3]);
    await job().runOnce();
    await f.anomalousDay(ALICE, 'file_access', 4);
    await f.anomalousDay(ALICE, 'clipboard_activity', 4, 7);
    // interrupted: day 4 scored and alerted, escalation lost, progress not advanced
    const broken = supabaseOverDb(db, { onRpc: (name) => (name === 'ueba_escalation_record' ? { error: { message: 'down' } } : undefined) });
    const failed = await job({}, { client: broken }).runOnce();
    assert.equal(failed.users_failed, 1);
    assert.deepEqual(failed.failure_codes, { 'escalation:candidate_failed': 1 });
    assert.equal((await f.q('select count(*)::int n from public.ueba_risk_escalations'))[0].n, 0);

    const r = await job().runOnce();
    assert.equal(r.candidates, 1);
    assert.equal(r.users_completed, 1);
    assert.ok(r.escalations_recorded >= 1);
    const [p] = await progressRows();
    const [s] = await f.q('select latest_score_id from public.ueba_user_risk_state');
    assert.equal(p.score_id, s.latest_score_id);
  });

  test('a changed risk configuration re-scores every user under it', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await job().runOnce();
    const changed = { ...CONFIG, riskConfig: resolveRiskConfig({ curveK: 6 }) };
    const r = await job({}, { config: changed }).runOnce();
    assert.equal(r.candidates, 2);
    const hashes = await f.q('select distinct config_hash from public.ueba_user_risk_state');
    assert.equal(hashes.length, 1);
    assert.equal((await job({}, { config: changed }).runOnce()).candidates, 0);
  });

  test("one user's failure does not stop the others, and only that user is retried", async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await f.escalatingUser(CAROL);
    const pipeline = (c, userId, opts) => (userId === BOB
      ? Promise.resolve({ ok: false, stage: 'score', reason: 'db_error' })
      : runUserRiskPipeline(c, userId, opts));
    const r = await job({}, { pipeline }).runOnce();
    assert.equal(r.users_completed, 2);
    assert.equal(r.users_failed, 1);
    assert.deepEqual(r.failure_codes, { 'score:db_error': 1 });
    assert.deepEqual((await progressRows()).map((p) => p.user_id), [ALICE, CAROL]);

    const thrower = () => { throw new Error('boom'); };
    const r2 = await job({}, { pipeline: thrower }).runOnce();
    assert.equal(r2.candidates, 1, 'only the failed user');
    assert.deepEqual(r2.failure_codes, { 'unexpected:unexpected_failure': 1 });
    const r3 = await job().runOnce();
    assert.equal(r3.users_completed, 1);
    assert.equal((await progressRows()).length, 3);
  });

  test('bounded batches: users beyond userBatch x maxBatches are reached on later runs', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await f.escalatingUser(CAROL);
    const small = { userBatch: 1, maxBatches: 2 };
    const r1 = await job(small).runOnce();
    assert.equal(r1.users_completed, 2);
    assert.equal(r1.drained, false);
    const r2 = await job(small).runOnce();
    assert.equal(r2.users_completed, 1);
    assert.equal((await progressRows()).length, 3);
  });
});

describe('concurrency, failures and shutdown', () => {
  test('a lease held by another worker is a normal skip: nothing processed', async () => {
    await f.escalatingUser(ALICE);
    assert.equal((await acquireLock(client, JOB, 'other-worker', 900)).acquired, true);
    const r = await job().runOnce();
    assert.deepEqual(r, { status: 'skipped', reason: 'lock_held' });
    assert.equal((await f.footprint()).scores, 0);
  });

  test('two job instances at once: one runs, the other skips, nothing is duplicated', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    const [a, b] = await Promise.all([job({}, { owner: 'worker-a' }).runOnce(), job({}, { owner: 'worker-b' }).runOnce()]);
    const statuses = [a.status, b.status].sort();
    assert.deepEqual(statuses, ['completed', 'skipped']);
    const fp = await f.footprint();
    await db.exec(TRUNCATE_ALL);
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    await job().runOnce();
    assert.deepEqual(await f.footprint(), fp);
  });

  test('the same instance never overlaps itself', async () => {
    await f.escalatingUser(ALICE);
    const j = job();
    const [a, b] = await Promise.all([j.runOnce(), j.runOnce()]);
    assert.deepEqual([a.status, b.status].sort(), ['completed', 'skipped']);
  });

  test('database unavailable for the lease: a failed run, backed off, the manager keeps running', async () => {
    const down = supabaseOverDb(db, { onRpc: () => ({ error: { message: 'connection refused' } }) });
    const j = job({}, { client: down });
    const r = await j.runOnce();
    assert.equal(r.status, 'failed');
    assert.equal(r.reason, 'lock_unavailable');
    assert.equal(j.state.consecutiveFailures, 1);
  });

  test('candidate scan failing: the run fails, the lease is released', async () => {
    const broken = supabaseOverDb(db, { onRpc: (name) => (name === 'ueba_risk_pipeline_candidates' ? { error: { message: 'x' } } : undefined) });
    const r = await job({}, { client: broken }).runOnce();
    assert.equal(r.status, 'failed');
    assert.equal(r.reason, 'candidates_unavailable');
    assert.equal((await f.q('select count(*)::int n from public.ueba_job_locks'))[0].n, 0);
  });

  test('stop during a run: finishes the user in hand, processes no more, releases the lease', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    let release;
    const gate = new Promise((r) => { release = r; });
    let calls = 0;
    const pipeline = async (c, userId, opts) => {
      calls += 1;
      await gate;
      return runUserRiskPipeline(c, userId, opts);
    };
    const j = job({}, { pipeline });
    const running = j.runOnce();
    await new Promise((r) => setTimeout(r, 200));
    const stopping = j.stop();
    release();
    const [result, stopped] = await Promise.all([running, stopping]);
    assert.equal(result.status, 'interrupted');
    assert.equal(calls, 1);
    assert.equal(stopped.forced, false);
    assert.equal((await f.q('select count(*)::int n from public.ueba_job_locks'))[0].n, 0);
    assert.deepEqual(await j.runOnce(), { status: 'skipped', reason: 'stopping' });
  });
});

describe('back-fill command (scripts/ueba-risk-backfill.js)', () => {
  const { parseArgs, runBackfill } = require('../scripts/ueba-risk-backfill');

  test('arguments: --user or --all, --from required, ISO times with an offset, range at most 366 days', () => {
    assert.deepEqual(parseArgs(['--user', 'ACME\\Alice', '--from', '2026-10-01T00:00:00Z', '--to', '2026-10-10T00:00:00Z']),
      { users: [ALICE], all: false, from: '2026-10-01T00:00:00Z', to: '2026-10-10T00:00:00Z', json: false });
    assert.equal(parseArgs(['--all', '--from', '2026-10-01T00:00:00Z', '--to', '2026-10-10T00:00:00Z', '--json']).all, true);
    for (const bad of [[], ['--all'], ['--from', '2026-10-01T00:00:00Z'], ['--all', '--user', 'a', '--from', '2026-10-01T00:00:00Z'],
      ['--all', '--from', 'yesterday'], ['--all', '--from', '2026-10-01T00:00:00Z', '--to', '2026-09-01T00:00:00Z'],
      ['--all', '--from', '2024-01-01T00:00:00Z', '--to', '2026-10-01T00:00:00Z'], ['--all', '--from', '2026-10-01T00:00:00Z', '--bogus']]) {
      assert.throws(() => parseArgs(bad), Error, JSON.stringify(bad));
    }
  });

  test('--all back-fills every user under the job lease, and refuses to run while the job holds it', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    const args = parseArgs(['--all', '--from', dayEnd(1), '--to', dayEnd(10)]);
    const r = await runBackfill(client, args, { config: CONFIG, now: at(dayEnd(10)) });
    assert.equal(r.exitCode, 0, JSON.stringify(r));
    assert.equal(r.summary.users, 2);
    assert.equal(r.summary.processed, 6);
    assert.equal((await f.q('select count(*)::int n from public.ueba_job_locks'))[0].n, 0, 'lease released');
    assert.ok(!JSON.stringify(r.summary).includes('alice'), 'output carries counts, not user ids');

    assert.equal((await acquireLock(client, JOB, 'the-job', 900)).acquired, true);
    const blocked = await runBackfill(client, args, { config: CONFIG, now: at(dayEnd(10)) });
    assert.deepEqual(blocked, { exitCode: 2, summary: { status: 'skipped', reason: 'lock_held' } });
  });

  test('a failing user is counted, the others are processed, exit code 1', async () => {
    await f.escalatingUser(ALICE);
    await f.escalatingUser(BOB);
    const broken = supabaseOverDb(db, { onRpc: (name, a) => (name === 'ueba_risk_store' && a.p_snapshot.user_id === BOB ? { error: { message: 'x' } } : undefined) });
    const r = await runBackfill(broken, parseArgs(['--all', '--from', dayEnd(1), '--to', dayEnd(10)]), { config: CONFIG, now: at(dayEnd(10)) });
    assert.equal(r.exitCode, 1);
    assert.equal(r.summary.users_failed, 1);
    assert.deepEqual(r.summary.failure_codes, { 'score:db_error': 1 });
    assert.equal((await f.q('select count(*)::int n from public.ueba_user_risk_scores where user_id = $1', [ALICE]))[0].n, 3);
  });
});
