// UEBA daily pipeline, Round 3: the scheduled daily detection job, its lease
// lock (migration 0051) and the refresh ordering, against the REAL migrated
// schema (PGlite). Nothing here talks to a hosted Supabase project.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';
for (const k of Object.keys(process.env)) if (k.startsWith('UEBA_')) delete process.env[k];

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { addEvents, daysBetween } = require('./helpers/uebaBaselineDb');
const svc = require('../src/lib/ueba/baseline/service');
const { loadConfig } = require('../src/lib/ueba/baseline/config');
const { refreshDueBaselines } = require('../src/lib/ueba/baseline/scheduler');
const { SOURCES } = require('../src/lib/ueba/constants');
const { resolvePersistenceConfig } = require('../src/lib/ueba/persistenceConfig');
const { loadAnomalyConfigFromEnv } = require('../src/lib/ueba/anomalyConfig');
const lock = require('../src/lib/ueba/detection/lock');
const {
  JOB, readDetectionJobSettings, validateDailyPersistence, createDetectionJob, startUebaDetectionJob, withDailyPersistenceDefault,
} = require('../src/lib/ueba/detection/scheduler');

const ALICE = 'acme\\alice';
const BASE_NOW = new Date('2026-10-06T12:00:00.000Z');
const RUN1 = new Date('2026-10-07T12:00:00.000Z');
const RUN3 = new Date('2026-10-09T12:00:00.000Z');
const WEEK = resolvePersistenceConfig({ rules: { windowSeconds: 7 * 86400, minAnomalies: 2 } });

let db; let endpoint; let rpcClient;

function makeClient(hooks = {}) {
  const over = supabaseOverDb(db, hooks);
  return {
    async rpc(name, args) {
      if (hooks.onRpc) {
        const injected = hooks.onRpc(name, args);
        if (injected) return injected.result ? injected.result : { data: null, error: injected.error };
      }
      return name.startsWith('ueba_evaluate') ? over.rpc(name, args) : rpcClient.rpc(name, args);
    },
    from: (t) => over.from(t),
  };
}

async function reset() {
  await db.exec(`
    delete from public.ueba_job_locks;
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

async function readyBaseline(user) {
  const device = endpoint;
  for (const [i, day] of daysBetween('2026-09-20', '2026-10-01').entries()) {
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
  await markSynced();
  const b = await svc.createBaseline(user, { client: rpcClient, now: BASE_NOW, config: { ...loadConfig(), minRecalcSeconds: 0 } });
  assert.equal(b.status, 'ready');
}
const abnormalDay = (day) => addEvents(db, { user: ALICE, day, count: 40, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device: endpoint });

const okResult = (over = {}) => ({
  started: true, interrupted: false, users: [], users_considered: 0, users_failed: 0, users_skipped: 0,
  metrics_scored: 0, metrics_already_scored: 0, unclassified: 0, persistence_unreachable_metrics: 0,
  more: false, next_cursor: null, ...over,
});
const settingsWith = (over = {}) => ({ ...readDetectionJobSettings({}), enabled: true, ...over });
const logSink = () => { const lines = []; return { lines, log: (level, event, fields) => lines.push({ level, event, fields }) }; };
const gate = () => { let open; const promise = new Promise((r) => { open = r; }); return { promise, open }; };
const rows = async (sql, p) => (await db.query(sql, p)).rows;
const count = async (table) => (await db.query(`select count(*)::int as n from public.${table}`)).rows[0].n;
const episodes = async () => rows("select status, qualifying_anomaly_count from public.ueba_persistent_anomalies where user_id = $1 and activity_type = 'file_access'", [ALICE]);

before(async () => {
  ({ db } = await createMigratedDb());
  rpcClient = makeRpcClient(db);
  endpoint = await createEndpoint(db);
});
after(async () => { await db.close(); });
beforeEach(reset);

describe('settings and prerequisites', () => {
  test('off by default; reads and validates its variables', () => {
    assert.equal(readDetectionJobSettings({}).enabled, false);
    assert.equal(readDetectionJobSettings({ UEBA_DETECTION_JOB_ENABLED: 'false' }).enabled, false);
    const s = readDetectionJobSettings({
      UEBA_DETECTION_JOB_ENABLED: 'true', UEBA_DETECTION_INTERVAL_SECONDS: '120', UEBA_DETECTION_USER_BATCH: '10',
      UEBA_DETECTION_MAX_BATCHES: '2', UEBA_BASELINE_REFRESH_ENABLED: 'true',
    });
    assert.deepEqual([s.enabled, s.intervalSeconds, s.userBatch, s.maxBatches, s.refreshBaselines], [true, 120, 10, 2, true]);
    assert.throws(() => readDetectionJobSettings({ UEBA_DETECTION_INTERVAL_SECONDS: '5' }), TypeError);
    assert.throws(() => readDetectionJobSettings({ UEBA_DETECTION_USER_BATCH: '0' }), TypeError);
    assert.throws(() => readDetectionJobSettings({ UEBA_DETECTION_LOCK_TTL_SECONDS: 'x' }), TypeError);
  });

  test('a 24 h persistence window cannot hold daily anomalies; a seven-day window can', () => {
    const bad = validateDailyPersistence(resolvePersistenceConfig({}));
    assert.equal(bad.ok, false);
    assert.equal(bad.problems[0].code, 'persistence_window_too_short');
    assert.equal(bad.problems[0].window_seconds, 86400);
    assert.equal(bad.problems[0].min_anomalies, 3);
    assert.equal(validateDailyPersistence(resolvePersistenceConfig({ rules: { windowSeconds: 604800 } })).ok, true);
    // the boundary: 3 anomalies need MORE than 2 days
    assert.equal(validateDailyPersistence(resolvePersistenceConfig({ rules: { windowSeconds: 2 * 86400 } })).ok, false);
    assert.equal(validateDailyPersistence(resolvePersistenceConfig({ rules: { windowSeconds: 2 * 86400 + 1 } })).ok, true);
  });

  test('a per-activity override that cannot persist daily anomalies is reported by name', () => {
    const cfg = resolvePersistenceConfig({ rules: { windowSeconds: 604800 }, activityRules: { file_access: { windowSeconds: 43200, minAnomalies: 5 } } });
    const r = validateDailyPersistence(cfg);
    assert.equal(r.ok, false);
    assert.equal(r.problems.length, 1);
    assert.equal(r.problems[0].scope, 'activity:file_access');
  });
});

describe('startup', () => {
  const fakeTimers = () => {
    const calls = []; const cleared = [];
    return {
      calls, cleared,
      setTimeout: (fn, ms) => { const h = { fn, ms, unref() {} }; calls.push(h); return h; },
      clearTimeout: (h) => cleared.push(h),
    };
  };
  const spyClient = () => { const calls = []; return { calls, rpc: async (n) => { calls.push(n); return { data: true, error: null }; }, from: () => { calls.push('from'); throw new Error('no tables'); } }; };

  test('disabled: nothing is scheduled and the database is never touched', () => {
    const sink = logSink(); const timers = fakeTimers(); const client = spyClient();
    assert.equal(startUebaDetectionJob(client, { env: {}, log: sink.log, timers }), null);
    assert.equal(timers.calls.length, 0);
    assert.equal(client.calls.length, 0);
    assert.equal(sink.lines[0].event, 'disabled');
  });

  test('enabled with NO persistence window set: starts with a seven-day window and says so', () => {
    // Before 0058 work the library default (24 h, 3 anomalies) made the job
    // refuse to start, so daily detection never ran out of the box.
    const sink = logSink(); const timers = fakeTimers();
    const job = startUebaDetectionJob(makeClient(), { env: { UEBA_DETECTION_JOB_ENABLED: 'true' }, log: sink.log, timers, runner: async () => okResult() });
    assert.ok(job, 'the job starts');
    assert.equal(timers.calls.length, 1);
    const note = sink.lines.find((l) => l.event === 'note' && /seven-day persistence window/.test(l.fields.message));
    assert.ok(note, 'the operator is told which window is in use');
    assert.equal(note.fields.window_seconds, 604800);
    assert.equal(withDailyPersistenceDefault({}).env.UEBA_PERSISTENCE_WINDOW_SECONDS, '604800');
    assert.equal(withDailyPersistenceDefault({ UEBA_PERSISTENCE_WINDOW_SECONDS: '172801' }).defaulted, false);
    job.stop();
  });

  test('enabled with an EXPLICIT 24 h persistence window: still refuses to start and says why', () => {
    const sink = logSink(); const timers = fakeTimers(); const client = spyClient();
    const job = startUebaDetectionJob(client, { env: { UEBA_DETECTION_JOB_ENABLED: 'true', UEBA_PERSISTENCE_WINDOW_SECONDS: '86400' }, log: sink.log, timers });
    assert.equal(job, null);
    assert.equal(timers.calls.length, 0);
    assert.equal(client.calls.length, 0);
    const err = sink.lines.find((l) => l.event === 'not_started');
    assert.equal(err.fields.reason, 'persistence_window_too_short');
  });

  test('invalid settings or UEBA configuration never crash the manager', () => {
    const sink = logSink();
    assert.equal(startUebaDetectionJob(spyClient(), { env: { UEBA_DETECTION_JOB_ENABLED: 'true', UEBA_DETECTION_USER_BATCH: 'abc' }, log: sink.log }), null);
    assert.equal(sink.lines.at(-1).fields.reason, 'invalid_setting');
    assert.equal(startUebaDetectionJob(spyClient(), { env: { UEBA_DETECTION_JOB_ENABLED: 'true', UEBA_PERSISTENCE_WINDOW_SECONDS: 'soon' }, log: sink.log }), null);
    assert.equal(sink.lines.at(-1).fields.reason, 'invalid_ueba_configuration');
  });

  test('enabled with a seven-day window: schedules the first run, then repeats at the interval', async () => {
    const sink = logSink(); const timers = fakeTimers(); let runs = 0;
    const job = startUebaDetectionJob(makeClient(), {
      env: { UEBA_DETECTION_JOB_ENABLED: 'true', UEBA_PERSISTENCE_WINDOW_SECONDS: '604800', UEBA_DETECTION_INTERVAL_SECONDS: '120' },
      log: sink.log, timers, runner: async () => { runs += 1; return okResult(); },
    });
    assert.ok(job);
    assert.equal(timers.calls.length, 1);
    assert.equal(timers.calls[0].ms, 45000);
    await timers.calls[0].fn();
    assert.equal(runs, 1);
    assert.equal(timers.calls.length, 2);
    assert.equal(timers.calls[1].ms, 120000);
    assert.ok(sink.lines.some((l) => l.event === 'note' && /sweeper is off/.test(l.fields.message)), 'tells the operator the sweeper is not started');
    const pending = timers.calls.at(-1);
    await job.stop();
    assert.ok(timers.cleared.includes(pending), 'the pending timer is cleared on stop');
  });

  test('starting never enables the persistence sweeper', () => {
    const src = require('node:fs').readFileSync(require.resolve('../src/lib/ueba/detection/scheduler'), 'utf8');
    assert.ok(!/startUebaPersistenceSweeper\(/.test(src));
  });

  test('stop clears the pending timer and later runs are skipped', async () => {
    const timers = fakeTimers();
    const job = createDetectionJob(makeClient(), settingsWith(), { persistenceConfig: WEEK }, { timers, runner: async () => okResult(), log: () => {} });
    job.start();
    const handle = timers.calls[0];
    assert.deepEqual(await job.stop(), { stopped: true, forced: false });
    assert.ok(timers.cleared.includes(handle));
    assert.equal((await job.runOnce()).reason, 'stopping');
  });
});

describe('lease lock (migration 0051)', () => {
  test('numbering follows 0050 and is unique', () => {
    const files = migrationFiles();
    assert.ok(files.includes('0051_ueba_job_lock.sql'));
    assert.equal(new Set(files.map((f) => f.slice(0, 4))).size, files.length);
  });

  test('only one owner holds the lease; expiry hands it over; only the owner renews or releases', async () => {
    const c = makeClient();
    const t = (s) => new Date(`2026-01-01T00:00:${s}Z`);
    assert.deepEqual(await lock.acquireLock(c, JOB, 'a', 60, t('00')), { acquired: true });
    assert.deepEqual(await lock.acquireLock(c, JOB, 'b', 60, t('30')), { acquired: false });
    assert.deepEqual(await lock.acquireLock(c, JOB, 'a', 60, t('40')), { acquired: true }); // its own lease
    assert.deepEqual(await lock.renewLock(c, JOB, 'a', 60, t('50')), { renewed: true });
    assert.deepEqual(await lock.renewLock(c, JOB, 'b', 60, t('50')), { renewed: false });
    assert.deepEqual(await lock.releaseLock(c, JOB, 'b'), { released: false });
    assert.deepEqual(await lock.acquireLock(c, JOB, 'b', 60, new Date('2026-01-01T00:03:00Z')), { acquired: true }); // a's lease expired
    assert.deepEqual(await lock.renewLock(c, JOB, 'a', 60, new Date('2026-01-01T00:03:01Z')), { renewed: false }); // lost
    assert.deepEqual(await lock.releaseLock(c, JOB, 'b'), { released: true });
    assert.deepEqual(await lock.acquireLock(c, JOB, 'a', 60), { acquired: true });
  });

  test('invalid lock arguments and database errors are reported, never thrown', async () => {
    const r = await lock.acquireLock(makeClient(), JOB, 'a', 1);
    assert.equal(r.acquired, false);
    assert.ok(r.error);
    const down = await lock.acquireLock({ rpc: async () => { throw new Error('offline'); } }, JOB, 'a', 60);
    assert.equal(down.acquired, false);
    assert.equal(down.error, 'offline');
  });

  test('the table and functions are service-role only', async () => {
    for (const sig of ['public.ueba_job_lock_acquire(text, text, integer, timestamptz)', 'public.ueba_job_lock_renew(text, text, integer, timestamptz)', 'public.ueba_job_lock_release(text, text)']) {
      for (const role of ['anon', 'authenticated']) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal((await db.query(`select has_function_privilege('${role}', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, false, `${role} ${sig}`);
      }
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await db.query(`select has_function_privilege('service_role', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, true);
    }
    for (const role of ['anon', 'authenticated']) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await db.query(`select has_table_privilege('${role}', 'public.ueba_job_locks', 'SELECT') as ok`)).rows[0].ok, false);
    }
  });
});

describe('overlap, failure and shutdown (real lock)', () => {
  const make = (over = {}, deps = {}) => createDetectionJob(makeClient(), settingsWith(over.settings), { persistenceConfig: WEEK }, { log: () => {}, ...deps });

  test('a second run in the same process is skipped; another worker is skipped by the lock; both succeed afterwards', async () => {
    const g = gate(); const entered = gate();
    const a = make({}, { runner: async () => { entered.open(); await g.promise; return okResult(); } });
    const b = make({}, { runner: async () => okResult({ users_considered: 7 }) });
    const first = a.runOnce();
    await entered.promise;
    assert.deepEqual(await a.runOnce(), { status: 'skipped', reason: 'already_running' });
    const other = await b.runOnce();
    assert.deepEqual(other, { status: 'skipped', reason: 'lock_held' });
    assert.equal(b.state.consecutiveFailures, 0); // overlap is not a failure
    g.open();
    assert.equal((await first).status, 'completed');
    assert.equal(await count('ueba_job_locks'), 0); // released
    assert.equal((await b.runOnce()).users_considered, 7);
  });

  test('a crashed holder cannot lock the job forever: its lease expires', async () => {
    await lock.acquireLock(makeClient(), JOB, 'dead-worker', 60, new Date(Date.now() - 3600 * 1000)); // expired an hour ago
    const j = make({}, { runner: async () => okResult() });
    assert.equal((await j.runOnce()).status, 'completed');
  });

  test('a runner that throws is contained, releases the lease and the next run recovers', async () => {
    let fail = true;
    const j = make({}, { runner: async () => { if (fail) throw new Error('boom'); return okResult(); } });
    const r = await j.runOnce();
    assert.equal(r.status, 'failed');
    assert.equal(j.state.consecutiveFailures, 1);
    assert.equal(await count('ueba_job_locks'), 0);
    fail = false;
    assert.equal((await j.runOnce()).status, 'completed');
    assert.equal(j.state.consecutiveFailures, 0);
  });

  test('a database that cannot give the lock is a failed run, and the runner is not called', async () => {
    let called = false;
    const client = makeClient({ onRpc: (n) => (n === 'ueba_job_lock_acquire' ? { error: { message: 'down' } } : undefined) });
    const j = createDetectionJob(client, settingsWith(), { persistenceConfig: WEEK }, { log: () => {}, runner: async () => { called = true; return okResult(); } });
    const r = await j.runOnce();
    assert.equal(r.reason, 'lock_unavailable');
    assert.equal(called, false);
    assert.equal(j.state.consecutiveFailures, 1);
  });

  test('whole-run failures back the next run off (x2, capped at x8); a good run resets it', async () => {
    const timers = { calls: [], setTimeout(fn, ms) { const h = { fn, ms, unref() {} }; this.calls.push(h); return h; }, clearTimeout() {} };
    let ok = false;
    const j = make({ settings: { intervalSeconds: 60, initialDelaySeconds: 0 } }, { timers, runner: async () => (ok ? okResult() : { started: false, reason: 'baseline_list_failed' }) });
    j.start();
    const delays = [];
    for (let i = 0; i < 5; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await timers.calls.at(-1).fn();
      delays.push(timers.calls.at(-1).ms);
    }
    assert.deepEqual(delays, [120000, 240000, 480000, 480000, 480000]);
    ok = true;
    await timers.calls.at(-1).fn();
    assert.equal(timers.calls.at(-1).ms, 60000);
    await j.stop();
  });

  test('a run is bounded: at most maxBatches batches, resuming from the cursor, and no baseline refresh until every user was reached', async () => {
    const cursors = []; const refreshed = [];
    const j = createDetectionJob(makeClient(), settingsWith({ maxBatches: 3, refreshBaselines: true }), { persistenceConfig: WEEK }, {
      log: () => {},
      runner: async (_c, o) => { cursors.push(o.afterUserId); return okResult({ more: true, next_cursor: `c${cursors.length}` }); },
      refresh: async (a) => refreshed.push(a),
    });
    const r = await j.runOnce();
    assert.equal(r.batches, 3);
    assert.deepEqual(cursors, [undefined, 'c1', 'c2']);
    assert.equal(r.drained, false);
    assert.equal(r.baseline_refresh, 'deferred');
    assert.equal(refreshed.length, 0);
  });

  test('after a drained pass the refresh runs, skipping users that still have unscored days', async () => {
    let seen;
    const users = [
      { user_id: 'u-failed', status: 'failed' },
      { user_id: 'u-ok', status: 'completed', truncated: false },
      { user_id: 'u-truncated', status: 'completed', truncated: true },
      { user_id: 'u-skipped', status: 'skipped' },
    ];
    const j = createDetectionJob(makeClient(), settingsWith({ refreshBaselines: true }), { persistenceConfig: WEEK }, {
      log: () => {}, runner: async () => okResult({ users, users_considered: 4, users_failed: 1 }), refresh: async (a) => { seen = a; },
    });
    const r = await j.runOnce();
    assert.equal(r.baseline_refresh, 'ran');
    assert.deepEqual([...seen.skipUserIds].sort(), ['u-failed', 'u-truncated']);
    assert.equal(r.deferred_users, 2);
  });

  test('a baseline refresh that throws does not fail the run', async () => {
    const j = createDetectionJob(makeClient(), settingsWith({ refreshBaselines: true }), { persistenceConfig: WEEK }, {
      log: () => {}, runner: async () => okResult(), refresh: async () => { throw new Error('boom'); },
    });
    const r = await j.runOnce();
    assert.equal(r.status, 'completed');
    assert.equal(r.baseline_refresh, 'failed');
  });

  test('no refresh when the refresh is not enabled', async () => {
    let called = false;
    const j = createDetectionJob(makeClient(), settingsWith({ refreshBaselines: false }), { persistenceConfig: WEEK }, {
      log: () => {}, runner: async () => okResult(), refresh: async () => { called = true; },
    });
    assert.equal((await j.runOnce()).baseline_refresh, 'not_run');
    assert.equal(called, false);
  });

  test('a lost lease stops the run before the next batch', async () => {
    const base = makeClient(); let batches = 0;
    const client = { from: base.from, rpc: (n, a) => (n === 'ueba_job_lock_renew' ? Promise.resolve({ data: false, error: null }) : base.rpc(n, a)) };
    const j = createDetectionJob(client, settingsWith({ maxBatches: 5 }), { persistenceConfig: WEEK }, {
      log: () => {}, runner: async () => { batches += 1; return okResult({ more: true, next_cursor: 'x' }); },
    });
    const r = await j.runOnce();
    assert.equal(r.status, 'lease_lost');
    assert.equal(batches, 1);
  });

  test('graceful shutdown: the run in hand finishes between batches, the lease is released, no new run starts', async () => {
    let job; let batches = 0; const refreshed = [];
    job = createDetectionJob(makeClient(), settingsWith({ maxBatches: 5, refreshBaselines: true }), { persistenceConfig: WEEK }, {
      log: () => {},
      runner: async () => { batches += 1; if (batches === 1) setImmediate(() => { job.stop(); }); await new Promise((r) => setImmediate(r)); return okResult({ more: true, next_cursor: 'x' }); },
      refresh: async (a) => refreshed.push(a),
    });
    const r = await job.runOnce();
    assert.equal(r.status, 'interrupted');
    assert.equal(batches, 1);
    assert.equal(refreshed.length, 0); // never refresh after a partial pass
    assert.equal(await count('ueba_job_locks'), 0);
    assert.equal((await job.runOnce()).reason, 'stopping');
  });

  test('stop waits for the run, and gives up (forced) when it hangs', async () => {
    const g = gate(); const entered = gate();
    const slow = make({}, { runner: async () => { entered.open(); await g.promise; return okResult(); } });
    const p = slow.runOnce();
    await entered.promise;
    const stopping = slow.stop(5000);
    g.open();
    assert.deepEqual(await stopping, { stopped: true, forced: false });
    assert.equal((await p).status, 'completed');

    const hung = make({}, { runner: () => new Promise(() => {}) });
    hung.runOnce();
    await new Promise((r) => setImmediate(r));
    assert.deepEqual(await hung.stop(30), { stopped: true, forced: true });
  });

  test('logs are structured, carry counts and codes only, and never identities', async () => {
    const sink = logSink();
    const j = createDetectionJob(makeClient(), settingsWith(), { persistenceConfig: WEEK }, {
      log: sink.log, runner: async () => okResult({ users: [{ user_id: ALICE, status: 'completed' }], users_considered: 1 }),
    });
    await j.runOnce();
    const done = sink.lines.find((l) => l.event === 'run_done');
    assert.equal(done.fields.users, 1);
    assert.ok(!JSON.stringify(sink.lines).includes('alice'));
  });
});

describe('the whole pipeline, run by the job (real data, real runner)', () => {
  let now = RUN1;
  const realJob = (client, over = {}, deps = {}) => createDetectionJob(client, settingsWith(over), { persistenceConfig: WEEK, anomalyConfig: loadAnomalyConfigFromEnv() }, {
    log: () => {}, now: () => now, ...deps,
  });

  test('missed runs are recovered in one run: every day scored once, in order, then persistent', async () => {
    await readyBaseline(ALICE);
    await abnormalDay('2026-10-06'); await abnormalDay('2026-10-07'); await abnormalDay('2026-10-08');
    now = RUN3; // three days passed with no run at all
    const job = realJob(makeClient());
    const r = await job.runOnce();
    assert.equal(r.status, 'completed');
    assert.equal(r.users_failed, 0);
    const days = await rows("select occurred_at from public.ueba_anomaly_results where user_id = $1 and activity_type = 'file_access' order by occurred_at", [ALICE]);
    assert.equal(days.length, 3);
    assert.equal((await episodes())[0].status, 'PERSISTENT');
    const total = await count('ueba_anomaly_results');
    // repeated execution changes nothing
    for (let i = 0; i < 3; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      const again = await job.runOnce();
      assert.equal(again.metrics_scored, 0);
    }
    assert.equal(await count('ueba_anomaly_results'), total);
    assert.equal((await episodes())[0].qualifying_anomaly_count, 3);
  });

  test('two workers started together: exactly one runs, nothing is scored twice', async () => {
    await readyBaseline(ALICE);
    await abnormalDay('2026-10-06');
    now = RUN1;
    const a = realJob(makeClient(), {}, { owner: 'worker-a' });
    const b = realJob(makeClient(), {}, { owner: 'worker-b' });
    const [ra, rb] = await Promise.all([a.runOnce(), b.runOnce()]);
    assert.deepEqual([ra.status, rb.status].sort(), ['completed', 'skipped']);
    const n = await count('ueba_anomaly_results');
    assert.ok(n > 0);
    assert.equal((await rows('select count(distinct (user_id, activity_type, occurred_at))::int as n from public.ueba_anomaly_results'))[0].n, n);
  });

  test('a database failure mid-run is recovered by the next run, and the refresh waits so the day is not swallowed', async () => {
    await readyBaseline(ALICE);
    await abnormalDay('2026-10-06');
    await db.query("update public.ueba_user_baselines set next_refresh_at = '2026-10-01T00:00:00Z'");
    now = RUN1;
    const baselineEnd = async () => new Date((await rows('select observation_end from public.ueba_user_baselines'))[0].observation_end).toISOString();
    assert.equal(await baselineEnd(), '2026-10-06T00:00:00.000Z');

    const refresh = (client) => async ({ skipUserIds }) => {
      await refreshDueBaselines({ client, now, batch: 25, skipUserIds, config: { ...loadConfig(), minRecalcSeconds: 0 } });
    };
    let failing = true;
    const flaky = makeClient({ onUpsert: (t) => (failing && t === 'ueba_anomaly_results' ? { error: { message: 'boom' } } : undefined) });
    const sick = realJob(flaky, { refreshBaselines: true }, { refresh: refresh(flaky) });
    const r1 = await sick.runOnce();
    assert.equal(r1.users_failed, 1);
    assert.equal(r1.deferred_users, 1);
    assert.equal(r1.baseline_refresh, 'ran');
    assert.equal(await count('ueba_anomaly_results'), 0);
    // the baseline was due, but it was NOT rebuilt: Oct 6 stays an unscored, eligible day
    assert.equal(await baselineEnd(), '2026-10-06T00:00:00.000Z');

    failing = false;
    const healthy = makeClient();
    const well = realJob(healthy, { refreshBaselines: true }, { refresh: refresh(healthy) });
    const r2 = await well.runOnce();
    assert.equal(r2.users_failed, 0);
    assert.ok(r2.metrics_scored > 0);
    assert.equal((await rows("select count(*)::int as n from public.ueba_anomaly_results where activity_type = 'file_access'"))[0].n, 1); // Oct 6 scored
    // ...and only after it was scored, the due baseline moved on
    assert.equal(await baselineEnd(), '2026-10-07T00:00:00.000Z');
    assert.equal(r2.baseline_refresh, 'ran');
  });

  test('refreshDueBaselines without skipUserIds behaves as before', async () => {
    await readyBaseline(ALICE);
    await db.query("update public.ueba_user_baselines set next_refresh_at = '2026-10-01T00:00:00Z'");
    const s = await refreshDueBaselines({ client: rpcClient, now: RUN1, batch: 25, config: { ...loadConfig(), minRecalcSeconds: 0 } });
    assert.equal(s.considered, 1);
    assert.equal(s.deferred, 0);
    assert.equal(s.ready, 1);
  });
});