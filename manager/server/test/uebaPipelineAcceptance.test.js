// UEBA daily pipeline, Round 4: acceptance of the WHOLE path against the real
// migrated schema (PGlite), starting from the SOURCE tables:
//
//   file_events / clipboard_events / screen_text_events
//     -> syncAll (real sync)            -> ueba_events
//     -> createBaseline                 -> READY baseline
//     -> detection job (real runner)    -> daily observation -> detectionAdapter
//     -> ueba_anomaly_results           -> persistent anomaly episode
//
// Only the supabase-js client shape is a stand-in (plus failure hooks). Nothing
// touches a hosted Supabase project.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';
for (const k of Object.keys(process.env)) if (k.startsWith('UEBA_')) delete process.env[k];

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { daysBetween } = require('./helpers/uebaBaselineDb');
const svc = require('../src/lib/ueba/baseline/service');
const { loadConfig } = require('../src/lib/ueba/baseline/config');
const { refreshDueBaselines } = require('../src/lib/ueba/baseline/scheduler');
const { syncAll } = require('../src/lib/ueba/sync');
const { SOURCES } = require('../src/lib/ueba/constants');
const { resolvePersistenceConfig } = require('../src/lib/ueba/persistenceConfig');
const { loadAnomalyConfigFromEnv } = require('../src/lib/ueba/anomalyConfig');
const { readDetectionJobSettings, createDetectionJob } = require('../src/lib/ueba/detection/scheduler');

const ALICE = 'acme\\alice';
const SRC_USER = 'ACME\\Alice'; // as the agent writes it; the pipeline canonicalizes it
const WEEK = resolvePersistenceConfig({ rules: { windowSeconds: 7 * 86400, minAnomalies: 2 } });
const at = (s) => new Date(s);
const BASE_NOW = at('2026-10-06T12:00:00.000Z'); // baseline window ends Oct 6 00:00Z

let db; let endpoint; let rpcClient;

function makeClient(hooks = {}) {
  const over = supabaseOverDb(db, hooks);
  return {
    async rpc(name, args) {
      if (hooks.onCall) hooks.onCall('rpc', name, args);
      if (hooks.onRpc) {
        const injected = hooks.onRpc(name, args);
        if (injected) return { data: null, error: injected.error };
      }
      return name.startsWith('ueba_evaluate') ? over.rpc(name, args) : rpcClient.rpc(name, args);
    },
    from: (t) => { if (hooks.onCall) hooks.onCall('from', t); return over.from(t); },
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
    delete from public.ueba_sync_state;
    delete from public.file_events; delete from public.clipboard_events; delete from public.screen_text_events;
    delete from public.print_events; delete from public.browser_upload_events; delete from public.pii_scan_events; delete from public.phishing_url_events;`);
}

// ---- source telemetry, written the way the agent routes write it ----------
const ts = (day, hour, minute = 0, second = 0) => new Date(`${day}T${String(hour).padStart(2, '0')}:${String(minute).padStart(2, '0')}:${String(second).padStart(2, '0')}.000Z`);
async function sourceFile(occurred, { syncedAt, user = SRC_USER, type = 'create' } = {}) {
  await db.query(
    `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, synced_at, user_name)
     values ($1, $2, 'C:\\p\\f.docx', 'f.docx', 'docx', 'documents', $3, $4, $5)`,
    [endpoint, type, occurred, syncedAt || new Date(occurred.getTime() + 60000), user]);
}
async function sourceClipboard(occurred, user = SRC_USER) {
  await db.query(
    `insert into public.clipboard_events (endpoint_id, event_type, finding_kind, content_kind, detection_type, masked_value, confidence, risk_score, user_name, occurred_at, created_at)
     values ($1, 'copy', 'pii', 'text', 'card_number', '4111********1111', 0.9, 80, $2, $3, $4)`,
    [endpoint, user, occurred, new Date(occurred.getTime() + 60000)]);
}
async function sourceScreen(occurred, proc, user = SRC_USER) {
  await db.query(
    `insert into public.screen_text_events (endpoint_id, finding_kind, detection_type, masked_value, confidence, risk_score, foreground_process, user_name, occurred_at, created_at)
     values ($1, 'pii', 'card_number', '4111********1111', 0.9, 80, $2, $3, $4, $5)`,
    [endpoint, proc, user, occurred, new Date(occurred.getTime() + 60000)]);
}
async function fileDay(day, n, { hour0 = 9, syncedAt } = {}) {
  for (let i = 0; i < n; i += 1) {
    // eslint-disable-next-line no-await-in-loop
    await sourceFile(ts(day, hour0 + (i % 9), (i * 7) % 60, i % 60), { syncedAt });
  }
}
async function usualDay(day, i) {
  await fileDay(day, 3 + (i % 4));
  for (let k = 0; k < 1 + (i % 2); k += 1) await sourceClipboard(ts(day, 21, k)); // eslint-disable-line no-await-in-loop
  for (let k = 0; k < 2 + (i % 3); k += 1) await sourceScreen(ts(day, 10, k), 'excel.exe'); // eslint-disable-line no-await-in-loop
  for (let k = 0; k < 1 + (i % 5); k += 1) await sourceScreen(ts(day, 11, k), 'chrome.exe'); // eslint-disable-line no-await-in-loop
}
async function usualHistory(first = '2026-09-20', last = '2026-10-01') {
  for (const [i, day] of daysBetween(first, last).entries()) await usualDay(day, i); // eslint-disable-line no-await-in-loop
}

// sync_state exists from before the first event, so nothing is flagged pre-UEBA
async function enableSync(enabledAt = '2026-08-01T00:00:00Z') {
  // Every source the sync reads (from the constants, so a source added later --
  // e.g. 0058's user_activity_events / usb_device_events -- is covered too).
  for (const s of SOURCES) {
    // eslint-disable-next-line no-await-in-loop
    await db.query('insert into public.ueba_sync_state (source, enabled_at) values ($1, $2) on conflict (source) do nothing', [s, enabledAt]);
  }
}
const sync = (now, client = rpcClient) => syncAll({ client, now });

async function readyBaseline(config = {}) {
  await enableSync();
  await sync(BASE_NOW);
  const b = await svc.createBaseline(ALICE, { client: rpcClient, now: BASE_NOW, config: { ...loadConfig(), minRecalcSeconds: 0, ...config } });
  assert.equal(b.status, 'ready', 'the baseline must be ready for the acceptance scenario');
  return b;
}

let clock;
const settings = (over = {}) => ({ ...readDetectionJobSettings({}), enabled: true, ...over });
const makeJob = (client, over = {}, deps = {}) => createDetectionJob(client, settings(over),
  { persistenceConfig: WEEK, anomalyConfig: loadAnomalyConfigFromEnv() }, { log: () => {}, now: () => clock, ...deps });
// One scheduler tick of the real system: the sync runs, then the detection job.
async function tick(now, job) { clock = now; await sync(now); return job.runOnce(); }

const q = async (sql, p = []) => (await db.query(sql, p)).rows;
const iso = (d) => new Date(d).toISOString();
const fileResults = () => q("select occurred_at, anomaly_level, observed_value from public.ueba_anomaly_results where user_id = $1 and activity_type = 'file_access' order by occurred_at", [ALICE]);
const episode = async () => (await q("select status, qualifying_anomaly_count, total_anomaly_count from public.ueba_persistent_anomalies where user_id = $1 and activity_type = 'file_access'", [ALICE]))[0];
const countRows = async (t) => (await q(`select count(*)::int as n from public.${t}`))[0].n;
const fileEventsFor = async (localStart, localEnd) => (await q(
  "select count(*)::int as n from public.ueba_events where user_id = $1 and activity_category = 'file_access' and occurred_at >= $2 and occurred_at < $3", [ALICE, localStart, localEnd]))[0].n;

before(async () => {
  ({ db } = await createMigratedDb());
  rpcClient = makeRpcClient(db);
  endpoint = await createEndpoint(db);
});
after(async () => { await db.close(); });
beforeEach(reset);

describe('acceptance: source telemetry -> ... -> persistent episode', () => {
  test('a normal day, then repeated abnormal days, flows through every stage and the numbers reconcile', async () => {
    await usualHistory();
    const base = await readyBaseline();
    assert.ok(base.sample_count >= 10);
    // stage 1: source -> ueba_events (every source row became exactly one event, user canonicalized)
    assert.equal(await countRows('ueba_events'), (await countRows('file_events')) + (await countRows('clipboard_events')) + (await countRows('screen_text_events')));
    assert.equal((await q('select distinct user_id from public.ueba_events')).map((r) => r.user_id).join(), ALICE);

    const job = makeJob(makeClient());
    // Each day's events reach the source table during that day, as in real life
    // (events dated after the sync's clock would rightly be flagged as future).
    await fileDay('2026-10-06', 5); // a normal day
    await tick(at('2026-10-07T12:00:00Z'), job); // scores Oct 6
    let rows = await fileResults();
    assert.deepEqual(rows.map((r) => r.anomaly_level), ['NORMAL']);
    assert.equal(await episode(), undefined);

    await fileDay('2026-10-07', 40);
    await tick(at('2026-10-08T12:00:00Z'), job); // Oct 7: first abnormal day
    assert.equal((await episode()).status, 'TRACKING');

    await fileDay('2026-10-08', 40);
    await tick(at('2026-10-09T12:00:00Z'), job); // Oct 8: second
    assert.equal((await episode()).status, 'PERSISTENT');

    await fileDay('2026-10-09', 40);
    await tick(at('2026-10-10T12:00:00Z'), job); // Oct 9: third
    const ep = await episode();
    assert.equal(ep.status, 'PERSISTENT');
    assert.equal(ep.qualifying_anomaly_count, 3);

    rows = await fileResults();
    assert.deepEqual(rows.map((r) => r.anomaly_level), ['NORMAL', 'ANOMALOUS', 'ANOMALOUS', 'ANOMALOUS']);
    // reconciliation: stored observed value == events in ueba_events == rows in the source table, for every scored day
    for (const r of rows) {
      const end = new Date(r.occurred_at);
      const start = new Date(end.getTime() - 86400000);
      const inEvents = await fileEventsFor(start, end); // eslint-disable-line no-await-in-loop
      const inSource = (await q('select count(*)::int as n from public.file_events where occurred_at >= $1 and occurred_at < $2', [start, end]))[0].n; // eslint-disable-line no-await-in-loop
      assert.equal(r.observed_value, inEvents);
      assert.equal(inEvents, inSource);
    }
    // every episode member is a stored, counted result
    const members = (await q(`select a.anomaly_level from public.ueba_persistent_anomaly_members m join public.ueba_anomaly_results a on a.id = m.anomaly_result_id`));
    assert.ok(members.every((m) => ['SUSPICIOUS', 'ANOMALOUS'].includes(m.anomaly_level)));
  });

  test('re-running every stage again and again changes nothing (duplicate delivery and duplicate runs)', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-06', 40); await fileDay('2026-10-07', 40);
    const job = makeJob(makeClient());
    await tick(at('2026-10-08T12:00:00Z'), job);
    const snapshot = async () => JSON.stringify({
      events: await countRows('ueba_events'), results: await countRows('ueba_anomaly_results'),
      episodes: await q('select user_id, activity_type, status, qualifying_anomaly_count, total_anomaly_count from public.ueba_persistent_anomalies order by 1, 2'),
      members: await countRows('ueba_persistent_anomaly_members'),
    });
    const once = await snapshot();
    for (let i = 0; i < 3; i += 1) {
      await tick(at('2026-10-08T12:00:00Z'), job); // eslint-disable-line no-await-in-loop
      await sync(at('2026-10-08T12:00:00Z')); // eslint-disable-line no-await-in-loop
    }
    assert.equal(await snapshot(), once);
    // the unique key is the backstop against a duplicated normalized event
    const row = (await q('select source, source_event_id from public.ueba_events limit 1'))[0];
    await assert.rejects(db.query(
      `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id)
       values ($1, 'event', 'file.create', 'file_access', now(), $2, $3)`, [ALICE, row.source, row.source_event_id]));
  });
});

describe('acceptance: late and out-of-order events', () => {
  test('events that arrive out of order and late, but before the day is scored, are all counted once', async () => {
    await usualHistory();
    await readyBaseline();
    // Oct 7: the second half is delivered LATE (synced after midnight) and with EARLIER occurrence times.
    for (let i = 0; i < 20; i += 1) await sourceFile(ts('2026-10-07', 15, i), { syncedAt: ts('2026-10-07', 16, i) }); // eslint-disable-line no-await-in-loop
    await sync(at('2026-10-07T23:00:00Z'));
    for (let i = 0; i < 20; i += 1) await sourceFile(ts('2026-10-07', 8, i), { syncedAt: ts('2026-10-08', 2, i) }); // eslint-disable-line no-await-in-loop
    const job = makeJob(makeClient());
    await tick(at('2026-10-08T12:00:00Z'), job);
    assert.equal(await countRows('ueba_events') - (await q("select count(*)::int as n from public.ueba_events where occurred_at < '2026-10-06'"))[0].n, 40);
    const rows = await q("select observed_value, anomaly_level from public.ueba_anomaly_results where user_id = $1 and activity_type = 'file_access' and occurred_at = '2026-10-08T00:00:00Z'", [ALICE]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].observed_value, 40);
    assert.equal(rows[0].anomaly_level, 'ANOMALOUS');
  });

  test('an event that reaches the manager after its day was scored never rewrites that result', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-06', 5);
    const job = makeJob(makeClient());
    await tick(at('2026-10-07T12:00:00Z'), job);
    const before = await fileResults();
    assert.equal(before[0].anomaly_level, 'NORMAL');
    assert.equal(before[0].observed_value, 5);
    await fileDay('2026-10-06', 60, { syncedAt: ts('2026-10-07', 20) }); // very late
    await tick(at('2026-10-08T12:00:00Z'), job);
    assert.deepEqual(await fileResults(), before); // the stored classification is final
    assert.equal(await fileEventsFor(ts('2026-10-06', 0), ts('2026-10-07', 0)), 65); // but the event stream has them
  });

  test('KNOWN GAP: a row committed behind the sync cursor by more than the overlap window is never read', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-07', 10, { syncedAt: ts('2026-10-07', 12) });
    await sync(at('2026-10-07T13:00:00Z'));
    // delivered later, but stamped 30 minutes behind the cursor (clock skew / out-of-order commit)
    await sourceFile(ts('2026-10-07', 11), { syncedAt: ts('2026-10-07', 11, 30) });
    await sync(at('2026-10-07T14:00:00Z'));
    await sync(at('2026-10-07T15:00:00Z'));
    assert.equal(await fileEventsFor(ts('2026-10-07', 0), ts('2026-10-08', 0)), 10, 'the skewed row was lost by the sync, silently');
  });
});

describe('acceptance: missing telemetry is not zero activity', () => {
  test('a day with no events and no heartbeat is skipped as missing evidence, a day with heartbeats is a real zero', async () => {
    await usualHistory();
    await readyBaseline();
    const job = makeJob(makeClient());
    const r1 = await tick(at('2026-10-07T12:00:00Z'), job); // Oct 6: nothing at all
    assert.equal(r1.status, 'completed');
    assert.equal(r1.metrics_scored, 0);
    assert.equal(await countRows('ueba_anomaly_results'), 0);

    for (let h = 0; h < 10; h += 1) { // the agent was running on Oct 7, and did nothing
      // eslint-disable-next-line no-await-in-loop
      const r = await rpcClient.rpc('ueba_liveness_record', { p_endpoint_id: endpoint, p_at: ts('2026-10-07', 8 + h).toISOString(), p_clipboard: false });
      assert.equal(r.error, null);
    }
    const r2 = await tick(at('2026-10-08T12:00:00Z'), job);
    assert.ok(r2.metrics_scored > 0);
    const zero = await q("select observed_value from public.ueba_anomaly_results where user_id = $1 and activity_type = 'file_access'", [ALICE]);
    assert.deepEqual(zero.map((z) => z.observed_value), [0]);
  });

  test('events not yet synced hold the day back instead of scoring it as quiet', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-06', 40); // in the source table, NOT synced yet
    clock = at('2026-10-07T12:00:00Z');
    const job = makeJob(makeClient());
    const r = await job.runOnce(); // no sync before this run
    assert.equal(r.users_failed, 1);
    assert.equal(await countRows('ueba_anomaly_results'), 0);
    await sync(clock);
    const again = await job.runOnce();
    assert.equal(again.users_failed, 0);
    assert.equal((await fileResults())[0].observed_value, 40);
  });
});

describe('acceptance: time boundaries (New York, the 25-hour day of the DST change)', () => {
  test('local-day edges and a 25 h day are counted exactly', async () => {
    const NY = { tz: 'America/New_York' };
    await usualHistory('2026-10-01', '2026-10-20');
    // Nov 1 2026 is local EDT until 02:00, then EST: the day is 04:00Z -> 05:00Z next day (25 h).
    await sourceFile(at('2026-11-01T03:59:59Z'), { syncedAt: at('2026-10-30T00:00:00Z') }); // Oct 31 23:59:59 EDT: yesterday
    await enableSync(); // before the first sync, so enabled_at is the fixture date, not the real clock
    await sync(at('2026-11-01T12:00:00Z'));
    const b = await svc.createBaseline(ALICE, { client: rpcClient, now: at('2026-11-01T12:00:00Z'), config: { ...loadConfig(), ...NY, minRecalcSeconds: 0 } });
    assert.equal(b.status, 'ready');
    assert.equal(iso((await q('select observation_end from public.ueba_user_baselines'))[0].observation_end), '2026-11-01T04:00:00.000Z');

    const inside = [
      '2026-11-01T04:00:00Z', // 00:00:00 EDT: first instant of the day
      '2026-11-01T12:00:00Z', '2026-11-01T20:00:00Z',
      '2026-11-02T04:59:59Z', // 23:59:59 EST: last instant of the day
    ];
    for (const s of inside) await sourceFile(at(s), { syncedAt: at('2026-11-02T06:00:00Z') }); // eslint-disable-line no-await-in-loop
    for (let i = 0; i < 36; i += 1) await sourceFile(at(`2026-11-01T1${i % 8}:${String(i).padStart(2, '0')}:00Z`), { syncedAt: at('2026-11-02T06:00:00Z') }); // eslint-disable-line no-await-in-loop
    await sourceFile(at('2026-11-02T05:00:00Z'), { syncedAt: at('2026-11-02T06:00:00Z') }); // 00:00:00 EST Nov 2: tomorrow
    const job = makeJob(makeClient());
    await tick(at('2026-11-03T12:00:00Z'), job);
    const rows = await q("select occurred_at, observed_value, anomaly_level from public.ueba_anomaly_results where user_id = $1 and activity_type = 'file_access' order by occurred_at", [ALICE]);
    assert.deepEqual(rows.map((r) => iso(r.occurred_at)), ['2026-11-02T05:00:00.000Z', '2026-11-03T05:00:00.000Z']);
    // Nov 1 (25 hours): the four edge instants and 36 more are inside; the Oct 31 23:59:59 and Nov 2 00:00:00 events are not.
    assert.equal(rows[0].observed_value, 40);
    assert.equal(rows[0].anomaly_level, 'ANOMALOUS');
    // Nov 2 holds only the one event stamped 00:00:00 EST.
    assert.equal(rows[1].observed_value, 1);
  });

  test('the day in progress is never scored', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-06', 40);
    const job = makeJob(makeClient());
    for (const now of ['2026-10-06T12:00:00Z', '2026-10-07T00:30:00Z']) {
      await tick(at(now), job); // eslint-disable-line no-await-in-loop
      assert.equal(await countRows('ueba_anomaly_results'), 0, now);
    }
    await tick(at('2026-10-07T01:00:00Z'), job);
    assert.ok(await countRows('ueba_anomaly_results') > 0);
  });
});

// ---------------------------------------------------------------------------
// Fault injection: make the N-th database call of a run fail, for every N.
// ---------------------------------------------------------------------------
describe('acceptance: database and network failures lose nothing and crash nothing', () => {
  const chainError = () => {
    const stub = new Proxy({}, {
      get: (_t, p) => (p === 'then'
        ? (resolve, reject) => Promise.resolve({ data: null, error: { message: 'boom' } }).then(resolve, reject)
        : () => stub),
    });
    return stub;
  };
  // mode 'error': the call returns { error } like supabase-js does for an API/database error;
  // mode 'throw': the call throws, like a network failure.
  function faultyClient(failAt, mode) {
    let n = 0;
    const base = makeClient();
    return {
      get calls() { return n; },
      async rpc(name, args) {
        n += 1;
        if (n === failAt) {
          if (mode === 'throw') throw new Error('network down');
          return { data: null, error: { message: 'boom' } };
        }
        return base.rpc(name, args);
      },
      from(t) {
        n += 1;
        if (n === failAt) {
          if (mode === 'throw') throw new Error('network down');
          return chainError();
        }
        return base.from(t);
      },
    };
  }

  const state = async () => JSON.stringify({
    results: await q('select user_id, activity_type, occurred_at, anomaly_level, observed_value, baseline_mean, sample_count from public.ueba_anomaly_results order by user_id, activity_type, occurred_at'),
    episodes: await q('select user_id, activity_type, status, qualifying_anomaly_count, total_anomaly_count from public.ueba_persistent_anomalies order by user_id, activity_type'),
    members: await countRows('ueba_persistent_anomaly_members'),
  });
  const clearDetection = () => db.exec(`delete from public.ueba_job_locks; delete from public.ueba_persistent_anomaly_members;
    delete from public.ueba_persistent_anomalies; delete from public.ueba_anomaly_results;`);

  test('a failure at ANY single database call, then a clean rerun, always ends in the state of an uninterrupted run', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-06', 5);
    await fileDay('2026-10-07', 40);
    await sync(at('2026-10-08T12:00:00Z'));
    clock = at('2026-10-08T12:00:00Z');

    // reference run, counting its database calls
    const counter = faultyClient(0, 'error');
    const ref = await makeJob(counter).runOnce();
    assert.equal(ref.status, 'completed');
    assert.equal(ref.users_failed, 0);
    const calls = counter.calls;
    const expected = await state();
    assert.ok(calls > 20, `the reference run made ${calls} database calls`);
    assert.ok((await countRows('ueba_anomaly_results')) > 0);

    // Default: every 4th call (fast). UEBA_FAULT_SWEEP=full tries every call (about 2.5 minutes).
    const stride = process.env.UEBA_FAULT_SWEEP === 'full' ? 1 : 4;
    let checked = 0;
    for (const mode of ['error', 'throw']) {
      for (let failAt = 1; failAt <= calls; failAt += stride) {
        // eslint-disable-next-line no-await-in-loop
        await clearDetection();
        const job = makeJob(faultyClient(failAt, mode));
        // eslint-disable-next-line no-await-in-loop
        const result = await job.runOnce(); // must never reject
        assert.ok(result && typeof result.status === 'string', `call ${failAt} (${mode}) crashed the run`);
        // A lease that could not be released must expire by itself, never stay locked.
        // eslint-disable-next-line no-await-in-loop
        const leases = await q('select expires_at from public.ueba_job_locks');
        for (const l of leases) assert.ok(new Date(l.expires_at) > new Date(), 'a lease is always time-limited');
        // eslint-disable-next-line no-await-in-loop
        await db.exec("update public.ueba_job_locks set expires_at = now() - interval '1 second'"); // the TTL passing
        // eslint-disable-next-line no-await-in-loop
        for (let rerun = 0; rerun < 3; rerun += 1) await makeJob(makeClient()).runOnce();
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await state(), expected, `after a failure at call ${failAt} (${mode}) the state differs from an uninterrupted run`);
        checked += 1;
      }
    }
    assert.equal(checked, 2 * Math.ceil(calls / stride));
  });

  test('a failure at any call of a LATER run (after an earlier day is already stored) is also recovered', async () => {
    await usualHistory();
    await readyBaseline();
    await fileDay('2026-10-06', 5);
    await fileDay('2026-10-07', 40);
    await fileDay('2026-10-08', 40);
    await sync(at('2026-10-09T12:00:00Z'));

    // reference: Oct 6 stored first, then a clean run adds Oct 7 and Oct 8
    clock = at('2026-10-07T12:00:00Z');
    await makeJob(makeClient()).runOnce();
    clock = at('2026-10-09T12:00:00Z');
    const counter = faultyClient(0, 'error');
    await makeJob(counter).runOnce();
    const calls = counter.calls;
    const expected = await state();
    assert.equal((await episode()).status, 'PERSISTENT');

    const stride = process.env.UEBA_FAULT_SWEEP === 'full' ? 1 : 4;
    for (let failAt = 1; failAt <= calls; failAt += stride) {
      const mode = failAt % 2 ? 'error' : 'throw';
      // eslint-disable-next-line no-await-in-loop
      await clearDetection();
      clock = at('2026-10-07T12:00:00Z');
      // eslint-disable-next-line no-await-in-loop
      await makeJob(makeClient()).runOnce(); // Oct 6 is stored
      clock = at('2026-10-09T12:00:00Z');
      // eslint-disable-next-line no-await-in-loop
      const result = await makeJob(faultyClient(failAt, mode)).runOnce();
      assert.ok(result && typeof result.status === 'string', `call ${failAt} (${mode}) crashed the run`);
      // eslint-disable-next-line no-await-in-loop
      await db.exec("update public.ueba_job_locks set expires_at = now() - interval '1 second'");
      // eslint-disable-next-line no-await-in-loop
      for (let rerun = 0; rerun < 3; rerun += 1) await makeJob(makeClient()).runOnce();
      // eslint-disable-next-line no-await-in-loop
      assert.equal(await state(), expected, `after a failure at call ${failAt} (${mode}) the state differs from an uninterrupted run`);
    }
  });
});

describe('acceptance: baseline refreshed every day while abnormal days continue', () => {
  test('each day is scored once, before the refresh; the refreshed baseline then learns the abnormal days (known limit)', async () => {
    await usualHistory();
    await readyBaseline();
    const client = makeClient();
    const refresh = async ({ skipUserIds }) => {
      await refreshDueBaselines({ client, now: clock, batch: 25, skipUserIds, config: { ...loadConfig(), minRecalcSeconds: 0 } });
    };
    const job = makeJob(client, { refreshBaselines: true }, { refresh });
    const dueNow = () => db.exec("update public.ueba_user_baselines set next_refresh_at = '2026-10-01T00:00:00Z'");
    const levels = [];
    const ends = [];
    const days = [['2026-10-06', 5], ['2026-10-07', 40], ['2026-10-08', 40], ['2026-10-09', 40], ['2026-10-10', 40]];
    for (const [day, n] of days) {
      await fileDay(day, n); // eslint-disable-line no-await-in-loop
      await dueNow(); // eslint-disable-line no-await-in-loop
      const next = new Date(new Date(`${day}T12:00:00Z`).getTime() + 86400000);
      await tick(next, job); // eslint-disable-line no-await-in-loop
      levels.push((await fileResults()).at(-1).anomaly_level); // eslint-disable-line no-await-in-loop
      ends.push(iso((await q('select observation_end from public.ueba_user_baselines'))[0].observation_end)); // eslint-disable-line no-await-in-loop
    }
    // every day was scored exactly once, in order, and none was swallowed by a refresh
    assert.equal((await fileResults()).length, days.length);
    // the baseline advanced to the start of the day AFTER each scored day's tick
    assert.deepEqual(ends, ['2026-10-07T00:00:00.000Z', '2026-10-08T00:00:00.000Z', '2026-10-09T00:00:00.000Z', '2026-10-10T00:00:00.000Z', '2026-10-11T00:00:00.000Z']);
    // KNOWN LIMIT: a sustained abnormal pattern is absorbed by the refreshed baseline and weakens day by day.
    assert.equal(levels[1], 'ANOMALOUS');
    assert.equal(levels[2], 'ANOMALOUS');
    assert.notEqual(levels.at(-1), 'ANOMALOUS', 'by the fifth day the refreshed baseline has learned the abnormal level');
    assert.equal(levels.at(-1) === 'NORMAL', false, 'but it is still not normal');
  });
});