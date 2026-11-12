// UEBA daily pipeline, Round 1 (daily observation aggregation) against the
// REAL migrated schema (PGlite, every migration through 0050): the SQL
// function ueba_daily_observation, the Node layer on top of it, and the access
// policy fix of 0050. The central property: the daily observations of a
// user's history reproduce the baseline engine's own mean and standard
// deviation for every metric (same filters, keys, folding, day boundaries).
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

// The tests pin their own configuration: any UEBA_* setting present in the
// shell, CI or a loaded .env must not change what they assert.
for (const k of Object.keys(process.env)) if (k.startsWith('UEBA_')) delete process.env[k];

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient, seed } = require('./helpers/uebaDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { addEvents, addDays, daysBetween, addEventAt, addLiveness } = require('./helpers/uebaBaselineDb');
const svc = require('../src/lib/ueba/baseline/service');
const { loadConfig } = require('../src/lib/ueba/baseline/config');
const hours = require('../src/lib/ueba/baseline/workingHours');
const { SOURCES } = require('../src/lib/ueba/constants');
const obs = require('../src/lib/ueba/observation');
const { loadObservationConfig } = require('../src/lib/ueba/observation/config');
const { scoreBaselineObservation } = require('../src/lib/ueba/detectionAdapter');

const NOW = new Date('2026-10-06T12:00:00.000Z');
const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';

let db; let client; let endpoint;
const o = (extra = {}) => ({ client, now: NOW, ...extra });
const daily = async (user, day, over = {}) => (await client.rpc('ueba_daily_observation', {
  p_user_id: user, p_day: day, p_tz: 'UTC', p_keys: null, p_min_live_hours: 4, p_lookback_days: 30,
  p_now: NOW.toISOString(), p_settle_seconds: 0, ...over,
})).data;
const val = (facts, type, key) => {
  const m = facts.metrics.find((x) => x.activity_type === type && x.metric_key === key);
  return m ? m.observed_value : undefined;
};
const iso = (x) => new Date(x).toISOString();
const sd = (xs) => {
  const m = xs.reduce((a, c) => a + c, 0) / xs.length;
  return Math.sqrt(xs.reduce((a, c) => a + (c - m) ** 2, 0) / (xs.length - 1));
};

async function reset() {
  await db.exec(`
    delete from public.ueba_baseline_modules; delete from public.ueba_baseline_stats;
    delete from public.ueba_user_baselines; delete from public.ueba_events;
    delete from public.ueba_working_hours; delete from public.ueba_endpoint_liveness;
    delete from public.ueba_sync_state; delete from public.ueba_anomaly_results;
    delete from public.file_events; delete from public.print_events;`);
}

// All seven sources synced through `at`, enabled long ago.
async function markSynced(at = '2026-10-07T00:00:00Z') {
  for (const s of SOURCES) {
    // eslint-disable-next-line no-await-in-loop
    await db.query(`insert into public.ueba_sync_state (source, cursor_ts, cursor_id, enabled_at)
      values ($1, $2, gen_random_uuid(), '2026-08-01T00:00:00Z') on conflict (source) do update set cursor_ts = excluded.cursor_ts`, [s, at]);
  }
}

const HIST = daysBetween('2026-09-20', '2026-10-01'); // 12 days with activity
async function history(user = ALICE, device = null) {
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

before(async () => {
  ({ db } = await createMigratedDb());
  client = makeRpcClient(db);
  endpoint = await createEndpoint(db);
});
after(async () => { await db.close(); });
beforeEach(reset);

describe('migrations 0049 / 0050', () => {
  test('numbering follows 0048 and is unique', () => {
    const files = migrationFiles();
    assert.ok(files.includes('0049_ueba_daily_observation.sql'));
    assert.ok(files.includes('0050_ueba_detection_access.sql'));
    assert.equal(new Set(files.map((f) => f.slice(0, 4))).size, files.length);
    assert.ok(files.indexOf('0049_ueba_daily_observation.sql') > files.indexOf('0048_ueba_persistent_anomalies.sql'));
  });

  test('new functions are service-role only', async () => {
    for (const sig of [
      'public.ueba_daily_observation(text, date, text, jsonb, integer, integer, timestamptz, integer)',
      'public.ueba_sync_status()',
    ]) {
      for (const role of ['anon', 'authenticated']) {
        assert.equal((await db.query(`select has_function_privilege('${role}', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, false, `${role} ${sig}`);
      }
      assert.equal((await db.query(`select has_function_privilege('service_role', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, true, sig);
    }
  });

  test('0050: detection tables are readable only by admin / auditor / super_admin (with the MFA mandate)', async () => {
    for (const t of ['ueba_anomaly_results', 'ueba_persistent_anomalies', 'ueba_persistent_anomaly_members']) {
      const pol = (await db.query(`select policyname, qual from pg_policies where tablename = $1`, [t])).rows;
      assert.equal(pol.length, 1, t);
      assert.match(pol[0].policyname, /admin\/auditor\/super_admin/);
      assert.match(pol[0].qual, /current_user_role/);
      assert.match(pol[0].qual, /read_only|admin/);
      assert.doesNotMatch(pol[0].qual, /^\(?session_meets_role_requirements\(\)\)?$/);
      assert.match(pol[0].qual, /session_meets_role_requirements/);
      for (const priv of ['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) {
        assert.equal((await db.query(`select has_table_privilege('authenticated', 'public.${t}', '${priv}') as ok`)).rows[0].ok, false, `${t} ${priv}`);
      }
    }
  });
});

describe('ueba_daily_observation: counting rules', () => {
  test('counts per metric for one day; sub-metric keys never mix', async () => {
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 4, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', app: 'word.exe' });
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 2, category: 'file_access', type: 'file.copy', loc: 'usb', ext: 'pdf' });
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 3, category: 'application_usage', type: 'screen_text.detected', app: 'Excel.EXE ', source: 'screen_text_events' });
    await addEvents(db, { user: ALICE, day: '2026-09-24', count: 9, category: 'file_access' }); // another day
    await addEvents(db, { user: BOB, day: '2026-09-25', count: 7, category: 'file_access' }); // another user
    const f = await daily(ALICE, '2026-09-25');
    assert.equal(f.event_count, 9);
    assert.equal(val(f, 'overall_activity', 'total'), 9);
    assert.equal(val(f, 'overall_activity', 'category:file_access'), 6);
    assert.equal(val(f, 'file_access', 'total'), 6);
    assert.equal(val(f, 'file_access', 'type:docx'), 4);
    assert.equal(val(f, 'file_access', 'type:pdf'), 2);
    assert.equal(val(f, 'file_access', 'operation:create'), 4);
    assert.equal(val(f, 'file_access', 'location:usb'), 2);
    assert.equal(val(f, 'file_access', 'distinct_types'), 2);
    // app names are trimmed and lower-cased, as in the baseline
    assert.equal(val(f, 'application_usage', 'app:excel.exe'), 3);
    assert.equal(val(f, 'application_usage', 'app:word.exe'), 4);
    assert.equal(val(f, 'application_usage', 'distinct_apps'), 2);
    assert.equal(val(f, 'application_usage', 'total'), 7);
    // the same label under another activity type is a different metric
    assert.equal(val(f, 'daily_activity', 'category:file_access'), 6);
  });

  test('events with a guessed timestamp are excluded and counted; duplicates cannot exist', async () => {
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 5 });
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 3, flags: ['timestamp_missing'] });
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 2, flags: ['timestamp_future', 'user_unresolved'] });
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 1, flags: ['pre_ueba', 'device_unknown'] }); // not a timestamp problem: kept
    const f = await daily(ALICE, '2026-09-25');
    assert.equal(f.event_count, 6);
    assert.equal(f.excluded_bad_timestamp, 5);
    assert.equal(val(f, 'overall_activity', 'total'), 6);
    await assert.rejects(
      db.query(`insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id)
        select user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id from public.ueba_events limit 1`),
      /unique|duplicate/i,
    );
  });

  test('unresolved identities never reach a user', async () => {
    await addEvents(db, { user: null, day: '2026-09-25', count: 5 });
    const f = await daily(ALICE, '2026-09-25');
    assert.equal(f.event_count, 0);
    assert.equal(f.user_known, false);
  });

  test('local-day boundaries, including both DST changes in America/New_York', async () => {
    const at = (iso) => addEventAt(db, { user: ALICE, at: iso });
    // spring forward: 2026-03-08 is 23 hours long (05:00Z .. 04:00Z next day)
    await at('2026-03-08T04:59:59Z'); // Mar 7 23:59:59 EST
    await at('2026-03-08T05:00:00Z'); // Mar 8 00:00:00 EST
    await at('2026-03-09T03:59:59Z'); // Mar 8 23:59:59 EDT
    await at('2026-03-09T04:00:00Z'); // Mar 9 00:00:00 EDT
    const spring = await daily(ALICE, '2026-03-08', { p_tz: 'America/New_York', p_now: '2026-04-01T00:00:00Z' });
    assert.equal(iso(spring.day_start), iso('2026-03-08T05:00:00Z'));
    assert.equal(iso(spring.day_end), iso('2026-03-09T04:00:00Z'));
    assert.equal(spring.event_count, 2);
    // fall back: 2026-11-01 is 25 hours long (04:00Z .. 05:00Z next day)
    await at('2026-11-01T03:59:59Z'); // Oct 31 23:59:59 EDT
    await at('2026-11-01T04:00:00Z');
    await at('2026-11-02T04:59:59Z'); // Nov 1 23:59:59 EST
    await at('2026-11-02T05:00:00Z'); // Nov 2 00:00:00 EST
    const fall = await daily(ALICE, '2026-11-01', { p_tz: 'America/New_York', p_now: '2026-12-01T00:00:00Z' });
    assert.equal(iso(fall.day_end), iso('2026-11-02T05:00:00Z'));
    assert.equal(Date.parse(fall.day_end) - Date.parse(fall.day_start), 25 * 3600 * 1000);
    assert.equal(fall.event_count, 2);
  });

  test('a day that has not ended is reported incomplete', async () => {
    const f = await daily(ALICE, '2026-10-06'); // NOW is noon on Oct 6
    assert.equal(f.day_complete, false);
    const g = await daily(ALICE, '2026-10-05');
    assert.equal(g.day_complete, true);
    const settled = await daily(ALICE, '2026-10-05', { p_now: '2026-10-05T23:00:00Z' });
    assert.equal(settled.day_complete, false);
  });

  test('bad input is refused, not guessed', async () => {
    for (const bad of [
      { p_tz: 'Not/AZone' }, { p_day: '1999-01-01' }, { p_user_id: '' }, { p_min_live_hours: 0 },
      { p_lookback_days: 91 }, { p_settle_seconds: -1 }, { p_keys: { not: 'an array' } },
    ]) {
      const r = await client.rpc('ueba_daily_observation', {
        p_user_id: ALICE, p_day: '2026-09-25', p_tz: 'UTC', p_keys: null, p_min_live_hours: 4,
        p_lookback_days: 30, p_now: NOW.toISOString(), p_settle_seconds: 0, ...bad,
      });
      assert.equal(r.error && r.error.code, '22023', JSON.stringify(bad));
    }
  });

  test('late events are reported, never silently mixed in', async () => {
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 3 });
    await db.query(`update public.ueba_events set created_at = '2026-09-26T00:30:00Z'`); // 30 min after day end
    assert.equal((await daily(ALICE, '2026-09-25', { p_settle_seconds: 3600 })).late_event_count, 0);
    assert.equal((await daily(ALICE, '2026-09-25', { p_settle_seconds: 600 })).late_event_count, 3);
  });
});

describe('zero activity versus missing evidence', () => {
  test('a day with no events and no heartbeat has no evidence; with heartbeats a zero is real', async () => {
    await addEvents(db, { user: ALICE, day: '2026-09-24', count: 2, device: endpoint });
    const quiet = await daily(ALICE, '2026-09-25');
    assert.equal(quiet.evidence.any_events, false);
    assert.equal(quiet.evidence.live, false);
    assert.ok(quiet.metrics.length === 0 || quiet.metrics.every((m) => m.evidence === false));

    await addLiveness(db, endpoint, ['2026-09-25'], { hours: 6 });
    const monitored = await daily(ALICE, '2026-09-25', { p_keys: [{ activity_type: 'file_access', metric_key: 'total' }] });
    assert.equal(monitored.evidence.live, true);
    const m = monitored.metrics.find((x) => x.metric_key === 'total' && x.activity_type === 'file_access');
    assert.deepEqual([m.observed_value, m.evidence], [0, true]);

    // heartbeats on a device the user was never seen on prove nothing
    const other = await createEndpoint(db);
    await addLiveness(db, other, ['2026-09-26'], { hours: 24 });
    const stranger = await daily(ALICE, '2026-09-26');
    assert.equal(stranger.evidence.live, false);
  });

  test('clipboard and customer-profile zeros need their own evidence', async () => {
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 5, device: endpoint });
    await addLiveness(db, endpoint, ['2026-09-25'], { hours: 24, clip: false });
    const keys = [{ activity_type: 'clipboard_activity', metric_key: 'total' }, { activity_type: 'customer_profile_access', metric_key: 'total' }, { activity_type: 'daily_activity', metric_key: 'total' }];
    const f = await daily(ALICE, '2026-09-25', { p_keys: keys });
    const ev = (t) => f.metrics.find((m) => m.activity_type === t && m.metric_key === 'total').evidence;
    assert.equal(ev('daily_activity'), true);
    assert.equal(ev('clipboard_activity'), false); // policy not shown effective
    assert.equal(ev('customer_profile_access'), false); // no upstream feed
    await addLiveness(db, endpoint, ['2026-09-25'], { hours: 24, clip: true });
    await db.query(`update public.ueba_endpoint_liveness set clipboard_monitored = true`);
    assert.equal((await daily(ALICE, '2026-09-25', { p_keys: keys })).metrics.find((m) => m.activity_type === 'clipboard_activity').evidence, true);
    // the profile feed delivered for SOMEONE that day -> a zero for this user is observed
    await addEvents(db, { user: BOB, day: '2026-09-25', count: 1, category: 'customer_profile_access', type: 'customer_profile.view', source: 'customer_profile_events' });
    assert.equal((await daily(ALICE, '2026-09-25', { p_keys: keys })).metrics.find((m) => m.activity_type === 'customer_profile_access').evidence, true);
  });
});

describe('equivalence with the baseline engine', () => {
  test('daily observations reproduce every baseline mean and standard deviation (top-N folding included)', async () => {
    await history();
    await hours.setWorkingHours('org', null, { tz: 'UTC', workdays: [1, 2, 3, 4, 5], start: '09:00', end: '17:00' }, { client });
    const config = { ...loadConfig(), topN: 2, minRecalcSeconds: 0 };
    const b = await svc.createBaseline(ALICE, o({ config }));
    assert.equal(b.status, 'ready');
    const readyModules = b.modules.filter((m) => m.status === 'ready').map((m) => m.activity_type);
    assert.ok(readyModules.includes('clipboard_activity') && readyModules.includes('after_hours_activity') && readyModules.includes('daily_activity'), JSON.stringify(b.modules.map((m) => [m.module, m.status])));
    assert.ok(b.statistics.some((s) => s.metric_key === 'app:__other__'), 'folding must be exercised');

    const keys = b.statistics.map((s) => ({ activity_type: s.activity_type, metric_key: s.metric_key }));
    const core = new Set(['overall_activity', 'application_usage', 'file_access']);
    const perDay = new Map();
    for (const day of daysBetween('2026-09-20', '2026-10-05')) {
      // eslint-disable-next-line no-await-in-loop
      perDay.set(day, await daily(ALICE, day, { p_keys: keys }));
    }
    let checked = 0;
    for (const s of b.statistics) {
      const series = [];
      for (const f of perDay.values()) {
        const m = f.metrics.find((x) => x.activity_type === s.activity_type && x.metric_key === s.metric_key);
        if (!m) continue; // daily_share: no scheduled events that day
        assert.equal(m.in_baseline, true);
        if (core.has(s.activity_type) || m.evidence) series.push(Number(m.observed_value));
      }
      assert.equal(series.length, s.sample_count, `${s.activity_type}/${s.metric_key} sample count`);
      const mean = series.reduce((a, c) => a + c, 0) / series.length;
      assert.ok(Math.abs(mean - s.baseline_mean) < 1e-5, `${s.activity_type}/${s.metric_key} mean ${mean} vs ${s.baseline_mean}`);
      assert.ok(Math.abs(sd(series) - s.baseline_standard_deviation) < 1e-5, `${s.activity_type}/${s.metric_key} sd`);
      checked += 1;
    }
    assert.ok(checked > 30, `only ${checked} metrics compared`);
    // keys the baseline never kept are reported as not in the baseline, never scored
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 2, category: 'file_access', type: 'file.rename', loc: 'cloud', ext: 'zzz' });
    const f = await daily(ALICE, '2026-09-25', { p_keys: keys });
    const stray = f.metrics.filter((m) => !m.in_baseline);
    assert.ok(stray.some((m) => m.metric_key === 'operation:rename'));
  });
});

describe('getDailyObservations (service)', () => {
  async function readyBaseline() {
    await history(ALICE, endpoint);
    await markSynced();
    return svc.createBaseline(ALICE, o({ config: { ...loadConfig(), minRecalcSeconds: 0 } }));
  }
  const NOW2 = new Date('2026-10-08T12:00:00Z'); // baseline window ended Oct 6 00:00Z

  test('no baseline / not ready are reported, not guessed', async () => {
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }))).status, 'no_baseline');
    await addEvents(db, { user: ALICE, day: '2026-10-01', count: 3 });
    await svc.createBaseline(ALICE, o());
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }))).status, 'baseline_not_ready');
  });

  test('a completed day outside the baseline window yields scoreable observations the adapter accepts', async () => {
    await readyBaseline();
    await addEvents(db, { user: ALICE, day: '2026-10-06', count: 40, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device: endpoint });
    const r = await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }));
    assert.equal(r.status, 'ok');
    assert.equal(iso(r.window.start), '2026-10-06T00:00:00.000Z');
    const total = r.metrics.find((m) => m.scoreable && m.observation.activityType === 'file_access' && m.observation.metricKey === 'total');
    assert.equal(total.observation.observedValue, 40);
    assert.equal(total.observation.userId, ALICE);
    // the real adapter takes it unchanged
    const scored = await scoreBaselineObservation(supabaseOverDb(db), total.observation, { now: NOW2 });
    assert.equal(scored.scored, true);
    assert.equal(scored.statistical.statistical_status, 'VALID');
    assert.equal(scored.anomaly.anomaly_level, 'ANOMALOUS'); // 40 file events vs a baseline of ~5/day
    // every metric accounted for: scoreable, or with a reason
    for (const m of r.metrics) assert.ok(m.scoreable || m.reason, JSON.stringify(m));
  });

  test('identical inputs give identical output (reruns do not change the day)', async () => {
    await readyBaseline();
    await addEvents(db, { user: ALICE, day: '2026-10-06', count: 5, device: endpoint });
    const a = await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }));
    const b = await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }));
    assert.deepEqual(a, b);
  });

  test('incomplete, settling and baseline-covered days are never observed', async () => {
    await readyBaseline();
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-08', o({ now: NOW2 }))).status, 'day_not_complete'); // today
    // yesterday ended 12h ago: complete with the default 1h settle, not with 13h
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-07', o({ now: NOW2 }))).status, 'ok');
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-07', o({ now: NOW2, config: { settleSeconds: 13 * 3600 } }))).status, 'day_not_complete');
    // a day the baseline was built from
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-01', o({ now: NOW2 }))).status, 'day_inside_baseline');
  });

  test('a quiet day without evidence is not a zero; with heartbeats it is', async () => {
    await readyBaseline();
    const r = await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }));
    assert.equal(r.status, 'ok');
    assert.equal(r.metrics.filter((m) => m.scoreable).length, 0);
    assert.ok(r.metrics.every((m) => m.reason === 'no_evidence' || m.reason === 'not_applicable'));
    await addLiveness(db, endpoint, ['2026-10-06'], { hours: 8 });
    const z = await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }));
    const total = z.metrics.find((m) => m.scoreable && m.observation.activityType === 'file_access' && m.observation.metricKey === 'total');
    assert.equal(total.observation.observedValue, 0);
  });

  test('an event stream that has not caught up is not "zero activity"', async () => {
    await readyBaseline();
    await db.query(`delete from public.ueba_sync_state where source = 'print_events'`);
    assert.deepEqual((await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }))).sync, { ok: false, reason: 'sync_never_ran', source: 'print_events' });
    await markSynced();
    await db.query(`update public.ueba_sync_state set last_error = 'boom' where source = 'file_events'`);
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }))).sync.reason, 'sync_error');
    await db.query(`update public.ueba_sync_state set last_error = null`);
    // an unsynced source row from the day itself
    await seed(db, endpoint, { user: 'ACME\\Alice', at: '2026-10-06T09:00:00Z' });
    await db.query(`update public.file_events set synced_at = '2026-10-06T09:00:05Z'`);
    await db.query(`update public.ueba_sync_state set cursor_ts = '2026-10-06T08:00:00Z'`);
    const behind = await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }));
    assert.equal(behind.status, 'sync_incomplete');
    assert.equal(behind.sync.reason, 'sync_behind');
    assert.equal(behind.metrics.length, 0);
    // days before the sync was ever enabled are not covered
    await markSynced();
    await db.query(`update public.ueba_sync_state set enabled_at = '2026-12-01T00:00:00Z'`);
    assert.equal((await obs.getDailyObservations(ALICE, '2026-10-06', o({ now: NOW2 }))).sync.reason, 'before_sync_coverage');
  });

  test('bad input is a caller error', async () => {
    await assert.rejects(obs.getDailyObservations('', '2026-10-06', o()), /userId/);
    await assert.rejects(obs.getDailyObservations(ALICE, '2026-02-30', o()), /day must be/);
    await assert.rejects(obs.getDailyObservations(ALICE, "2026-10-06'; drop", o()), /day must be/);
  });

  test('database failure surfaces (the caller retries) instead of being swallowed', async () => {
    await readyBaseline();
    const broken = { rpc: async (fn, a) => (fn === 'ueba_daily_observation' ? { data: null, error: { message: 'connection reset', code: '08006' } } : client.rpc(fn, a)) };
    await assert.rejects(obs.getDailyObservations(ALICE, '2026-10-06', { client: broken, now: NOW2 }), /connection reset/);
  });
});

describe('listEligibleDays', () => {
  const row = (end, tz = 'UTC') => ({ observation_window: { end, tz } });
  test('starts at the baseline end, stops before the day in progress (after settle)', () => {
    const r = row('2026-10-06T00:00:00Z');
    assert.deepEqual(obs.listEligibleDays(r, new Date('2026-10-09T00:30:00Z'), { settleSeconds: 3600 }).days, ['2026-10-06', '2026-10-07']);
    assert.deepEqual(obs.listEligibleDays(r, new Date('2026-10-09T00:30:00Z'), { settleSeconds: 0 }).days, ['2026-10-06', '2026-10-07', '2026-10-08']);
    assert.deepEqual(obs.listEligibleDays(r, new Date('2026-10-06T12:00:00Z'), { settleSeconds: 0 }).days, []);
  });
  test('respects the time zone, the day limit and the resume point', () => {
    const r = row('2026-10-05T19:00:00Z', 'Asia/Karachi'); // local midnight of Oct 6
    const now = new Date('2026-10-20T00:00:00Z');
    const first = obs.listEligibleDays(r, now, { settleSeconds: 0, maxDays: 3 });
    assert.deepEqual(first.days, ['2026-10-06', '2026-10-07', '2026-10-08']);
    assert.equal(first.truncated, true);
    assert.deepEqual(obs.listEligibleDays(r, now, { settleSeconds: 0, maxDays: 2, after: '2026-10-08' }).days, ['2026-10-09', '2026-10-10']);
    assert.deepEqual(obs.listEligibleDays(r, now, { settleSeconds: 0, maxDays: 5, after: '2020-01-01' }).days[0], '2026-10-06');
  });
  test('no baseline window, no days', () => {
    assert.deepEqual(obs.listEligibleDays(null, NOW), { days: [], truncated: false });
  });
  test('config defaults are sane and bad env values fall back', () => {
    assert.equal(loadObservationConfig({}).settleSeconds, 3600);
    assert.equal(loadObservationConfig({ UEBA_OBSERVATION_SETTLE_SECONDS: '-5' }).settleSeconds, 3600);
    assert.equal(loadObservationConfig({ UEBA_OBSERVATION_SETTLE_SECONDS: '900' }).settleSeconds, 900);
    assert.equal(loadObservationConfig({ UEBA_OBSERVATION_MAX_DAYS: 'abc' }).maxDays, 14);
  });
  test('calendar helpers', () => {
    assert.equal(obs.addDays('2026-02-28', 1), '2026-03-01');
    assert.equal(obs.addDays('2026-01-01', -1), '2025-12-31');
    assert.equal(obs.isValidDay('2026-02-29'), false);
    assert.equal(obs.isValidDay('2028-02-29'), true);
    assert.equal(obs.localDate('2026-03-08T04:30:00Z', 'America/New_York'), '2026-03-07');
    assert.equal(obs.daysBetween('2026-10-01', '2026-10-06'), 5);
  });
});
