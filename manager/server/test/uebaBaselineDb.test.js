// UEBA baselines against the REAL migrated schema (PGlite, every migration
// through 0045): the SQL aggregation, persistence, sufficiency rules,
// recalculation, data quality and the refresh scheduler. The real service,
// repository and SQL functions run; nothing touches a shared database.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient, seed } = require('./helpers/uebaDb');
const { addEvents, addDays, daysBetween } = require('./helpers/uebaBaselineDb');
const svc = require('../src/lib/ueba/baseline/service');
const { refreshDueBaselines } = require('../src/lib/ueba/baseline/scheduler');
const { loadConfig } = require('../src/lib/ueba/baseline/config');
const { syncAll } = require('../src/lib/ueba/sync');

const NOW = new Date('2026-10-06T12:00:00.000Z');
const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';

let db; let client; let endpoint;
const o = (extra = {}) => ({ client, now: NOW, ...extra });
const count = async (sql, p = []) => Number((await db.query(sql, p)).rows[0].n);
const stat = (b, type, key) => b.statistics.find((s) => s.activity_type === type && s.metric_key === key);
const keys = (b, type) => b.statistics.filter((s) => s.activity_type === type).map((s) => s.metric_key);
const near = (a, b, eps = 1e-6) => assert.ok(Math.abs(a - b) < eps, `${a} !~ ${b}`);

async function reset() {
  await db.exec('delete from public.ueba_baseline_stats; delete from public.ueba_user_baselines; delete from public.ueba_events; delete from public.ueba_sync_state;');
  for (const t of ['file_events', 'print_events', 'browser_upload_events', 'pii_scan_events', 'phishing_url_events', 'clipboard_events', 'screen_text_events']) {
    await db.exec(`delete from public.${t}`);
  }
}

// The reference scenario. Ten active days (Sep 20-29), the same mix each day,
// window Sep 6 - Oct 5 (30 days), first event Sep 20 => 16 observed days.
// Daily totals: 10 on 10 days, 0 on 6 days => mean 6.25, sample sd 5 exactly.
const MIX = [
  { count: 6, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx' },
  { count: 3, category: 'application_usage', type: 'screen_text.detected', app: 'excel.exe', source: 'screen_text_events' },
  { count: 1, category: 'clipboard_activity', type: 'clipboard.copy', app: 'chrome.exe', source: 'clipboard_events' },
];
const ACTIVE = daysBetween('2026-09-20', '2026-09-29');
const seedAlice = () => addDays(db, ALICE, ACTIVE, MIX);

before(async () => {
  ({ db } = await createMigratedDb());
  client = makeRpcClient(db);
  endpoint = await createEndpoint(db);
});
after(async () => { await db.close(); });
beforeEach(reset);

describe('migration 0045 (core baselines)', () => {
  test('applies on top of the existing schema (0046 builds on it next)', () => {
    const files = migrationFiles();
    assert.ok(files.includes('0045_ueba_baselines.sql'));
    assert.ok(files.indexOf('0045_ueba_baselines.sql') > files.indexOf('0044_ueba_foundation.sql'));
  });

  test('creates both tables, their indexes and the functions', async () => {
    const idx = (await db.query(`select indexname from pg_indexes where tablename in ('ueba_user_baselines','ueba_baseline_stats')`)).rows.map((r) => r.indexname);
    for (const i of ['ueba_user_baselines_user_unique', 'ueba_user_baselines_next_refresh_idx', 'ueba_baseline_stats_lookup_idx']) {
      assert.ok(idx.includes(i), `missing index ${i}`);
    }
    const fns = (await db.query(`select proname from pg_proc where proname like 'ueba_baseline_%'`)).rows.map((r) => r.proname);
    for (const f of ['ueba_baseline_aggregate', 'ueba_baseline_store', 'ueba_baseline_get', 'ueba_baseline_candidates']) {
      assert.ok(fns.includes(f), `missing function ${f}`);
    }
  });

  test('RLS on; no client role can write; functions are service-role only', async () => {
    for (const t of ['ueba_user_baselines', 'ueba_baseline_stats']) {
      assert.equal((await db.query(`select relrowsecurity from pg_class where relname = $1`, [t])).rows[0].relrowsecurity, true);
      for (const role of ['anon', 'authenticated']) {
        for (const priv of ['INSERT', 'UPDATE', 'DELETE']) {
          assert.equal((await db.query(`select has_table_privilege($1, $2, $3) as ok`, [role, `public.${t}`, priv])).rows[0].ok, false, `${role} ${priv} ${t}`);
        }
      }
    }
    const sig = 'public.ueba_baseline_aggregate(text, timestamptz, integer, text, integer)';
    assert.equal((await db.query(`select has_function_privilege('authenticated', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, false);
    assert.equal((await db.query(`select has_function_privilege('anon', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, false);
    assert.equal((await db.query(`select has_function_privilege('service_role', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, true);
  });

  test('the window query is served by the (user_id, occurred_at) index', async () => {
    await seedAlice();
    await db.exec('set enable_seqscan = off');
    const plan = (await db.query(
      `explain select 1 from public.ueba_events where user_id = 'acme\\alice' and occurred_at >= '2026-09-06' and occurred_at < '2026-10-06'`)).rows
      .map((r) => r['QUERY PLAN']).join('\n');
    await db.exec('set enable_seqscan = on');
    assert.match(plan, /Index (Only )?Scan using ueba_events_user_\w*time_idx/);
    assert.match(plan, /Index Cond: \(\(user_id = .*occurred_at >= .*occurred_at </s);
    assert.doesNotMatch(plan, /Seq Scan/);
  });
});

describe('user baseline', () => {
  test('valid user: header describes the baseline', async () => {
    await seedAlice();
    const b = await svc.createBaseline('ACME\\Alice', o());
    assert.equal(b.user_id, ALICE);
    assert.equal(b.status, 'ready');
    assert.equal(b.status_reason, null);
    assert.equal(b.sample_count, 100);
    assert.equal(b.active_days, 10);
    assert.equal(b.observed_days, 16);
    assert.equal(b.window_days, 30);
    assert.equal(b.tz, 'UTC');
    assert.equal(b.revision, 1);
    assert.equal(new Date(b.observation_start).toISOString(), '2026-09-06T00:00:00.000Z');
    assert.equal(new Date(b.observation_end).toISOString(), '2026-10-06T00:00:00.000Z');
    assert.equal(new Date(b.calculated_at).toISOString(), NOW.toISOString());
    assert.equal(new Date(b.next_refresh_at).toISOString(), '2026-10-07T12:00:00.000Z');
    assert.equal(new Date(b.first_event_at).toISOString().slice(0, 10), '2026-09-20');
    assert.equal(new Date(b.last_event_at).toISOString().slice(0, 10), '2026-09-29');
    assert.deepEqual(b.thresholds, { min_events: 50, min_active_days: 5, min_observed_days: 10, top_n: 20 });
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 1);
  });

  test('first baseline: created once; a second create is a conflict', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o());
    await assert.rejects(svc.createBaseline(ALICE, o()), svc.BaselineConflictError);
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 1);
  });

  test('insufficient data: header kept, no statistics manufactured', async () => {
    await addDays(db, ALICE, daysBetween('2026-10-01', '2026-10-03'), [{ count: 5, category: 'file_access', loc: 'desktop', ext: 'docx' }]);
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'insufficient_data');
    assert.match(b.status_reason, /too_few_events/);
    assert.match(b.status_reason, /observation_period_too_short/);
    assert.equal(b.sample_count, 15);
    assert.deepEqual(b.statistics, []);
    assert.equal(await count('select count(*) n from public.ueba_baseline_stats'), 0);
    // sooner re-check than a complete baseline
    assert.equal(new Date(b.next_refresh_at).toISOString(), '2026-10-06T18:00:00.000Z');
  });

  test('enough events but too few distinct active days is still insufficient', async () => {
    // 100 events on only 2 days, spread over a 16-day observation period
    await addDays(db, ALICE, ['2026-09-20', '2026-10-02'], [{ count: 50, category: 'file_access', loc: 'desktop', ext: 'docx' }]);
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'insufficient_data');
    assert.equal(b.status_reason, 'too_few_active_days');
  });

  test('inactive user: known to UEBA but nothing in the window', async () => {
    await addDays(db, ALICE, daysBetween('2026-07-01', '2026-07-20'), [{ count: 10, category: 'file_access', loc: 'desktop', ext: 'docx' }]);
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'inactive');
    assert.equal(b.status_reason, 'no_events_in_window');
    assert.equal(b.sample_count, 0);
    assert.deepEqual(b.statistics, []);
  });

  test('a user active only today (in-progress day) is insufficient, not inactive', async () => {
    await addEvents(db, { user: ALICE, day: '2026-10-06', hour: 8, count: 30, category: 'file_access', loc: 'desktop', ext: 'docx' });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'insufficient_data');
    assert.equal(b.status_reason, 'no_complete_day_yet');
  });

  test('the in-progress day never enters the statistics', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-10-06', hour: 8, count: 500, category: 'file_access', loc: 'desktop', ext: 'docx' });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.sample_count, 100);
    near(stat(b, 'overall_activity', 'total').baseline_mean, 6.25);
  });

  test('a user never seen in the event stream is not found and nothing is persisted', async () => {
    await seedAlice();
    await assert.rejects(svc.createBaseline('acme\\nobody', o()), svc.BaselineNotFoundError);
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 0);
  });

  test('newly created user: measured from their first day, not diluted by earlier days', async () => {
    // first event 10 days before the window ends; 10 events/day
    await addDays(db, ALICE, daysBetween('2026-09-26', '2026-10-05'), [{ count: 10, category: 'file_access', loc: 'desktop', ext: 'docx' }]);
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'ready');
    assert.equal(b.observed_days, 10);
    near(stat(b, 'overall_activity', 'total').baseline_mean, 10);
    near(stat(b, 'overall_activity', 'total').baseline_standard_deviation, 0);
    assert.equal(stat(b, 'overall_activity', 'total').sample_count, 10);
  });

  test('missing or blank user ids are rejected before any query', async () => {
    for (const bad of [undefined, null, '', '   ', 'system', 'NT AUTHORITY\\SYSTEM']) {
      await assert.rejects(svc.createBaseline(bad, o()), svc.UebaInputError, String(bad));
    }
  });

  test('events without a user (unresolved) never count toward anyone', async () => {
    await seedAlice();
    await addEvents(db, { user: null, day: '2026-09-25', count: 400, category: 'file_access', loc: 'desktop', ext: 'docx' });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.sample_count, 100);
  });

  test('no cross-user leakage: each baseline is built from that user alone', async () => {
    await seedAlice();
    await addDays(db, BOB, daysBetween('2026-09-10', '2026-09-30'), [{ count: 4, category: 'file_access', loc: 'removable', ext: 'zip' }]);
    const a = await svc.createBaseline(ALICE, o());
    const b = await svc.createBaseline(BOB, o());
    assert.equal(a.sample_count, 100);
    assert.equal(b.sample_count, 84);
    assert.ok(!keys(a, 'file_access').includes('type:zip'));
    assert.ok(!keys(b, 'file_access').includes('type:docx'));
    assert.equal(await count(`select count(*) n from public.ueba_baseline_stats where user_id = $1 and baseline_id <> (select baseline_id from public.ueba_user_baselines where user_id = $1)`, [ALICE]), 0);
  });

  test('statistics cannot be attached to another user\'s baseline (foreign key)', async () => {
    await seedAlice();
    const a = await svc.createBaseline(ALICE, o());
    await assert.rejects(db.query(
      `insert into public.ueba_baseline_stats (baseline_id, user_id, activity_type, metric_key, baseline_mean, sample_count, event_count, active_days, max_daily, p95_daily)
       values ($1, $2, 'file_access', 'forged', 1, 1, 1, 1, 1, 1)`, [a.baseline_id, BOB]));
  });
});

describe('recalculation and refresh', () => {
  test('replaces the baseline in place: same id, revision bumped, one row, no stale statistics', async () => {
    await seedAlice();
    const first = await svc.createBaseline(ALICE, o());
    assert.ok(stat(first, 'application_usage', 'app:excel.exe'));

    // new behaviour arrives; the old application is gone from the window
    await db.exec(`delete from public.ueba_events where application_name = 'excel.exe'`);
    await addDays(db, ALICE, daysBetween('2026-09-30', '2026-10-05'), [{ count: 2, category: 'application_usage', type: 'screen_text.detected', app: 'word.exe', source: 'screen_text_events' }]);

    const later = new Date('2026-10-07T12:00:00.000Z');
    const again = await svc.recalculateBaseline(ALICE, o({ now: later }));
    assert.equal(again.baseline_id, first.baseline_id);
    assert.equal(again.revision, 2);
    assert.equal(new Date(again.calculated_at).toISOString(), later.toISOString());
    assert.equal(new Date(again.observation_end).toISOString(), '2026-10-07T00:00:00.000Z');
    assert.ok(!stat(again, 'application_usage', 'app:excel.exe'), 'stale application statistics must not survive');
    assert.ok(stat(again, 'application_usage', 'app:word.exe'));
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 1);
    assert.equal(await count('select count(*) n from public.ueba_baseline_stats where baseline_id = $1', [first.baseline_id]), again.statistics.length);
  });

  test('recalculation keeps the stored window and time zone unless overridden', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o({ windowDays: 14, tz: 'Asia/Karachi' }));
    const kept = await svc.recalculateBaseline(ALICE, o({ now: new Date('2026-10-07T12:00:00Z') }));
    assert.equal(kept.window_days, 14);
    assert.equal(kept.tz, 'Asia/Karachi');
    const changed = await svc.recalculateBaseline(ALICE, o({ now: new Date('2026-10-08T12:00:00Z'), windowDays: 45 }));
    assert.equal(changed.window_days, 45);
    assert.equal(changed.tz, 'Asia/Karachi');
  });

  test('the observation window is configurable and changes the result', async () => {
    await seedAlice();
    const wide = await svc.createBaseline(ALICE, o({ windowDays: 90 }));
    assert.equal(wide.window_days, 90);
    assert.equal(wide.sample_count, 100);
    const narrow = await svc.recalculateBaseline(ALICE, o({ now: new Date('2026-10-06T12:02:00Z'), windowDays: 7 }));
    // Sep 29 - Oct 5 holds only the last active day (10 events): too little
    assert.equal(narrow.sample_count, 10);
    assert.equal(narrow.status, 'insufficient_data');
    assert.deepEqual(narrow.statistics, []);
  });

  test('a ready baseline that stops being ready loses its statistics', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o());
    const much = new Date('2026-12-30T12:00:00Z'); // every event is now outside the 30-day window
    const b = await svc.recalculateBaseline(ALICE, o({ now: much }));
    assert.equal(b.status, 'inactive');
    assert.equal(await count('select count(*) n from public.ueba_baseline_stats'), 0);
  });

  test('recalculating a user with no baseline is not found (create is separate)', async () => {
    await seedAlice();
    await assert.rejects(svc.recalculateBaseline(ALICE, o()), svc.BaselineNotFoundError);
  });

  test('cooldown: an immediate second recalculation is refused, then allowed', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o());
    await assert.rejects(
      svc.recalculateBaseline(ALICE, o({ now: new Date(NOW.getTime() + 10000) })),
      (e) => e instanceof svc.BaselineCooldownError && e.retryAfterSeconds === 50);
    const ok = await svc.recalculateBaseline(ALICE, o({ now: new Date(NOW.getTime() + 61000) }));
    assert.equal(ok.revision, 2);
  });

  test('invalid options are rejected', async () => {
    await seedAlice();
    for (const windowDays of [0, 6, 91, 1.5, 'abc', -3]) {
      await assert.rejects(svc.createBaseline(ALICE, o({ windowDays })), svc.UebaInputError, String(windowDays));
    }
    await assert.rejects(svc.createBaseline(ALICE, o({ tz: 'not a zone' })), svc.UebaInputError);
    await assert.rejects(svc.createBaseline(ALICE, o({ tz: 'Mars/Olympus' })), svc.UebaInputError); // shaped fine, unknown to the database
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 0);
  });

  test('time zone moves the day boundaries', async () => {
    // 18:00 and 20:00 UTC on one day: one local day in UTC, two in Karachi (UTC+5, local midnight = 19:00 UTC)
    await addEvents(db, { user: ALICE, day: '2026-09-25', hour: 18, count: 30, category: 'file_access', loc: 'desktop', ext: 'docx' });
    await addEvents(db, { user: ALICE, day: '2026-09-25', hour: 20, count: 30, category: 'file_access', loc: 'desktop', ext: 'docx' });
    await addDays(db, ALICE, ['2026-09-20', '2026-09-21', '2026-09-22', '2026-09-23'], [{ count: 1, category: 'file_access', loc: 'desktop', ext: 'docx' }]);
    const utc = await svc.createBaseline(ALICE, o({ tz: 'UTC' }));
    const pk = await svc.recalculateBaseline(ALICE, o({ tz: 'Asia/Karachi', now: new Date('2026-10-06T12:02:00Z') }));
    assert.equal(utc.active_days, 5);
    assert.equal(pk.active_days, 6);
  });
});

describe('activity baseline', () => {
  test('normal event counts: exact mean and sample standard deviation over zero-filled days', async () => {
    await seedAlice();
    const b = await svc.createBaseline(ALICE, o());
    const t = stat(b, 'overall_activity', 'total');
    near(t.baseline_mean, 6.25); // 100 events / 16 days, not 10/day
    near(t.baseline_standard_deviation, 5);
    assert.equal(t.sample_count, 16);
    assert.equal(t.event_count, 100);
    assert.equal(t.active_days, 10);
    assert.equal(t.max_daily, 10);
    near(t.p95_daily, 10);
    assert.equal(t.share, null);
  });

  test('missing days count as zero (an average over active days only would be 10)', async () => {
    await seedAlice();
    const b = await svc.createBaseline(ALICE, o());
    const t = stat(b, 'overall_activity', 'total');
    assert.notEqual(t.baseline_mean, 10);
    assert.equal(t.sample_count - t.active_days, 6);
  });

  test('multiple activity categories, with shares that add up', async () => {
    await seedAlice();
    const b = await svc.createBaseline(ALICE, o());
    const cats = keys(b, 'overall_activity').filter((k) => k.startsWith('category:')).sort();
    assert.deepEqual(cats, ['category:application_usage', 'category:clipboard_activity', 'category:file_access']);
    near(stat(b, 'overall_activity', 'category:file_access').baseline_mean, 3.75);
    near(stat(b, 'overall_activity', 'category:file_access').baseline_standard_deviation, 3);
    near(stat(b, 'overall_activity', 'category:file_access').share, 0.6);
    const sum = cats.reduce((n, k) => n + stat(b, 'overall_activity', k).share, 0);
    near(sum, 1, 1e-4);
  });

  test('time-of-day blocks describe when activity happens (local time), nothing more', async () => {
    await seedAlice(); // everything at 10:xx
    const b = await svc.createBaseline(ALICE, o());
    const blocks = keys(b, 'overall_activity').filter((k) => k.startsWith('block:'));
    assert.deepEqual(blocks, ['block:06-12']);
    near(stat(b, 'overall_activity', 'block:06-12').share, 1);
    await addEvents(db, { user: ALICE, day: '2026-09-21', hour: 23, count: 10, category: 'file_access', loc: 'desktop', ext: 'docx' });
    const b2 = await svc.recalculateBaseline(ALICE, o({ now: new Date('2026-10-06T12:02:00Z') }));
    assert.ok(stat(b2, 'overall_activity', 'block:18-24'));
  });

  test('an extreme day is kept: outliers are history, not noise', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-09-26', hour: 3, count: 2000, category: 'file_access', loc: 'desktop', ext: 'docx' });
    const b = await svc.createBaseline(ALICE, o());
    const t = stat(b, 'overall_activity', 'total');
    assert.equal(t.event_count, 2100);
    assert.ok(t.max_daily >= 2000);
    assert.ok(t.baseline_standard_deviation > 100);
  });
});

describe('application baseline', () => {
  test('repeated use of one application, with relative usage and a daily distribution', async () => {
    await seedAlice();
    const b = await svc.createBaseline(ALICE, o());
    const x = stat(b, 'application_usage', 'app:excel.exe');
    near(x.baseline_mean, 1.875);
    near(x.baseline_standard_deviation, 1.5);
    assert.equal(x.event_count, 30);
    near(x.share, 0.75);
  });

  test('multiple applications: distinct count per day and totals', async () => {
    await seedAlice();
    const b = await svc.createBaseline(ALICE, o());
    assert.deepEqual(keys(b, 'application_usage').filter((k) => k.startsWith('app:')).sort(), ['app:chrome.exe', 'app:excel.exe']);
    near(stat(b, 'application_usage', 'distinct_apps').baseline_mean, 1.25); // 2 apps on 10 of 16 days
    near(stat(b, 'application_usage', 'total').baseline_mean, 2.5);
    near(stat(b, 'application_usage', 'app:chrome.exe').share, 0.25);
  });

  test('application names are case-insensitive', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-09-21', count: 4, category: 'application_usage', type: 'screen_text.detected', app: 'EXCEL.EXE', source: 'screen_text_events' });
    const b = await svc.createBaseline(ALICE, o());
    assert.ok(!keys(b, 'application_usage').includes('app:EXCEL.EXE'));
    assert.equal(stat(b, 'application_usage', 'app:excel.exe').event_count, 34);
  });

  test('unknown / missing application: application_usage events without a name are "__unknown__"; other events without one are not application use', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-09-22', count: 5, category: 'application_usage', type: 'screen_text.detected', app: null, source: 'screen_text_events' });
    await addEvents(db, { user: ALICE, day: '2026-09-22', count: 5, app: '   ', category: 'application_usage', type: 'screen_text.detected', source: 'screen_text_events' });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(stat(b, 'application_usage', 'app:__unknown__').event_count, 10);
    // the 60 file_access events (no application) did not become application observations
    assert.equal(stat(b, 'application_usage', 'total').event_count, 50);
    assert.ok(!keys(b, 'application_usage').includes('app:'));
  });

  test('bounded: only the top N applications are listed, the tail is folded into __other__', async () => {
    const apps = Array.from({ length: 30 }, (_, i) => `app${String(i).padStart(2, '0')}.exe`);
    for (const [i, app] of apps.entries()) {
      // eslint-disable-next-line no-await-in-loop
      await addDays(db, ALICE, daysBetween('2026-09-20', '2026-09-29'), [{ count: 30 - i, category: 'application_usage', type: 'screen_text.detected', app, source: 'screen_text_events' }]);
    }
    const b = await svc.createBaseline(ALICE, o());
    const listed = keys(b, 'application_usage').filter((k) => k.startsWith('app:'));
    assert.equal(listed.length, 21); // 20 + __other__
    assert.ok(listed.includes('app:__other__'));
    assert.ok(listed.includes('app:app00.exe'));
    assert.ok(!listed.includes('app:app29.exe'));
    // nothing lost: the folded tail adds up and shares still total 1
    const other = stat(b, 'application_usage', 'app:__other__');
    assert.equal(other.event_count, 10 * [20, 21, 22, 23, 24, 25, 26, 27, 28, 29].reduce((n, i) => n + (30 - i), 0));
    near(listed.reduce((n, k) => n + stat(b, 'application_usage', k).share, 0), 1, 1e-4); // shares are rounded to 6 places
  });

  test('the cap is configurable per calculation through server configuration', async () => {
    for (let i = 0; i < 6; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await addDays(db, ALICE, daysBetween('2026-09-20', '2026-09-29'), [{ count: 6 - i, category: 'application_usage', type: 'screen_text.detected', app: `a${i}.exe`, source: 'screen_text_events' }]);
    }
    const b = await svc.createBaseline(ALICE, o({ config: loadConfig({ UEBA_BASELINE_TOP_N: '3' }) }));
    assert.equal(keys(b, 'application_usage').filter((k) => k.startsWith('app:')).length, 4);
  });
});

describe('file access baseline', () => {
  test('repeated file activity: totals, operation, location and type', async () => {
    await seedAlice();
    const b = await svc.createBaseline(ALICE, o());
    near(stat(b, 'file_access', 'total').baseline_mean, 3.75);
    near(stat(b, 'file_access', 'total').baseline_standard_deviation, 3);
    near(stat(b, 'file_access', 'operation:create').share, 1);
    near(stat(b, 'file_access', 'location:desktop').baseline_mean, 3.75);
    near(stat(b, 'file_access', 'type:docx').share, 1);
    near(stat(b, 'file_access', 'distinct_types').baseline_mean, 10 / 16);
  });

  test('multiple categories and operations', async () => {
    await seedAlice();
    await addDays(db, ALICE, daysBetween('2026-09-22', '2026-09-26'), [
      { count: 4, category: 'file_access', type: 'file.modify', loc: 'documents', ext: 'xlsx' },
      { count: 2, category: 'file_access', type: 'file.copy', loc: 'removable', ext: 'pdf' },
    ]);
    const b = await svc.createBaseline(ALICE, o());
    assert.deepEqual(keys(b, 'file_access').filter((k) => k.startsWith('operation:')).sort(), ['operation:copy', 'operation:create', 'operation:modify']);
    assert.deepEqual(keys(b, 'file_access').filter((k) => k.startsWith('location:')).sort(), ['location:desktop', 'location:documents', 'location:removable']);
    assert.deepEqual(keys(b, 'file_access').filter((k) => k.startsWith('type:')).sort(), ['type:docx', 'type:pdf', 'type:xlsx']);
    near(keys(b, 'file_access').filter((k) => k.startsWith('location:')).reduce((n, k) => n + stat(b, 'file_access', k).share, 0), 1, 1e-4);
  });

  test('missing location or extension is "__unknown__", never dropped', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-09-23', count: 7, category: 'file_access', loc: null, ext: null });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(stat(b, 'file_access', 'location:__unknown__').event_count, 7);
    assert.equal(stat(b, 'file_access', 'type:__unknown__').event_count, 7);
    assert.equal(stat(b, 'file_access', 'total').event_count, 67);
  });

  test('large volumes: 30,000 events, bounded breakdowns, counts exact', async () => {
    const days = daysBetween('2026-09-06', '2026-10-05'); // the full window
    for (let i = 0; i < 60; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await addEvents(db, { user: ALICE, day: days[i % 30], hour: 9 + (i % 8), count: 500, category: 'file_access', loc: `loc${i % 25}`, ext: `e${i}` });
    }
    const t0 = Date.now();
    const b = await svc.createBaseline(ALICE, o());
    const ms = Date.now() - t0;
    assert.equal(b.sample_count, 30000);
    assert.equal(stat(b, 'file_access', 'total').event_count, 30000);
    assert.equal(keys(b, 'file_access').filter((k) => k.startsWith('type:')).length, 21);
    assert.equal(keys(b, 'file_access').filter((k) => k.startsWith('location:')).length, 21);
    assert.ok(b.statistics.length < 100, `unbounded statistics: ${b.statistics.length}`);
    assert.ok(ms < 15000, `baseline took ${ms}ms`);
  });

  test('no paths, names or contents anywhere in the stored baseline', async () => {
    await seed(db, endpoint, { user: 'ACME\\Alice', at: '2026-09-25T09:00:00Z' });
    await syncAll({ client, now: NOW });
    await addDays(db, ALICE, ACTIVE, MIX);
    const b = await svc.createBaseline(ALICE, o());
    const dump = JSON.stringify(b) + JSON.stringify((await db.query('select * from public.ueba_baseline_stats')).rows);
    assert.doesNotMatch(dump, /secret-plan|Desktop\\|C:\\|4111|HP LaserJet|Payroll|evil\.example/);
    for (const s of b.statistics) assert.match(s.metric_key, /^[\x20-\x7e]+$/);
    assert.ok(!b.statistics.some((s) => /[\\/]/.test(s.metric_key)));
  });
});

describe('data quality', () => {
  test('duplicate events cannot inflate a baseline: direct duplicates are rejected, re-sync is a no-op', async () => {
    for (let i = 0; i < 60; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await db.query(
        `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, user_name)
         values ($1, 'create', 'C:\\p\\f.docx', 'f.docx', 'docx', 'documents', $2, 'ACME\\Alice')`,
        [endpoint, new Date(Date.UTC(2026, 8, 20 + (i % 10), 10, i % 50)).toISOString()]);
    }
    await syncAll({ client, now: NOW });
    const first = await svc.createBaseline(ALICE, o());
    await syncAll({ client, now: NOW });
    await syncAll({ client, now: NOW });
    const again = await svc.recalculateBaseline(ALICE, o({ now: new Date(NOW.getTime() + 120000) }));
    assert.equal(first.sample_count, 60);
    assert.equal(again.sample_count, 60);
    const row = (await db.query(`select source, source_event_id from public.ueba_events limit 1`)).rows[0];
    await assert.rejects(db.query(
      `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id)
       values ($1, 'event', 'file.create', 'file_access', now(), $2, $3)`, [ALICE, row.source, row.source_event_id]));
  });

  test('invalid timestamps: guessed times are left out of the statistics and counted, not hidden', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-09-24', count: 40, category: 'file_access', loc: 'desktop', ext: 'docx', flags: ['timestamp_missing'] });
    await addEvents(db, { user: ALICE, day: '2026-09-24', count: 5, category: 'file_access', loc: 'desktop', ext: 'docx', flags: ['timestamp_future'] });
    await addEvents(db, { user: ALICE, day: '2026-09-24', count: 5, category: 'file_access', loc: 'desktop', ext: 'docx', flags: ['timestamp_implausible', 'user_unresolved'] });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.sample_count, 100);
    assert.equal(b.excluded_event_count, 50);
    near(stat(b, 'overall_activity', 'total').baseline_mean, 6.25);
  });

  test('other quality flags (pre_ueba, device_unknown, unknown_event_type) do not exclude real history', async () => {
    await seedAlice();
    await addEvents(db, { user: ALICE, day: '2026-09-24', count: 10, category: 'file_access', loc: 'desktop', ext: 'docx', flags: ['pre_ueba', 'device_unknown'] });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.sample_count, 110);
    assert.equal(b.excluded_event_count, 0);
  });

  test('events from the real normalizer path with broken source clocks are excluded and counted', async () => {
    // synced_at is when the row reached the manager; a broken source clock falls back to it
    const insert = (at, n, syncedAt) => db.query(
      `insert into public.file_events (endpoint_id, event_type, file_path, file_name, extension, location_type, occurred_at, user_name, synced_at)
       select $1, 'create', 'C:\\p\\f.docx', 'f.docx', 'docx', 'documents', $2, 'ACME\\Alice', $4 from generate_series(1, $3::int)`, [endpoint, at, n, syncedAt]);
    for (let d = 0; d < 10; d += 1) {
      const t = new Date(Date.UTC(2026, 8, 20 + d, 10)).toISOString();
      // eslint-disable-next-line no-await-in-loop
      await insert(t, 8, t);
    }
    await insert('1970-01-01T00:00:00Z', 6, '2026-09-25T10:00:00Z'); // implausible clock
    await syncAll({ client, now: NOW });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.excluded_event_count, 6);
    assert.equal(b.sample_count, 80);
  });

  test('insufficient samples are reported, never smoothed into a baseline', async () => {
    await addEvents(db, { user: ALICE, day: '2026-10-01', count: 49, category: 'file_access', loc: 'desktop', ext: 'docx' });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'insufficient_data');
    assert.equal(await count('select count(*) n from public.ueba_baseline_stats'), 0);
  });
});

describe('statistical input contract', () => {
  test('rows carry user, activity type, mean, standard deviation, sample count and window', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o());
    const r = await svc.getStatisticalInputs(ALICE, { activityType: 'file_access', metricKey: 'total' }, { client });
    assert.equal(r.status, 'ready');
    assert.equal(r.statistics.length, 1);
    const row = r.statistics[0];
    assert.equal(row.user_id, ALICE);
    assert.equal(row.activity_type, 'file_access');
    assert.equal(row.metric_key, 'total');
    near(row.baseline_mean, 3.75);
    near(row.baseline_standard_deviation, 3);
    assert.equal(row.sample_count, 16);
    assert.equal(new Date(row.observation_window.start).toISOString(), '2026-09-06T00:00:00.000Z');
    assert.equal(new Date(row.observation_window.end).toISOString(), '2026-10-06T00:00:00.000Z');
    assert.equal(row.observation_window.days, 30);
  });

  test('filters narrow the rows; bad filters are input errors', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o());
    const all = await svc.getStatisticalInputs(ALICE, {}, { client });
    const apps = await svc.getStatisticalInputs(ALICE, { activityType: 'application_usage' }, { client });
    assert.ok(apps.statistics.length > 0 && apps.statistics.length < all.statistics.length);
    assert.ok(apps.statistics.every((s) => s.activity_type === 'application_usage'));
    await assert.rejects(svc.getStatisticalInputs(ALICE, { activityType: 'nope' }, { client }), svc.UebaInputError);
    await assert.rejects(svc.getStatisticalInputs(ALICE, { metricKey: 'x'.repeat(301) }, { client }), svc.UebaInputError);
    await assert.rejects(svc.getStatisticalInputs(ALICE, { metricKey: 'bad\u0000key' }, { client }), svc.UebaInputError);
  });

  test('a baseline that is not ready exposes no statistics; no baseline is null', async () => {
    await addEvents(db, { user: ALICE, day: '2026-10-01', count: 5, category: 'file_access', loc: 'desktop', ext: 'docx' });
    await svc.createBaseline(ALICE, o());
    const r = await svc.getStatisticalInputs(ALICE, {}, { client });
    assert.equal(r.status, 'insufficient_data');
    assert.deepEqual(r.statistics, []);
    assert.equal(await svc.getStatisticalInputs(BOB, {}, { client }), null);
    assert.equal(await svc.getBaseline(BOB, { client }), null);
  });
});

describe('background refresh', () => {
  const real = () => new Date();
  const recent = (user, n = 5) => db.query(
    `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id, file_category, file_extension)
     select $1, 'event', 'file.create', 'file_access', now() - interval '1 hour', 'file_events', 'r-' || $1 || '-' || g, 'desktop', 'docx' from generate_series(1, $2::int) g`, [user, n]);

  test('builds baselines for users that have recent events and none yet', async () => {
    await recent(ALICE); await recent(BOB);
    const s = await refreshDueBaselines({ client, now: real() });
    assert.equal(s.considered, 2);
    assert.equal(s.failed, 0);
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 2);
  });

  test('rebuilds only baselines that are due, using their stored window', async () => {
    await seedAlice();
    await svc.createBaseline(ALICE, o({ windowDays: 14 }));
    // not due yet (next_refresh_at = Oct 7 12:00): nothing to do
    let s = await refreshDueBaselines({ client, now: NOW });
    assert.equal(s.considered, 0);
    s = await refreshDueBaselines({ client, now: new Date('2026-10-07T13:00:00Z') });
    assert.equal(s.considered, 1);
    const b = await svc.getBaseline(ALICE, { client });
    assert.equal(b.revision, 2);
    assert.equal(b.window_days, 14);
  });

  test('is bounded by the batch size and survives per-user failures', async () => {
    for (let i = 0; i < 5; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await recent(`acme\\user${i}`);
    }
    const s = await refreshDueBaselines({ client, now: real(), batch: 2 });
    assert.equal(s.considered, 2);
    const broken = { rpc: async (fn, args) => (fn === 'ueba_baseline_aggregate' ? { data: null, error: { message: 'boom' } } : client.rpc(fn, args)) };
    const f = await refreshDueBaselines({ client: broken, now: real(), batch: 10 });
    assert.equal(f.failed, f.considered);
    assert.ok(f.considered > 0);
  });

  test('a failure of the candidate lookup is reported, not thrown', async () => {
    const broken = { rpc: async () => ({ data: null, error: { message: 'down' } }) };
    const s = await refreshDueBaselines({ client: broken, now: real() });
    assert.equal(s.failed, 1);
  });
});
