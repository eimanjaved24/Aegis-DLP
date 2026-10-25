// UEBA Round 3 (specialized baselines) against the REAL migrated schema
// (PGlite, every migration through 0046): clipboard frequency, customer profile
// access, after-hours and daily activity, the telemetry-gap rules, the
// liveness ledger, working-hours resolution (time zones, DST, boundaries) and
// the baseline lifecycle (create, recalculate, idempotency, atomicity,
// scheduler). The real service, repository and SQL functions run.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const {
  addEvents, addDays, daysBetween, addEventAt, addLiveness,
} = require('./helpers/uebaBaselineDb');
const svc = require('../src/lib/ueba/baseline/service');
const baselineRepo = require('../src/lib/ueba/baseline/repository');
const hours = require('../src/lib/ueba/baseline/workingHours');
const { refreshDueBaselines } = require('../src/lib/ueba/baseline/scheduler');
const {
  ingestCustomerProfileAccess, hashProfileRef, ProfileHashKeyError,
} = require('../src/lib/ueba/customerProfile');
const { recordHeartbeat, pruneLiveness } = require('../src/lib/ueba/liveness');

const NOW = new Date('2026-10-06T12:00:00.000Z');
const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';
const KEY = 'unit-test-profile-hash-key-0123456789';

let db; let client; let endpoint; let endpoint2;
const o = (extra = {}) => ({ client, now: NOW, ...extra });
const count = async (sql, p = []) => Number((await db.query(sql, p)).rows[0].n);
const stat = (b, type, key) => b.statistics.find((s) => s.activity_type === type && s.metric_key === key);
const mod = (b, name) => b.modules.find((m) => m.module === name);
const near = (a, b, eps = 1e-6) => assert.ok(Math.abs(a - b) < eps, `${a} !~ ${b}`);
const sd = (xs) => {
  const m = xs.reduce((a, c) => a + c, 0) / xs.length;
  return Math.sqrt(xs.reduce((a, c) => a + (c - m) ** 2, 0) / (xs.length - 1));
};
const agg = async (user, to = NOW, tz = 'UTC', days = 30) => (await client.rpc('ueba_specialized_aggregate', {
  p_user_id: user, p_to: to.toISOString(), p_window_days: days, p_tz: tz, p_min_live_hours: 4,
})).data;
const aggMod = (a, name) => a.modules.find((m) => m.module === name);
const aggStat = (a, type, key) => a.stats.find((s) => s.activity_type === type && s.metric_key === key);
const setHours = (scope, subject, over = {}) => hours.setWorkingHours(scope, subject, {
  tz: 'UTC', workdays: [1, 2, 3, 4, 5], start: '09:00', end: '17:00', ...over,
}, { client });

async function reset() {
  await db.exec(`
    delete from public.ueba_baseline_modules; delete from public.ueba_baseline_stats;
    delete from public.ueba_user_baselines; delete from public.ueba_events;
    delete from public.ueba_working_hours; delete from public.ueba_endpoint_liveness;
    delete from public.ueba_sync_state; delete from public.policies;`);
}

const D12 = daysBetween('2026-09-20', '2026-10-01'); // 12 days; window then runs on to Oct 5
const CLIP = { category: 'clipboard_activity', source: 'clipboard_events' };
// 10 events a day: 6 file, 3 application, 1 clipboard.
const mix = (device) => [
  { count: 6, category: 'file_access', type: 'file.create', loc: 'desktop', ext: 'docx', device },
  { count: 3, category: 'application_usage', type: 'screen_text.detected', app: 'excel.exe', source: 'screen_text_events', device },
  { count: 1, ...CLIP, type: 'clipboard.copy', app: 'chrome.exe', device },
];

before(async () => {
  ({ db } = await createMigratedDb());
  client = makeRpcClient(db);
  endpoint = await createEndpoint(db);
  endpoint2 = await createEndpoint(db);
  delete process.env.UEBA_PROFILE_HASH_KEY;
});
after(async () => { await db.close(); });
beforeEach(reset);

describe('migration 0046 (specialized baselines)', () => {
  test('builds on 0045 and is the last baseline migration', () => {
    const files = migrationFiles();
    assert.equal(files.filter((f) => /^\d{4}_ueba_(foundation|baselines|specialized_baselines)\.sql$/.test(f)).at(-1), '0046_ueba_specialized_baselines.sql');
    assert.ok(files.indexOf('0046_ueba_specialized_baselines.sql') > files.indexOf('0045_ueba_baselines.sql'));
  });

  test('tables, indexes, RLS and service-role-only functions', async () => {
    for (const t of ['ueba_endpoint_liveness', 'ueba_working_hours', 'ueba_baseline_modules']) {
      assert.equal((await db.query('select relrowsecurity from pg_class where relname = $1', [t])).rows[0].relrowsecurity, true, t);
      for (const role of ['anon', 'authenticated']) {
        for (const priv of ['INSERT', 'UPDATE', 'DELETE']) {
          assert.equal((await db.query('select has_table_privilege($1, $2, $3) as ok', [role, `public.${t}`, priv])).rows[0].ok, false, `${role} ${priv} ${t}`);
        }
      }
    }
    // Liveness is operational data: not even readable by clients.
    assert.equal((await db.query(`select has_table_privilege('authenticated', 'public.ueba_endpoint_liveness', 'SELECT') as ok`)).rows[0].ok, false);
    const idx = (await db.query(`select indexname from pg_indexes where tablename in ('ueba_events','ueba_working_hours','ueba_endpoint_liveness')`)).rows.map((r) => r.indexname);
    for (const i of ['ueba_events_profile_feed_idx', 'ueba_working_hours_org_uq', 'ueba_working_hours_user_uq', 'ueba_working_hours_endpoint_uq', 'ueba_endpoint_liveness_hour_idx']) {
      assert.ok(idx.includes(i), `missing index ${i}`);
    }
    for (const sig of [
      'public.ueba_specialized_aggregate(text, timestamptz, integer, text, integer)',
      'public.ueba_liveness_record(uuid, timestamptz, boolean)',
      'public.ueba_working_hours_set(text, text, text, jsonb, time, time)',
      'public.ueba_ingest_profile_events(jsonb)',
    ]) {
      assert.equal((await db.query(`select has_function_privilege('authenticated', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, false, sig);
      assert.equal((await db.query(`select has_function_privilege('service_role', '${sig}', 'EXECUTE') as ok`)).rows[0].ok, true, sig);
    }
  });

  test('the profile-feed lookup is served by its partial index', async () => {
    await db.exec('set enable_seqscan = off');
    const plan = (await db.query(
      `explain select 1 from public.ueba_events where activity_category = 'customer_profile_access' and occurred_at >= '2026-09-06' and occurred_at < '2026-10-06'`)).rows
      .map((r) => r['QUERY PLAN']).join('\n');
    await db.exec('set enable_seqscan = on');
    assert.match(plan, /ueba_events_profile_feed_idx/);
  });

  test('old statistics rows keep working: fractional max_daily and the widened activity types', async () => {
    const col = (await db.query(`select data_type from information_schema.columns where table_name = 'ueba_baseline_stats' and column_name = 'max_daily'`)).rows[0];
    assert.equal(col.data_type, 'numeric');
    await assert.rejects(db.query(`insert into public.ueba_baseline_stats (baseline_id, user_id, activity_type, metric_key, baseline_mean, sample_count, event_count, active_days, max_daily, p95_daily)
      values (gen_random_uuid(), 'x', 'not_a_type', 'k', 1, 1, 1, 1, 1, 1)`));
  });
});

describe('clipboard frequency baseline', () => {
  test('repeated clipboard activity: mean, stddev, event types and time blocks', async () => {
    await addDays(db, ALICE, D12, [
      { ...CLIP, type: 'clipboard.copy', count: 2, hour: 10 },
      { ...CLIP, type: 'clipboard.paste', count: 1, hour: 15 },
    ]);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'clipboard_frequency');
    assert.equal(m.status, 'ready');
    assert.equal(m.activity_type, 'clipboard_activity');
    assert.equal(m.observed_days, 12);
    assert.equal(m.active_days, 12);
    assert.equal(m.event_count, 36);
    // Day grid starts Sep 20 and runs to Oct 5 = 16 days; 4 have no evidence.
    assert.equal(m.gap_days, 4);
    assert.equal(m.telemetry_status, 'partial');
    assert.equal(m.details.scope, 'sensitive_clipboard_events');
    near(stat(b, 'clipboard_activity', 'total').baseline_mean, 3);
    near(stat(b, 'clipboard_activity', 'total').baseline_standard_deviation, 0);
    assert.equal(stat(b, 'clipboard_activity', 'total').sample_count, 12);
    near(stat(b, 'clipboard_activity', 'event:copy').baseline_mean, 2);
    near(stat(b, 'clipboard_activity', 'event:paste').baseline_mean, 1);
    near(stat(b, 'clipboard_activity', 'block:06-12').baseline_mean, 2);
    near(stat(b, 'clipboard_activity', 'block:12-18').baseline_mean, 1);
    near(m.details.hourly_mean[10], 2);
    near(m.details.hourly_mean[15], 1);
    // The core baseline is independent: 36 events is below its own minimum.
    assert.equal(b.status, 'insufficient_data');
    assert.equal(b.statistics.filter((s) => s.activity_type === 'overall_activity').length, 0);
  });

  test('varying daily counts, with verified quiet days counted as zero', async () => {
    const counts = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    for (let i = 0; i < counts.length; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      await addEvents(db, { user: ALICE, day: `2026-09-${20 + i}`, count: counts[i], ...CLIP, type: 'clipboard.copy', device: endpoint });
    }
    // Agent running with the clipboard policy on, Sep 20 - Oct 5 => 6 verified quiet days.
    await addLiveness(db, endpoint, daysBetween('2026-09-20', '2026-10-05'), { clip: true });
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'clipboard_frequency');
    assert.equal(m.status, 'ready');
    assert.equal(m.observed_days, 16);
    assert.equal(m.gap_days, 0);
    assert.equal(m.telemetry_status, 'verified');
    assert.equal(m.details.data_quality, 'complete');
    assert.equal(m.details.verified_zero_days, 6);
    const series = [...counts, 0, 0, 0, 0, 0, 0];
    const t = stat(b, 'clipboard_activity', 'total');
    near(t.baseline_mean, 55 / 16);
    near(t.baseline_standard_deviation, sd(series), 1e-5);
    assert.equal(t.sample_count, 16);
    assert.equal(t.max_daily, 10);
    assert.equal(t.active_days, 10);
  });

  test('no clipboard activity with CONFIRMED telemetry is a real zero baseline', async () => {
    await addEvents(db, { user: ALICE, day: '2026-09-21', count: 3, device: endpoint });
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 3, device: endpoint });
    await addLiveness(db, endpoint, D12, { clip: true });
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'clipboard_frequency');
    assert.equal(m.status, 'ready');
    assert.equal(m.event_count, 0);
    assert.equal(m.active_days, 0);
    assert.equal(m.observed_days, 12);
    const t = stat(b, 'clipboard_activity', 'total');
    near(t.baseline_mean, 0);
    near(t.baseline_standard_deviation, 0);
    assert.equal(t.sample_count, 12);
    const inputs = await svc.getStatisticalInputs(ALICE, { activityType: 'clipboard_activity' }, { client });
    assert.equal(inputs.statistics.length, 1);
    assert.equal(inputs.statistics[0].data_quality.telemetry_status, 'partial');
  });

  test('UNAVAILABLE telemetry is not zero activity: no evidence -> no baseline', async () => {
    await addDays(db, ALICE, D12, [{ count: 6, category: 'file_access', device: endpoint }]);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'clipboard_frequency');
    assert.equal(m.status, 'unavailable');
    assert.equal(m.status_reason, 'no_clipboard_telemetry');
    assert.equal(m.telemetry_status, 'none');
    assert.equal(b.statistics.filter((s) => s.activity_type === 'clipboard_activity').length, 0);
  });

  test('agent running but clipboard policy OFF is still unavailable, not zero', async () => {
    await addDays(db, ALICE, D12, [{ count: 6, category: 'file_access', device: endpoint }]);
    await addLiveness(db, endpoint, D12, { clip: false });
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(mod(b, 'clipboard_frequency').status, 'unavailable');
    // ...while general daily activity is unaffected by the clipboard policy.
    assert.equal(mod(b, 'daily_activity').status, 'ready');
  });

  test('too few observed days -> insufficient_data, no statistics', async () => {
    await addDays(db, ALICE, daysBetween('2026-09-20', '2026-09-24'), [{ ...CLIP, type: 'clipboard.copy', count: 4 }]);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'clipboard_frequency');
    assert.equal(m.status, 'insufficient_data');
    assert.equal(m.status_reason, 'too_few_observed_days');
    assert.equal(b.statistics.filter((s) => s.activity_type === 'clipboard_activity').length, 0);
  });

  test('stores counts and metadata only: no clipboard content anywhere in a baseline', async () => {
    await addDays(db, ALICE, D12, [{ ...CLIP, type: 'clipboard.copy', count: 2, app: 'secret-app.exe' }]);
    const b = await svc.createBaseline(ALICE, o());
    const json = JSON.stringify(b);
    assert.doesNotMatch(json, /secret-app/);
  });
});

describe('customer profile access baseline', () => {
  const evt = (user, day, i, extra = {}) => ({
    event_id: `${user}-${day}-${i}`, occurred_at: `${day}T10:${String(i).padStart(2, '0')}:00Z`, user, ...extra,
  });
  const ingest = (events, extra = {}) => ingestCustomerProfileAccess(events, { client, key: KEY, now: NOW, ...extra });

  test('repeated access to the same profiles; outcomes, distinct counts, histogram', async () => {
    const events = [];
    for (const day of D12) {
      events.push(evt(ALICE, day, 1, { profile_ref: 'cust-1', outcome: 'success' }));
      events.push(evt(ALICE, day, 2, { profile_ref: 'cust-1', outcome: 'success' }));
      events.push(evt(ALICE, day, 3, { profile_ref: 'cust-2', outcome: 'success' }));
      events.push(evt(ALICE, day, 4, { profile_ref: 'cust-3', outcome: 'failed' }));
    }
    const r = await ingest(events);
    assert.deepEqual([r.received, r.inserted, r.rejected], [48, 48, 0]);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'customer_profile_access');
    assert.equal(m.status, 'ready');
    assert.equal(m.observed_days, 12);
    near(stat(b, 'customer_profile_access', 'total').baseline_mean, 4);
    near(stat(b, 'customer_profile_access', 'distinct_profiles').baseline_mean, 3);
    near(stat(b, 'customer_profile_access', 'outcome:success').baseline_mean, 3);
    near(stat(b, 'customer_profile_access', 'outcome:failed').baseline_mean, 1);
    near(stat(b, 'customer_profile_access', 'block:06-12').baseline_mean, 4);
    assert.equal(m.details.distinct_profiles, 3);
    assert.equal(m.details.failed_events, 12);
    assert.deepEqual(m.details.profile_access_histogram, { once: 0, two_to_five: 0, six_plus: 3 });
  });

  test('multiple profiles: distinct count and once / few / many histogram', async () => {
    const events = [];
    D12.forEach((day, i) => {
      events.push(evt(ALICE, day, 1, { profile_ref: `u-${day}-a`, outcome: 'success' }));
      events.push(evt(ALICE, day, 2, { profile_ref: `u-${day}-b`, outcome: 'success' }));
      if (i % 2 === 0) events.push(evt(ALICE, day, 3, { profile_ref: 'shared', outcome: 'success' }));
    });
    await ingest(events);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'customer_profile_access');
    assert.equal(m.status, 'ready');
    assert.equal(m.details.distinct_profiles, 25);
    assert.deepEqual(m.details.profile_access_histogram, { once: 24, two_to_five: 0, six_plus: 1 });
    near(stat(b, 'customer_profile_access', 'total').baseline_mean, 2.5);
    near(stat(b, 'customer_profile_access', 'distinct_profiles').baseline_mean, 2.5);
  });

  test('missing profile identifiers are counted, flagged, and never invented', async () => {
    const events = [];
    for (const day of D12) {
      events.push(evt(ALICE, day, 1, { profile_ref: `c-${day}`, outcome: 'success' }));
      events.push(evt(ALICE, day, 2, { outcome: 'success' }));
    }
    await ingest(events);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'customer_profile_access');
    assert.equal(m.details.events_without_profile_id, 12);
    assert.equal(m.details.distinct_profiles, 12);
    near(stat(b, 'customer_profile_access', 'total').baseline_mean, 2);
    near(stat(b, 'customer_profile_access', 'distinct_profiles').baseline_mean, 1);
    assert.equal(await count(`select count(*) n from public.ueba_events where source = 'customer_profile_events' and customer_profile_id is null`), 12);
    assert.equal(await count(`select count(*) n from public.ueba_events where 'profile_id_missing' = any(quality_flags)`), 12);
  });

  test('ABSENT upstream telemetry: no source -> unavailable, nothing fabricated', async () => {
    await addDays(db, ALICE, D12, [{ count: 6, category: 'file_access', device: endpoint }]);
    await addLiveness(db, endpoint, D12, { clip: true }); // agent liveness must NOT stand in for the profile feed
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'customer_profile_access');
    assert.equal(m.status, 'unavailable');
    assert.equal(m.status_reason, 'no_upstream_source');
    assert.equal(m.telemetry_status, 'no_source');
    assert.equal(b.statistics.filter((s) => s.activity_type === 'customer_profile_access').length, 0);
    assert.equal(await count(`select count(*) n from public.ueba_events where activity_category = 'customer_profile_access'`), 0);
  });

  test('zero accesses count only when the feed was demonstrably alive that day', async () => {
    const events = D12.map((day) => evt(ALICE, day, 1, { profile_ref: `c-${day}`, outcome: 'success' }));
    await ingest(events);
    await addDays(db, BOB, daysBetween('2026-09-20', '2026-09-22'), [{ count: 4, category: 'file_access' }]);
    const b = await svc.createBaseline(BOB, o());
    const m = mod(b, 'customer_profile_access');
    // Bob never touched a profile, but alice's events prove the feed ran on 12 days.
    assert.equal(m.status, 'ready');
    assert.equal(m.observed_days, 12);
    assert.equal(m.event_count, 0);
    near(stat(b, 'customer_profile_access', 'total').baseline_mean, 0);
    assert.equal(stat(b, 'customer_profile_access', 'total').sample_count, 12);
  });

  test('privacy: identifiers are keyed hashes, never stored or returned raw', async () => {
    await ingest(D12.map((day) => evt(ALICE, day, 1, { profile_ref: 'cust-1234567', outcome: 'success' })));
    const rows = (await db.query(`select customer_profile_id, metadata from public.ueba_events where source = 'customer_profile_events'`)).rows;
    assert.equal(rows.length, 12);
    for (const r of rows) {
      assert.match(r.customer_profile_id, /^[0-9a-f]{32}$/);
      assert.doesNotMatch(JSON.stringify(r), /cust-1234567/);
    }
    assert.equal(rows[0].customer_profile_id, hashProfileRef('cust-1234567', KEY));
    assert.notEqual(hashProfileRef('cust-1234567', KEY), hashProfileRef('cust-1234567', `${KEY}-other`));
    const b = await svc.createBaseline(ALICE, o());
    assert.doesNotMatch(JSON.stringify(b), /cust-1234567|[0-9a-f]{32}/);
  });

  test('ingestion is idempotent and refuses to run without a key', async () => {
    const events = [evt(ALICE, '2026-09-20', 1, { profile_ref: 'p', outcome: 'success' })];
    assert.equal((await ingest(events)).inserted, 1);
    assert.equal((await ingest(events)).inserted, 0);
    assert.equal(await count(`select count(*) n from public.ueba_events where source = 'customer_profile_events'`), 1);
    await assert.rejects(ingestCustomerProfileAccess(events, { client }), ProfileHashKeyError);
    await assert.rejects(ingestCustomerProfileAccess(events, { client, key: 'short' }), ProfileHashKeyError);
  });

  test('malformed events are rejected and counted, valid ones still land', async () => {
    const r = await ingest([
      evt(ALICE, '2026-09-20', 1, { profile_ref: 'p', outcome: 'success' }),
      { occurred_at: '2026-09-20T10:00:00Z', user: ALICE },
      { event_id: 'bad-time', occurred_at: 'not a time', user: ALICE },
      evt(ALICE, '2026-09-20', 2, { outcome: 'maybe' }),
      evt(ALICE, '2026-09-20', 3, { operation: 'delete_everything' }),
      null,
    ]);
    assert.equal(r.inserted, 1);
    assert.equal(r.rejected, 5);
    assert.deepEqual(r.rejected_reasons, {
      missing_event_id: 2, invalid_occurred_at: 1, invalid_outcome: 1, invalid_operation: 1,
    });
    await assert.rejects(ingest(new Array(1001).fill(evt(ALICE, '2026-09-20', 1))), RangeError);
  });

  test('events with no user are stored unresolved and count toward nobody', async () => {
    await ingest([{ event_id: 'anon-1', occurred_at: '2026-09-20T10:00:00Z', profile_ref: 'p', outcome: 'success' }]);
    const row = (await db.query(`select user_id, identity_source from public.ueba_events where source_event_id = 'anon-1'`)).rows[0];
    assert.equal(row.user_id, null);
    assert.equal(row.identity_source, 'unresolved');
    await assert.rejects(svc.createBaseline('acme\\nobody', o()), svc.BaselineNotFoundError);
  });
});

describe('after-hours baseline', () => {
  const weekday = (d) => new Date(`${d}T00:00:00Z`).getUTCDay();
  const D18 = daysBetween('2026-09-14', '2026-10-01'); // Mon Sep 14 .. Thu Oct 1

  test('inside vs outside configured hours: counts, non-workday split, daily share', async () => {
    await setHours('org', null);
    await addDays(db, ALICE, D18, [
      { count: 5, category: 'file_access', hour: 10 }, // inside on weekdays
      { count: 2, category: 'file_access', hour: 20 }, // always after hours
    ]);
    const wd = D18.filter((d) => weekday(d) >= 1 && weekday(d) <= 5).length;
    const we = D18.length - wd;
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'after_hours');
    assert.equal(m.status, 'ready');
    assert.equal(m.activity_type, 'after_hours_activity');
    assert.equal(m.observed_days, 18);
    assert.equal(m.details.scheduled_events, 126);
    assert.equal(m.details.unscheduled_events, 0);
    assert.equal(m.event_count, 2 * wd + 7 * we);
    near(stat(b, 'after_hours_activity', 'total').baseline_mean, (2 * wd + 7 * we) / 18);
    near(stat(b, 'after_hours_activity', 'non_workday').baseline_mean, (7 * we) / 18);
    near(stat(b, 'after_hours_activity', 'outside_hours').baseline_mean, (2 * wd) / 18);
    near(stat(b, 'after_hours_activity', 'daily_share').baseline_mean, (wd * (2 / 7) + we) / 18, 1e-5);
    assert.equal(m.details.established_pattern, true);
    assert.deepEqual(m.details.schedule_sources, { user: 0, endpoint: 0, org: 126 });
  });

  test('one late night is an event, not an established pattern', async () => {
    await setHours('org', null);
    const weekdays = daysBetween('2026-09-14', '2026-10-02').filter((d) => weekday(d) >= 1 && weekday(d) <= 5); // 15 days
    await addDays(db, ALICE, weekdays, [{ count: 6, category: 'file_access', hour: 10 }]);
    await addEvents(db, { user: ALICE, day: weekdays[3], hour: 22, count: 3, category: 'file_access' });
    await addEvents(db, { user: ALICE, day: weekdays[9], hour: 22, count: 3, category: 'file_access' });
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'after_hours');
    assert.equal(m.status, 'ready');
    assert.equal(m.event_count, 6);
    assert.equal(m.details.after_hours_days, 2);
    assert.equal(m.details.established_pattern, false);
    near(stat(b, 'after_hours_activity', 'total').baseline_mean, 6 / 15);
  });

  test('boundaries: start is inclusive, end is exclusive', async () => {
    await setHours('org', null);
    for (const at of ['2026-09-16T08:59:59Z', '2026-09-16T09:00:00Z', '2026-09-16T16:59:59Z', '2026-09-16T17:00:00Z']) {
      // eslint-disable-next-line no-await-in-loop
      await addEventAt(db, { user: ALICE, at });
    }
    const m = aggMod(await agg(ALICE), 'after_hours');
    assert.equal(m.extra.scheduled_events, 4);
    assert.equal(m.event_count, 2); // 08:59:59 and 17:00:00
  });

  test('time zones: the same instant is inside for one user and after-hours for another', async () => {
    await setHours('user', ALICE, { tz: 'Asia/Karachi' }); // UTC+5
    await setHours('user', BOB, { tz: 'America/New_York' }); // UTC-4 in September
    for (const u of [ALICE, BOB]) {
      for (const at of ['2026-09-16T14:00:00Z', '2026-09-16T05:00:00Z']) {
        // eslint-disable-next-line no-await-in-loop
        await addEventAt(db, { user: u, at });
      }
    }
    // alice: 14:00Z = 19:00 local (after), 05:00Z = 10:00 local (inside)
    // bob:   14:00Z = 10:00 local (inside), 05:00Z = 01:00 local (after)
    const a = aggMod(await agg(ALICE), 'after_hours');
    const b = aggMod(await agg(BOB), 'after_hours');
    assert.equal(a.event_count, 1);
    assert.equal(b.event_count, 1);
    assert.equal(a.extra.schedule_time_zones, 1);
    const aliceHour = (await db.query(`select (occurred_at at time zone 'Asia/Karachi')::time t from public.ueba_events where user_id = $1 order by occurred_at desc limit 1`, [ALICE])).rows[0].t;
    assert.equal(aliceHour, '19:00:00');
  });

  test('daylight saving: the same UTC time changes local classification across the change', async () => {
    await setHours('org', null, { tz: 'America/New_York' });
    // US DST ended Sunday 2026-11-01. 13:30Z is 09:30 EDT before, 08:30 EST after.
    await addEventAt(db, { at: '2026-10-30T13:30:00Z' }); // Fri 09:30 EDT -> inside
    await addEventAt(db, { at: '2026-10-30T14:30:00Z' }); // Fri 10:30 EDT -> inside
    await addEventAt(db, { at: '2026-11-02T13:30:00Z' }); // Mon 08:30 EST -> AFTER HOURS
    await addEventAt(db, { at: '2026-11-02T14:30:00Z' }); // Mon 09:30 EST -> inside
    const m = aggMod(await agg(ALICE, new Date('2026-11-10T12:00:00Z')), 'after_hours');
    assert.equal(m.extra.scheduled_events, 4);
    assert.equal(m.event_count, 1);
  });

  test('daylight saving: baseline day buckets stay one-per-local-day across the change', async () => {
    const days = daysBetween('2026-10-11', '2026-11-09');
    for (const d of days) {
      // eslint-disable-next-line no-await-in-loop
      await addEventAt(db, { at: `${d}T12:00:00Z` });
    }
    const a = await agg(ALICE, new Date('2026-11-10T12:00:00Z'), 'America/New_York');
    const t = aggStat(a, 'daily_activity', 'total');
    assert.equal(t.sample_count, 30);
    near(t.baseline_mean, 1);
    near(t.baseline_stddev, 0);
  });

  test('overnight shifts: 22:00-06:00 on weekdays', async () => {
    await setHours('org', null, { start: '22:00', end: '06:00' });
    for (const at of [
      '2026-09-14T23:00:00Z', // Mon 23:00  -> inside (Mon is a workday)
      '2026-09-15T03:00:00Z', // Tue 03:00  -> inside (Mon night shift)
      '2026-09-19T03:00:00Z', // Sat 03:00  -> inside (Fri night shift)
      '2026-09-14T03:00:00Z', // Mon 03:00  -> AFTER (Sunday is not a workday)
      '2026-09-16T12:00:00Z', // Wed noon   -> AFTER
    ]) {
      // eslint-disable-next-line no-await-in-loop
      await addEventAt(db, { at });
    }
    const m = aggMod(await agg(ALICE), 'after_hours');
    assert.equal(m.extra.scheduled_events, 5);
    assert.equal(m.event_count, 2);
  });

  test('no configuration -> unconfigured, explicit, and no statistics invented', async () => {
    await addDays(db, ALICE, D12, [{ count: 6, category: 'file_access' }]);
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'after_hours');
    assert.equal(m.status, 'unconfigured');
    assert.equal(m.status_reason, 'no_working_hours_configured');
    assert.equal(m.telemetry_status, 'unconfigured');
    assert.equal(m.details.unscheduled_events, 72);
    assert.equal(b.statistics.filter((s) => s.activity_type === 'after_hours_activity').length, 0);
  });

  test('partial configuration: only scheduled events are classified, the rest are reported', async () => {
    await setHours('endpoint', endpoint);
    for (const at of ['2026-09-16T10:00:00Z', '2026-09-16T20:00:00Z', '2026-09-17T10:00:00Z']) {
      // eslint-disable-next-line no-await-in-loop
      await addEventAt(db, { at, device: endpoint });
    }
    for (const at of ['2026-09-16T21:00:00Z', '2026-09-17T22:00:00Z']) {
      // eslint-disable-next-line no-await-in-loop
      await addEventAt(db, { at, device: endpoint2 });
    }
    const m = aggMod(await agg(ALICE), 'after_hours');
    assert.equal(m.extra.scheduled_events, 3);
    assert.equal(m.extra.unscheduled_events, 2);
    assert.equal(m.event_count, 1);
    assert.deepEqual(m.extra.schedule_sources, { user: 0, endpoint: 3, org: 0 });
  });

  test('resolution order: user > endpoint > org', async () => {
    await setHours('org', null); // 09-17
    await setHours('endpoint', endpoint, { start: '06:00', end: '22:00' });
    await setHours('user', ALICE, { start: '10:00', end: '11:00' });
    await addEventAt(db, { at: '2026-09-16T08:00:00Z', device: endpoint }); // Wed 08:00
    let m = aggMod(await agg(ALICE), 'after_hours');
    assert.equal(m.event_count, 1); // user 10-11: after hours
    assert.deepEqual(m.extra.schedule_sources, { user: 1, endpoint: 0, org: 0 });
    await hours.deleteWorkingHours('user', ALICE, { client });
    m = aggMod(await agg(ALICE), 'after_hours');
    assert.equal(m.event_count, 0); // endpoint 06-22: inside
    assert.deepEqual(m.extra.schedule_sources, { user: 0, endpoint: 1, org: 0 });
    await hours.deleteWorkingHours('endpoint', endpoint, { client });
    m = aggMod(await agg(ALICE), 'after_hours');
    assert.equal(m.event_count, 1); // org 09-17: 08:00 is outside
    assert.deepEqual(m.extra.schedule_sources, { user: 0, endpoint: 0, org: 1 });
  });

  test('too few scheduled events -> insufficient_data', async () => {
    await setHours('org', null);
    await addDays(db, ALICE, D12, [{ count: 2, category: 'file_access', hour: 20 }]); // 24 events
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(mod(b, 'after_hours').status, 'insufficient_data');
    assert.match(mod(b, 'after_hours').status_reason, /too_few_events/);
    assert.equal(b.statistics.filter((s) => s.activity_type === 'after_hours_activity').length, 0);
  });

  test('working-hours config is validated and replaced in place', async () => {
    await assert.rejects(setHours('org', null, { tz: 'Mars/Olympus' }), svc.UebaInputError);
    await assert.rejects(setHours('org', null, { workdays: [0] }), svc.UebaInputError);
    await assert.rejects(setHours('org', null, { workdays: [] }), svc.UebaInputError);
    await assert.rejects(setHours('org', null, { start: '09:00', end: '09:00' }), svc.UebaInputError);
    await assert.rejects(setHours('org', null, { start: '9am' }), svc.UebaInputError);
    await assert.rejects(setHours('endpoint', '00000000-0000-4000-8000-000000000000'), svc.UebaInputError); // no such endpoint
    await setHours('user', ALICE, { workdays: [3, 1, 1, 2] });
    const first = await hours.getWorkingHours('user', ALICE, { client });
    assert.deepEqual(first.workdays, [1, 2, 3]);
    await setHours('user', ALICE, { start: '08:00' });
    assert.equal(await count(`select count(*) n from public.ueba_working_hours where scope = 'user'`), 1);
    assert.equal((await hours.getWorkingHours('user', ALICE, { client })).start, '08:00');
    assert.equal(await hours.getWorkingHours('user', BOB, { client }), null);
    assert.equal(await hours.deleteWorkingHours('user', ALICE, { client }), true);
    assert.equal(await hours.deleteWorkingHours('user', ALICE, { client }), false);
  });
});

describe('daily activity baseline', () => {
  test('normal aggregation: per-day totals, categories and hours over OBSERVED days', async () => {
    await addDays(db, ALICE, D12, mix(null));
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'daily_activity');
    assert.equal(m.status, 'ready');
    assert.equal(m.observed_days, 12);
    assert.equal(m.active_days, 12);
    assert.equal(m.event_count, 120);
    near(stat(b, 'daily_activity', 'total').baseline_mean, 10);
    near(stat(b, 'daily_activity', 'total').baseline_standard_deviation, 0);
    assert.equal(stat(b, 'daily_activity', 'total').sample_count, 12);
    near(stat(b, 'daily_activity', 'category:file_access').baseline_mean, 6);
    near(stat(b, 'daily_activity', 'category:application_usage').baseline_mean, 3);
    near(stat(b, 'daily_activity', 'category:clipboard_activity').baseline_mean, 1);
    near(stat(b, 'daily_activity', 'block:06-12').baseline_mean, 10);
    near(m.details.hourly_mean[10], 10);
    // Round 2's overall_activity zero-fills ALL 16 days; daily_activity does not.
    assert.equal(stat(b, 'overall_activity', 'total').sample_count, 16);
    near(stat(b, 'overall_activity', 'total').baseline_mean, 7.5);
  });

  test('telemetry gap: quiet days WITHOUT liveness evidence are gaps, not zeros', async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'daily_activity');
    assert.equal(m.gap_days, 4);
    assert.equal(m.telemetry_status, 'partial');
    assert.equal(m.details.verified_zero_days, 0);
    // Said plainly, because the mean is then over active days only.
    assert.equal(m.details.data_quality, 'active_days_only');
  });

  test('inactive days with confirmed telemetry ARE verified zeros', async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    await addLiveness(db, endpoint, daysBetween('2026-09-20', '2026-10-05'));
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'daily_activity');
    assert.equal(m.observed_days, 16);
    assert.equal(m.gap_days, 0);
    assert.equal(m.telemetry_status, 'verified');
    assert.equal(m.details.verified_zero_days, 4);
    assert.equal(m.details.data_quality, 'complete');
    const t = stat(b, 'daily_activity', 'total');
    assert.equal(t.sample_count, 16);
    near(t.baseline_mean, 7.5);
    near(t.baseline_standard_deviation, sd([...new Array(12).fill(10), 0, 0, 0, 0]), 1e-5);
  });

  test('a day needs enough heartbeat hours to be verified (default 4)', async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    await addLiveness(db, endpoint, daysBetween('2026-10-02', '2026-10-05'), { hours: 3 });
    let m = aggMod(await agg(ALICE), 'daily_activity');
    assert.equal(m.observed_days, 12);
    assert.equal(m.gap_days, 4);
    await addLiveness(db, endpoint, daysBetween('2026-10-02', '2026-10-05'), { hours: 4 });
    m = aggMod(await agg(ALICE), 'daily_activity');
    assert.equal(m.observed_days, 16);
    assert.equal(m.gap_days, 0);
  });

  test('liveness only counts for devices the user was actually seen on', async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    await addLiveness(db, endpoint2, daysBetween('2026-10-02', '2026-10-05')); // someone else's machine
    const m = aggMod(await agg(ALICE), 'daily_activity');
    assert.equal(m.observed_days, 12);
  });

  test('multiple activity categories: shares sum to one', async () => {
    await addDays(db, ALICE, D12, mix(null));
    const b = await svc.createBaseline(ALICE, o());
    const cats = b.statistics.filter((s) => s.activity_type === 'daily_activity' && s.metric_key.startsWith('category:'));
    assert.equal(cats.length, 3);
    near(cats.reduce((a, c) => a + (c.share || 0), 0), 1, 1e-5);
  });

  test('insufficient samples -> insufficient_data with every failing rule, no statistics', async () => {
    await addDays(db, ALICE, daysBetween('2026-09-20', '2026-09-22'), mix(null));
    const b = await svc.createBaseline(ALICE, o());
    const m = mod(b, 'daily_activity');
    assert.equal(m.status, 'insufficient_data');
    assert.equal(m.status_reason, 'too_few_events,too_few_observed_days,too_few_active_days');
    assert.equal(b.statistics.filter((s) => s.activity_type === 'daily_activity').length, 0);
  });

  test('events with a guessed timestamp are excluded, never counted into a day', async () => {
    await addDays(db, ALICE, D12, mix(null));
    await addEvents(db, { user: ALICE, day: '2026-09-25', count: 50, flags: ['timestamp_missing'] });
    const b = await svc.createBaseline(ALICE, o());
    near(stat(b, 'daily_activity', 'total').baseline_mean, 10);
    assert.equal(mod(b, 'daily_activity').event_count, 120);
  });
});

describe('lifecycle', () => {
  async function seedFull() {
    await setHours('org', null);
    await addDays(db, ALICE, D12, mix(endpoint));
    await addLiveness(db, endpoint, daysBetween('2026-09-20', '2026-10-05'), { clip: true });
  }

  test('creation persists the header, every statistic and the four module rows atomically', async () => {
    await seedFull();
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.rules_version, 2);
    assert.deepEqual(b.modules.map((m) => m.module), ['after_hours', 'clipboard_frequency', 'customer_profile_access', 'daily_activity']);
    assert.equal(await count('select count(*) n from public.ueba_baseline_modules'), 4);
    for (const t of ['overall_activity', 'file_access', 'application_usage', 'clipboard_activity', 'daily_activity', 'after_hours_activity']) {
      assert.ok(b.statistics.some((s) => s.activity_type === t), `missing ${t}`);
    }
    assert.equal(mod(b, 'customer_profile_access').status, 'unavailable');
  });

  test('the statistical contract: required fields, observation window, data quality', async () => {
    await seedFull();
    await svc.createBaseline(ALICE, o());
    const inputs = await svc.getStatisticalInputs(ALICE, { activityType: 'daily_activity', metricKey: 'total' }, { client });
    assert.equal(inputs.statistics.length, 1);
    const row = inputs.statistics[0];
    assert.equal(row.user_id, ALICE);
    assert.equal(row.activity_type, 'daily_activity');
    assert.equal(row.metric_key, 'total');
    assert.equal(typeof row.baseline_mean, 'number');
    assert.equal(typeof row.baseline_standard_deviation, 'number');
    assert.equal(row.sample_count, 16);
    assert.deepEqual(Object.keys(row.observation_window), ['start', 'end', 'days', 'tz']);
    assert.equal(row.observation_window.tz, 'UTC');
    assert.deepEqual(Object.keys(row.supporting).sort(), ['active_days', 'event_count', 'max_daily', 'p95_daily', 'share']);
    assert.equal(row.data_quality.module, 'daily_activity');
    assert.equal(row.data_quality.module_status, 'ready');
    // Filtered by activity type, the module list is filtered the same way.
    assert.deepEqual(inputs.modules.map((m) => m.module), ['daily_activity']);
    assert.equal((await svc.getStatisticalInputs(ALICE, {}, { client })).modules.length, 4);
    assert.ok(inputs.calculated_at);
    await assert.rejects(svc.getStatisticalInputs(ALICE, { activityType: 'bogus' }, { client }), svc.UebaInputError);
  });

  test('a ready module still serves rows while the core baseline is insufficient', async () => {
    await addDays(db, ALICE, D12, [{ ...CLIP, type: 'clipboard.copy', count: 2 }]); // 24 events < 50
    const b = await svc.createBaseline(ALICE, o());
    assert.equal(b.status, 'insufficient_data');
    const clip = await svc.getStatisticalInputs(ALICE, { activityType: 'clipboard_activity' }, { client });
    assert.ok(clip.statistics.length > 0);
    const core = await svc.getStatisticalInputs(ALICE, { activityType: 'overall_activity' }, { client });
    assert.equal(core.statistics.length, 0);
  });

  test('recalculation is idempotent: same data -> identical statistics and modules, no duplicates', async () => {
    await seedFull();
    const first = await svc.createBaseline(ALICE, o());
    const second = await svc.recalculateBaseline(ALICE, o({ force: true }));
    const third = await svc.recalculateBaseline(ALICE, o({ force: true }));
    assert.equal(third.revision, 3);
    assert.equal(first.baseline_id, third.baseline_id);
    assert.deepEqual(third.statistics, first.statistics);
    assert.deepEqual(third.modules, first.modules);
    assert.deepEqual(second.modules, first.modules);
    assert.equal(await count('select count(*) n from public.ueba_baseline_modules'), 4);
    assert.equal(await count('select count(*) n from public.ueba_baseline_stats'), first.statistics.length);
  });

  test('recalculation picks up new evidence and reflects configuration changes', async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    const first = await svc.createBaseline(ALICE, o());
    assert.equal(mod(first, 'after_hours').status, 'unconfigured');
    await setHours('org', null);
    await addLiveness(db, endpoint, daysBetween('2026-10-02', '2026-10-05'));
    const second = await svc.recalculateBaseline(ALICE, o({ force: true }));
    assert.equal(mod(second, 'after_hours').status, 'ready');
    assert.equal(mod(second, 'daily_activity').observed_days, 16);
    assert.equal(second.revision, 2);
  });

  test('configurable window: a shorter window clamps the module minimums to the window', async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    const b = await svc.createBaseline(ALICE, o({ windowDays: 7 }));
    assert.equal(b.window_days, 7);
    assert.deepEqual(b.thresholds, { min_events: 50, min_active_days: 5, min_observed_days: 7, top_n: 20 });
    // Only Sep 29 - Oct 1 of the activity falls inside a 7-day window.
    assert.equal(mod(b, 'daily_activity').observed_days, 3);
  });

  test('a failed store leaves the previous baseline and modules untouched (atomic)', async () => {
    await seedFull();
    const before = await svc.createBaseline(ALICE, o());
    const spec = await baselineRepo.aggregateSpecialized({ userId: ALICE, to: NOW, windowDays: 30, tz: 'UTC', minLiveHours: 4 }, client);
    await assert.rejects(baselineRepo.store('update', {
      userId: ALICE, status: 'ready', reason: null, windowDays: 30, tz: 'UTC',
      observationStart: before.observation_start, observationEnd: before.observation_end,
      sampleCount: 1, activeDays: 1, observedDays: 1, excludedEventCount: 0, thresholds: {},
      rulesVersion: 2, nextRefreshAt: NOW, calculatedAt: NOW,
      stats: spec.stats,
      modules: [{ module: 'daily_activity', activity_type: 'daily_activity', status: 'bogus', telemetry_status: 'verified', observed_days: 1, active_days: 1, gap_days: 0, event_count: 1, details: {} }],
    }, client));
    const after = await svc.getBaseline(ALICE, { client });
    assert.equal(after.revision, before.revision);
    assert.deepEqual(after.statistics, before.statistics);
    assert.deepEqual(after.modules, before.modules);
  });

  test('a baseline built by older rules is due for rebuild; the scheduler upgrades it', async () => {
    await seedFull();
    await svc.createBaseline(ALICE, o());
    await db.exec(`update public.ueba_user_baselines set rules_version = 1, next_refresh_at = '2099-01-01'`);
    await db.exec('delete from public.ueba_baseline_modules');
    assert.equal((await baselineRepo.candidates({ now: NOW }, client)).length, 0);
    const due = await baselineRepo.candidates({ now: NOW, rulesVersion: 2 }, client);
    assert.equal(due.length, 1);
    assert.equal(due[0].reason, 'due');
    const summary = await refreshDueBaselines({ client, now: NOW });
    assert.equal(summary.considered, 1);
    assert.equal(summary.failed, 0);
    const b = await svc.getBaseline(ALICE, { client });
    assert.equal(b.rules_version, 2);
    assert.equal(b.modules.length, 4);
  });

  test('scheduler new-user path builds the specialized modules too', async () => {
    await addDays(db, ALICE, daysBetween('2026-10-02', '2026-10-05'), [{ count: 3, category: 'file_access', hour: 9 }]);
    await addEvents(db, { user: ALICE, day: '2026-10-06', hour: 8, count: 2, category: 'file_access' });
    const summary = await refreshDueBaselines({ client, now: NOW });
    assert.equal(summary.considered, 1);
    assert.equal(summary.failed, 0);
    const b = await svc.getBaseline(ALICE, { client });
    assert.equal(b.modules.length, 4);
  });

  test('unknown users still persist nothing (modules included)', async () => {
    await assert.rejects(svc.createBaseline('acme\\ghost', o()), svc.BaselineNotFoundError);
    assert.equal(await count('select count(*) n from public.ueba_baseline_modules'), 0);
    assert.equal(await count('select count(*) n from public.ueba_user_baselines'), 0);
  });

  test("one user's specialized baseline never contains another user's events", async () => {
    await addDays(db, ALICE, D12, mix(endpoint));
    await addDays(db, BOB, D12, [{ count: 40, ...CLIP, type: 'clipboard.copy' }]);
    const b = await svc.createBaseline(ALICE, o());
    near(stat(b, 'daily_activity', 'total').baseline_mean, 10);
    near(stat(b, 'clipboard_activity', 'total')?.baseline_mean ?? 1, 1);
  });
});

describe('liveness ledger', () => {
  function liveClient() {
    return {
      rpc: client.rpc.bind(client),
      from(table) {
        if (table === 'endpoints') {
          return {
            select: () => ({
              eq: (_c, v) => ({
                maybeSingle: async () => ({ data: (await db.query('select id, group_id from public.endpoints where id = $1', [v])).rows[0] || null, error: null }),
              }),
            }),
          };
        }
        if (table === 'policies') {
          return { select: async () => ({ data: (await db.query('select * from public.policies')).rows, error: null }) };
        }
        throw new Error(`unexpected table ${table}`);
      },
    };
  }
  const rows = async () => (await db.query('select endpoint_id, hour_start, clipboard_monitored from public.ueba_endpoint_liveness order by hour_start')).rows;

  test('one row per endpoint per UTC hour; clipboard flag is AND-ed within the hour', async () => {
    const t = '2026-10-06T10:05:00Z';
    await client.rpc('ueba_liveness_record', { p_endpoint_id: endpoint, p_at: t, p_clipboard: true });
    await client.rpc('ueba_liveness_record', { p_endpoint_id: endpoint, p_at: '2026-10-06T10:55:00Z', p_clipboard: false });
    await client.rpc('ueba_liveness_record', { p_endpoint_id: endpoint, p_at: '2026-10-06T10:56:00Z', p_clipboard: true });
    const r = await rows();
    assert.equal(r.length, 1);
    assert.equal(new Date(r[0].hour_start).toISOString(), '2026-10-06T10:00:00.000Z');
    assert.equal(r[0].clipboard_monitored, false);
  });

  test('recordHeartbeat: writes once per hour, derives the clipboard policy, never throws', async () => {
    const c = liveClient();
    const cache = new Map();
    const t0 = new Date('2026-10-06T10:05:00Z');
    assert.equal(await recordHeartbeat(endpoint, { client: c, cache, now: t0 }), true);
    assert.equal(await recordHeartbeat(endpoint, { client: c, cache, now: new Date('2026-10-06T10:35:00Z') }), false); // same hour: skipped
    assert.equal((await rows()).length, 1);
    assert.equal((await rows())[0].clipboard_monitored, false); // no clipboard policy yet
    await db.exec(`insert into public.policies (name, type, target_type, enabled) values ('clip', 'monitor_clipboard', 'all', true)`);
    assert.equal(await recordHeartbeat(endpoint, { client: c, cache, now: new Date('2026-10-06T11:05:00Z') }), true);
    assert.equal((await rows())[1].clipboard_monitored, true);
    await db.exec(`update public.policies set enabled = false`);
    assert.equal(await recordHeartbeat(endpoint, { client: c, cache, now: new Date('2026-10-06T12:05:00Z') }), true);
    assert.equal((await rows())[2].clipboard_monitored, false);
    // Failures are swallowed: the heartbeat must never break.
    const broken = { rpc: async () => ({ data: null, error: { message: 'db down' } }), from: () => { throw new Error('boom'); } };
    assert.equal(await recordHeartbeat(endpoint, { client: broken, cache: new Map(), now: t0 }), false);
  });

  test('pruning removes only rows past retention', async () => {
    await client.rpc('ueba_liveness_record', { p_endpoint_id: endpoint, p_at: '2026-04-01T10:00:00Z', p_clipboard: true });
    await client.rpc('ueba_liveness_record', { p_endpoint_id: endpoint, p_at: '2026-10-05T10:00:00Z', p_clipboard: true });
    assert.equal(await pruneLiveness({ retentionDays: 100, now: NOW, client }), 1);
    assert.equal((await rows()).length, 1);
  });

  test('deleting an endpoint removes its liveness and working-hours rows', async () => {
    const e = await createEndpoint(db);
    await client.rpc('ueba_liveness_record', { p_endpoint_id: e, p_at: '2026-10-05T10:00:00Z', p_clipboard: true });
    await setHours('endpoint', e);
    await db.query('delete from public.endpoints where id = $1', [e]);
    assert.equal(await count('select count(*) n from public.ueba_endpoint_liveness where endpoint_id = $1', [e]), 0);
    assert.equal(await count(`select count(*) n from public.ueba_working_hours where scope = 'endpoint' and endpoint_id = $1`, [e]), 0);
  });
});
