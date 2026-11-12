// UEBA daily pipeline, Round 1: robustness / adversarial tests for the daily
// observation layer. They try to break it: awkward time zones (DST at midnight,
// half-hour DST), events exactly on local midnights, hostile ids / keys / days,
// parallel calls, extreme dates, and ambient UEBA_* environment settings.
// Properties, not examples: every event is counted in exactly one local day, and
// local days tile time with no gap and no overlap.
for (const k of Object.keys(process.env)) if (k.startsWith('UEBA_')) delete process.env[k];
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const obs = require('../src/lib/ueba/observation');
let db; let c;
before(async () => { ({ db } = await createMigratedDb()); c = makeRpcClient(db); });
after(async () => db.close());
const call = (a) => c.rpc('ueba_daily_observation', { p_user_id: 'acme\\alice', p_day: '2026-09-25', p_tz: 'UTC', p_keys: null, p_min_live_hours: 4, p_lookback_days: 30, p_now: '2027-01-01T00:00:00Z', p_settle_seconds: 0, ...a });

test('PROPERTY: day boundaries tile time (no gap, no overlap) in awkward zones, every day 2016-2030', async () => {
  for (const tz of ['America/Sao_Paulo', 'America/Havana', 'Asia/Beirut', 'Australia/Lord_Howe', 'Africa/Cairo', 'America/Santiago', 'Pacific/Apia', 'Asia/Karachi', 'Europe/London']) {
    const r = await db.query(`
      with d as (select (date '2016-01-01' + g)::date as day from generate_series(0, 5300) g),
      b as (select day, (day::timestamp at time zone $1) as s, ((day + 1)::timestamp at time zone $1) as e from d)
      select count(*) filter (where e <> lead_s) as gaps,
             count(*) filter (where e - s < interval '22 hours' or e - s > interval '26 hours') as odd_len,
             count(*) filter (where e <= s) as non_positive
      from (select *, lead(s) over (order by day) as lead_s from b) x where lead_s is not null`, [tz]);
    assert.equal(Number(r.rows[0].gaps), 0, `${tz}: gaps`);
    assert.equal(Number(r.rows[0].non_positive), 0, `${tz}: non-positive days`);
    assert.equal(Number(r.rows[0].odd_len), 0, `${tz}: day length outside 22-26h`);
  }
});

test('PROPERTY: every event is counted in exactly one local day (random times, tricky zones)', async () => {
  for (const tz of ['America/Sao_Paulo', 'Australia/Lord_Howe', 'America/Havana', 'Asia/Karachi']) {
    await db.exec('delete from public.ueba_events');
    await db.query(`insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id)
      select 'acme\\prop', 'event', 'file.create', 'file_access',
             timestamptz '2018-09-01 00:00:00+00' + (random() * interval '210 days'), 'file_events', 'p' || g
      from generate_series(1, 600) g`);
    // plus the nasty instants: exactly on every local midnight of a DST-heavy year
    await db.query(`insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id)
      select 'acme\\prop', 'event', 'file.create', 'file_access', ((date '2018-10-01' + g)::timestamp at time zone $1), 'file_events', 'm' || g
      from generate_series(0, 150) g`, [tz]);
    const total = Number((await db.query(`select count(*) c from public.ueba_events`)).rows[0].c);
    let sum = 0;
    const days = (await db.query(`select (date '2018-08-29' + g)::date d from generate_series(0, 215) g`)).rows;
    for (const { d } of days) {
      const day = d.toISOString().slice(0, 10);
      // eslint-disable-next-line no-await-in-loop
      const f = (await call({ p_user_id: 'acme\\prop', p_day: day, p_tz: tz })).data;
      sum += f.event_count;
    }
    assert.equal(sum, total, `${tz}: counted ${sum} of ${total}`);
  }
});

test('HOSTILE user ids never break out and never throw a SQL error', async () => {
  const before = Number((await db.query('select count(*) c from public.ueba_events')).rows[0].c);
  for (const u of ["x'; drop table public.ueba_events; --", 'a" or 1=1 --', '\\', 'ACME\\ALICE ', '日本語\\ユーザー', '\u0000x', '%', '_', 'x'.repeat(256)]) {
    const r = await call({ p_user_id: u }).catch((e) => ({ error: { message: String(e.message) } }));
    assert.ok(r.error ? /user is required|invalid|null|0x00|zero/i.test(r.error.message) : r.data.event_count === 0, JSON.stringify([u.slice(0, 20), r.error]));
  }
  assert.equal((await call({ p_user_id: 'x'.repeat(257) })).error.code, '22023');
  assert.equal(Number((await db.query('select count(*) c from public.ueba_events')).rows[0].c), before);
});

test('HOSTILE keys: junk entries, duplicates, huge arrays, wrong types', async () => {
  const dup = [{ activity_type: 'file_access', metric_key: 'total' }, { activity_type: 'file_access', metric_key: 'total' }];
  const r = await call({ p_keys: [...dup, 5, null, 'x', [], { activity_type: null }, { metric_key: 'a' }] });
  assert.equal(r.error, null);
  assert.equal(r.data.metrics.filter((m) => m.metric_key === 'total' && m.activity_type === 'file_access').length, 1, 'duplicate key must not duplicate the row');
  assert.equal((await call({ p_keys: Array.from({ length: 2001 }, () => ({})) })).error.code, '22023');
  assert.equal((await call({ p_keys: '"x"' })).error.code, '22023');
});

test('HOSTILE days at the Node layer', async () => {
  for (const d of ['2026-10-06 ', ' 2026-10-06', '２０２６-10-06', '2026-10-06T00:00', '2026-13-01', '0000-00-00', null, undefined, 20261006, new Date(), {}, [], '2026-10-06\n', "2026-10-06'--"]) {
    await assert.rejects(obs.getDailyObservations('acme\\alice', d, { client: c, now: new Date('2026-10-08T12:00:00Z') }), /day must be/, String(d));
  }
});

test('CONCURRENCY: 25 parallel observations give identical results', async () => {
  const rs = await Promise.all(Array.from({ length: 25 }, () => call({})));
  for (const r of rs) assert.deepEqual(r.data, rs[0].data);
});

test('EXTREME days: far past / far future are handled, not guessed', async () => {
  const future = await call({ p_day: '2099-12-31', p_now: '2026-10-08T00:00:00Z' });
  assert.equal(future.data.day_complete, false);
  assert.equal((await call({ p_day: '2100-01-02' })).error.code, '22023');
  assert.equal((await call({ p_day: '1999-12-31' })).error.code, '22023');
});
