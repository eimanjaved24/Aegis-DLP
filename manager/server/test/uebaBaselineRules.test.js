// UEBA baseline rules (pure): sufficiency decisions, refresh timing, the
// statistical-input mapping and configuration parsing. No database.
const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const { loadConfig, DEFAULTS } = require('../src/lib/ueba/baseline/config');
const rules = require('../src/lib/ueba/baseline/rules');

const cfg = loadConfig({});
const facts = (o = {}) => ({
  user_known: true,
  window_days: 30,
  event_count: 200,
  observed_days: 20,
  active_days: 15,
  excluded_bad_timestamp: 0,
  observation_end: '2026-10-06T00:00:00+00:00',
  last_event_any_at: '2026-10-05T10:00:00+00:00',
  ...o,
});

describe('decideStatus', () => {
  test('ready when events, observed days and active days all meet the thresholds', () => {
    const d = rules.decideStatus(facts(), cfg);
    assert.equal(d.status, 'ready');
    assert.equal(d.reason, null);
    assert.deepEqual(d.thresholds, { min_events: 50, min_active_days: 5, min_observed_days: 10, top_n: 20 });
  });

  test('a user never seen in the event stream has no status (not found)', () => {
    assert.equal(rules.decideStatus(facts({ user_known: false }), cfg).status, null);
    assert.equal(rules.decideStatus(null, cfg).status, null);
  });

  test('too few events -> insufficient_data', () => {
    const d = rules.decideStatus(facts({ event_count: 49 }), cfg);
    assert.equal(d.status, 'insufficient_data');
    assert.equal(d.reason, 'too_few_events');
  });

  test('exactly the minimum is sufficient (boundaries are inclusive)', () => {
    assert.equal(rules.decideStatus(facts({ event_count: 50, observed_days: 10, active_days: 5 }), cfg).status, 'ready');
  });

  test('observation period too short -> insufficient_data', () => {
    const d = rules.decideStatus(facts({ observed_days: 6 }), cfg);
    assert.equal(d.status, 'insufficient_data');
    assert.equal(d.reason, 'observation_period_too_short');
  });

  test('too few active days -> insufficient_data; every failing rule is reported', () => {
    const d = rules.decideStatus(facts({ active_days: 2, event_count: 10 }), cfg);
    assert.equal(d.status, 'insufficient_data');
    assert.equal(d.reason, 'too_few_events,too_few_active_days');
  });

  test('known user, nothing in the window -> inactive', () => {
    const d = rules.decideStatus(facts({ event_count: 0, observed_days: 0, active_days: 0, last_event_any_at: '2026-07-01T00:00:00+00:00' }), cfg);
    assert.equal(d.status, 'inactive');
    assert.equal(d.reason, 'no_events_in_window');
  });

  test('inactive reason records events dropped for bad timestamps', () => {
    const d = rules.decideStatus(facts({ event_count: 0, excluded_bad_timestamp: 4, last_event_any_at: '2026-07-01T00:00:00+00:00' }), cfg);
    assert.equal(d.status, 'inactive');
    assert.match(d.reason, /excluded_bad_timestamp=4/);
  });

  test('active only on the in-progress day (new user) -> insufficient_data, not inactive', () => {
    const d = rules.decideStatus(facts({ event_count: 0, last_event_any_at: '2026-10-06T08:00:00+00:00' }), cfg);
    assert.equal(d.status, 'insufficient_data');
    assert.equal(d.reason, 'no_complete_day_yet');
  });

  test('a minimum period longer than the window is clamped so it can be met', () => {
    const strict = loadConfig({ UEBA_BASELINE_MIN_OBSERVED_DAYS: '60', UEBA_BASELINE_MIN_ACTIVE_DAYS: '60' });
    const d = rules.decideStatus(facts({ window_days: 14, observed_days: 14, active_days: 14 }), strict, 14);
    assert.equal(d.thresholds.min_observed_days, 14);
    assert.equal(d.thresholds.min_active_days, 14);
    assert.equal(d.status, 'ready');
  });
});

describe('nextRefreshAt', () => {
  const now = new Date('2026-10-06T12:00:00.000Z');
  test('ready and inactive baselines refresh after refreshHours', () => {
    assert.equal(rules.nextRefreshAt('ready', now, cfg).toISOString(), '2026-10-07T12:00:00.000Z');
    assert.equal(rules.nextRefreshAt('inactive', now, cfg).toISOString(), '2026-10-07T12:00:00.000Z');
  });
  test('insufficient_data is re-checked sooner', () => {
    assert.equal(rules.nextRefreshAt('insufficient_data', now, cfg).toISOString(), '2026-10-06T18:00:00.000Z');
  });
  test('the retry interval never exceeds the refresh interval', () => {
    const c = loadConfig({ UEBA_BASELINE_REFRESH_HOURS: '2', UEBA_BASELINE_RETRY_HOURS: '10' });
    assert.equal(rules.nextRefreshAt('insufficient_data', now, c).toISOString(), '2026-10-06T14:00:00.000Z');
  });
});

describe('toStatisticalInputs (the anomaly engine contract)', () => {
  const baseline = {
    user_id: 'acme\\alice', status: 'ready', window_days: 30, tz: 'UTC',
    observation_start: '2026-09-06T00:00:00+00:00', observation_end: '2026-10-06T00:00:00+00:00',
    stats: [
      { activity_type: 'file_access', metric_key: 'total', baseline_mean: '3.75', baseline_stddev: '3', sample_count: 16, event_count: 60, active_days: 10, max_daily: 6, p95_daily: '6', share: null },
      { activity_type: 'application_usage', metric_key: 'app:excel.exe', baseline_mean: 1.875, baseline_stddev: null, sample_count: 1, event_count: 2, active_days: 1, max_daily: 2, p95_daily: 2, share: '0.75' },
    ],
  };

  test('maps each statistic to the contract fields (observed_value is the caller\'s)', () => {
    const rows = rules.toStatisticalInputs(baseline);
    assert.equal(rows.length, 2);
    assert.deepEqual(Object.keys(rows[0]).sort(), [
      'activity_type', 'baseline_mean', 'baseline_standard_deviation', 'metric_key',
      'observation_window', 'sample_count', 'supporting', 'user_id',
    ]);
    assert.equal(rows[0].baseline_mean, 3.75);
    assert.equal(rows[0].baseline_standard_deviation, 3);
    assert.equal(rows[0].sample_count, 16);
    assert.deepEqual(rows[0].observation_window, {
      start: '2026-09-06T00:00:00+00:00', end: '2026-10-06T00:00:00+00:00', days: 30, tz: 'UTC',
    });
    assert.ok(!('observed_value' in rows[0]));
  });

  test('numeric strings from the database become numbers; a missing stddev stays null', () => {
    const rows = rules.toStatisticalInputs(baseline);
    assert.equal(typeof rows[0].baseline_mean, 'number');
    assert.equal(rows[1].baseline_standard_deviation, null);
    assert.equal(rows[1].supporting.share, 0.75);
  });

  test('only ready baselines yield statistics', () => {
    assert.deepEqual(rules.toStatisticalInputs({ ...baseline, status: 'insufficient_data' }), []);
    assert.deepEqual(rules.toStatisticalInputs({ ...baseline, status: 'inactive' }), []);
    assert.deepEqual(rules.toStatisticalInputs(null), []);
  });
});

describe('loadConfig', () => {
  test('defaults', () => {
    assert.equal(cfg.windowDays, DEFAULTS.windowDays);
    assert.equal(cfg.minEvents, 50);
    assert.equal(cfg.tz, 'UTC');
  });
  test('valid overrides are applied', () => {
    const c = loadConfig({ UEBA_BASELINE_WINDOW_DAYS: '14', UEBA_BASELINE_MIN_EVENTS: '10', UEBA_BASELINE_TZ: 'Asia/Karachi' });
    assert.equal(c.windowDays, 14);
    assert.equal(c.minEvents, 10);
    assert.equal(c.tz, 'Asia/Karachi');
  });
  test('invalid or out-of-range values fall back to the default instead of crashing', () => {
    const c = loadConfig({
      UEBA_BASELINE_WINDOW_DAYS: '3', UEBA_BASELINE_MIN_EVENTS: 'lots', UEBA_BASELINE_TOP_N: '500',
      UEBA_BASELINE_TZ: 'not a zone!', UEBA_BASELINE_REFRESH_HOURS: '-1',
    });
    assert.equal(c.windowDays, 30);
    assert.equal(c.minEvents, 50);
    assert.equal(c.topN, 20);
    assert.equal(c.tz, 'UTC');
    assert.equal(c.refreshHours, 24);
  });
  test('the configuration object is frozen', () => {
    assert.throws(() => { 'use strict'; cfg.minEvents = 1; }, TypeError);
  });
});
