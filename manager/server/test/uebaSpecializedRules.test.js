// Round 3 pure rules: module status decisions, which statistics a module may
// store, the statistical-input mapping, configuration, and the customer-profile
// event normalizer. No database.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const sp = require('../src/lib/ueba/baseline/specialized');
const rules = require('../src/lib/ueba/baseline/rules');
const { loadConfig, RULES_VERSION, DEFAULTS } = require('../src/lib/ueba/baseline/config');
const { normalizeCustomerProfileAccess } = require('../src/lib/ueba/customerProfile');

const cfg = loadConfig({});
const fact = (module, o = {}) => ({
  module, observed_days: 12, active_days: 12, gap_days: 0, event_count: 120, extra: {}, ...o,
});
const decide = (facts) => Object.fromEntries(sp.decideModules(facts, cfg, 30).map((m) => [m.module, m]));

describe('configuration', () => {
  test('defaults: 10 observed days (matches the statistical engine), rules version 2', () => {
    assert.equal(RULES_VERSION, 2);
    assert.equal(DEFAULTS.minObservedDays, 10);
    assert.equal(cfg.minLiveHours, 4);
    assert.equal(cfg.afterHoursPatternShare, 0.3);
    assert.equal(cfg.afterHoursPatternMinDays, 5);
    assert.equal(cfg.livenessRetentionDays, 100);
  });
  test('environment overrides are validated and clamped back to defaults', () => {
    const c = loadConfig({
      UEBA_BASELINE_MIN_LIVE_HOURS: '8', UEBA_BASELINE_AFTER_HOURS_PATTERN_SHARE: '0.5',
      UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS: '3', UEBA_LIVENESS_RETENTION_DAYS: '200',
    });
    assert.deepEqual([c.minLiveHours, c.afterHoursPatternShare, c.afterHoursPatternMinDays, c.livenessRetentionDays], [8, 0.5, 3, 200]);
    const bad = loadConfig({
      UEBA_BASELINE_MIN_LIVE_HOURS: '0', UEBA_BASELINE_AFTER_HOURS_PATTERN_SHARE: '5',
      UEBA_BASELINE_AFTER_HOURS_PATTERN_MIN_DAYS: 'x', UEBA_LIVENESS_RETENTION_DAYS: '1',
    });
    assert.deepEqual([bad.minLiveHours, bad.afterHoursPatternShare, bad.afterHoursPatternMinDays, bad.livenessRetentionDays], [4, 0.3, 5, 100]);
  });
});

describe('module decisions', () => {
  test('always one row per module, in a stable order, even with no facts', () => {
    const m = sp.decideModules([], cfg, 30);
    assert.deepEqual(m.map((x) => x.module), ['clipboard_frequency', 'customer_profile_access', 'after_hours', 'daily_activity']);
    assert.ok(m.every((x) => x.status !== 'ready'));
  });

  test('clipboard: no evidence is UNAVAILABLE, never a zero baseline', () => {
    const m = decide([fact('clipboard_frequency', { observed_days: 0, active_days: 0, event_count: 0 })]).clipboard_frequency;
    assert.deepEqual([m.status, m.status_reason, m.telemetry_status], ['unavailable', 'no_clipboard_telemetry', 'none']);
  });
  test('clipboard: verified zero activity is READY; fewer than the minimum days is insufficient', () => {
    const ready = decide([fact('clipboard_frequency', { active_days: 0, event_count: 0 })]).clipboard_frequency;
    assert.equal(ready.status, 'ready');
    assert.equal(ready.telemetry_status, 'verified');
    assert.equal(ready.details.verified_zero_days, 12);
    const few = decide([fact('clipboard_frequency', { observed_days: 9, active_days: 9 })]).clipboard_frequency;
    assert.equal(few.status, 'insufficient_data');
    assert.equal(decide([fact('clipboard_frequency', { observed_days: 10, active_days: 10 })]).clipboard_frequency.status, 'ready');
  });

  test('profile: no feed and no events -> unavailable/no_source; feed alive -> zero is valid', () => {
    const none = decide([fact('customer_profile_access', { observed_days: 0, active_days: 0, event_count: 0, extra: { feed_present: false } })]).customer_profile_access;
    assert.deepEqual([none.status, none.status_reason, none.telemetry_status], ['unavailable', 'no_upstream_source', 'no_source']);
    const alive = decide([fact('customer_profile_access', { active_days: 0, event_count: 0, extra: { feed_present: true } })]).customer_profile_access;
    assert.equal(alive.status, 'ready');
  });

  test('after-hours: unconfigured vs no events vs ready (+ established pattern)', () => {
    const unconf = decide([fact('after_hours', { extra: { scheduled_events: 0, unscheduled_events: 80 } })]).after_hours;
    assert.deepEqual([unconf.status, unconf.telemetry_status], ['unconfigured', 'unconfigured']);
    const empty = decide([fact('after_hours', { extra: { scheduled_events: 0, unscheduled_events: 0 } })]).after_hours;
    assert.equal(empty.status, 'insufficient_data');
    const ready = decide([fact('after_hours', { active_days: 6, event_count: 12, extra: { scheduled_events: 200, unscheduled_events: 0 } })]).after_hours;
    assert.equal(ready.status, 'ready');
    assert.equal(ready.details.established_pattern, true); // 6 of 12 days >= 30% and >= 5 days
    assert.equal(ready.details.after_hours_day_share, 0.5);
    const few = decide([fact('after_hours', { active_days: 4, extra: { scheduled_events: 200, unscheduled_events: 0 } })]).after_hours;
    assert.equal(few.details.established_pattern, false); // fewer than 5 days
    const rare = decide([fact('after_hours', { observed_days: 30, active_days: 5, extra: { scheduled_events: 200, unscheduled_events: 0 } })]).after_hours;
    assert.equal(rare.details.established_pattern, false); // 5/30 < 30%
    const partial = decide([fact('after_hours', { extra: { scheduled_events: 200, unscheduled_events: 3 } })]).after_hours;
    assert.equal(partial.details.partially_configured, true);
    const thin = decide([fact('after_hours', { extra: { scheduled_events: 20, unscheduled_events: 0 } })]).after_hours;
    assert.match(thin.status_reason, /too_few_events/);
  });

  test('daily: data quality distinguishes complete / partial / active-days-only', () => {
    const q = (o) => decide([fact('daily_activity', o)]).daily_activity.details.data_quality;
    assert.equal(q({ gap_days: 0 }), 'complete');
    assert.equal(q({ observed_days: 16, active_days: 12, gap_days: 0 }), 'complete');
    assert.equal(q({ observed_days: 14, active_days: 12, gap_days: 2 }), 'partial_coverage');
    assert.equal(q({ observed_days: 12, active_days: 12, gap_days: 4 }), 'active_days_only');
  });

  test('daily: every failing rule is reported', () => {
    const m = decide([fact('daily_activity', { observed_days: 3, active_days: 3, event_count: 10 })]).daily_activity;
    assert.equal(m.status, 'insufficient_data');
    assert.equal(m.status_reason, 'too_few_events,too_few_observed_days,too_few_active_days');
  });

  test('a short window clamps the minimum observed days to the window', () => {
    const m = sp.decideModules([fact('clipboard_frequency', { observed_days: 7, active_days: 7 })], cfg, 7).find((x) => x.module === 'clipboard_frequency');
    assert.equal(m.status, 'ready');
  });

  test('garbage facts never throw and never produce ready', () => {
    const m = sp.decideModules([{ module: 'daily_activity', observed_days: 'x', event_count: null }, null].filter(Boolean), cfg, 30);
    assert.equal(m.find((x) => x.module === 'daily_activity').status, 'insufficient_data');
  });
});

describe('statistics entitlement and the statistical contract', () => {
  const stats = [
    { activity_type: 'overall_activity', metric_key: 'total', sample_count: 5 },
    { activity_type: 'daily_activity', metric_key: 'total', sample_count: 5 },
    { activity_type: 'clipboard_activity', metric_key: 'total', sample_count: 5 },
    { activity_type: 'daily_activity', metric_key: 'category:x', sample_count: 0 },
  ];
  const mods = [
    { module: 'daily_activity', activity_type: 'daily_activity', status: 'ready' },
    { module: 'clipboard_frequency', activity_type: 'clipboard_activity', status: 'unavailable' },
  ];
  test('core rows need a ready core baseline; module rows need a ready module with samples', () => {
    assert.deepEqual(sp.entitledStats('ready', stats, mods).map((s) => `${s.activity_type}:${s.metric_key}`), ['overall_activity:total', 'daily_activity:total']);
    assert.deepEqual(sp.entitledStats('insufficient_data', stats, mods).map((s) => s.activity_type), ['daily_activity']);
  });

  const baseline = (status, modStatus) => ({
    user_id: 'acme\\alice', status, observation_start: 'a', observation_end: 'b', window_days: 30, tz: 'UTC',
    modules: [{ module: 'daily_activity', activity_type: 'daily_activity', status: modStatus, telemetry_status: 'partial', observed_days: 12, gap_days: 4 }],
    stats: [
      { activity_type: 'overall_activity', metric_key: 'total', baseline_mean: '2', baseline_stddev: '1', sample_count: 5, event_count: 1, active_days: 1, max_daily: '3', p95_daily: '3', share: null },
      { activity_type: 'daily_activity', metric_key: 'total', baseline_mean: '4', baseline_stddev: '0', sample_count: 12, event_count: 1, active_days: 1, max_daily: '4', p95_daily: '4', share: null },
    ],
  });
  test('toStatisticalInputs: core by header status, specialized by module status, with data quality', () => {
    const a = rules.toStatisticalInputs(baseline('ready', 'ready'));
    assert.deepEqual(a.map((r) => r.activity_type), ['overall_activity', 'daily_activity']);
    assert.equal(a[0].data_quality, undefined);
    assert.equal(a[1].data_quality.gap_days, 4);
    assert.equal(a[1].sample_count, 12);
    assert.equal(typeof a[1].baseline_mean, 'number');
    assert.deepEqual(rules.toStatisticalInputs(baseline('insufficient_data', 'ready')).map((r) => r.activity_type), ['daily_activity']);
    assert.deepEqual(rules.toStatisticalInputs(baseline('ready', 'insufficient_data')).map((r) => r.activity_type), ['overall_activity']);
    assert.deepEqual(rules.toStatisticalInputs(null), []);
  });
});

describe('customer profile event normalizer', () => {
  const KEY = 'unit-test-profile-hash-key-0123456789';
  const NOW = new Date('2026-10-06T12:00:00Z');
  const ok = (e) => normalizeCustomerProfileAccess(e, { key: KEY, now: NOW });
  const good = { event_id: 'e1', occurred_at: '2026-10-05T10:00:00Z', user: 'ACME\\Alice', profile_ref: 'cust-9', outcome: 'failed', operation: 'view' };

  test('maps the contract to a UEBA event without the raw identifier', () => {
    const r = ok(good);
    assert.equal(r.ok, true);
    assert.equal(r.event.user_id, 'acme\\alice');
    assert.equal(r.event.success, false);
    assert.deepEqual(r.event.metadata, { operation: 'view' });
    assert.match(r.event.customer_profile_id, /^[0-9a-f]{32}$/);
    assert.doesNotMatch(JSON.stringify(r.event), /cust-9/);
  });
  test('deterministic: same input, same output', () => assert.deepEqual(ok(good), ok(good)));
  test('timestamps: future / implausible clocks are rejected (no ingest clock to fall back on)', () => {
    assert.equal(ok({ ...good, occurred_at: '2026-10-07T10:00:00Z' }).ok, false);
    assert.equal(ok({ ...good, occurred_at: '1999-01-01T00:00:00Z' }).ok, false);
  });
  test('blank profile reference is flagged, not hashed', () => {
    const r = ok({ ...good, profile_ref: '   ' });
    assert.equal(r.event.customer_profile_id, null);
    assert.ok(r.event.quality_flags.includes('profile_id_missing'));
  });
  test('outcome omitted -> unknown (null), never assumed successful', () => {
    assert.equal(ok({ ...good, outcome: undefined }).event.success, null);
  });
});
