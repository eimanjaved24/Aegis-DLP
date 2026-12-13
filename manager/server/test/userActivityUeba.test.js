// User activity monitoring (migration 0058) end to end on the manager side,
// against the REAL schema (PGlite, every migration applied):
//   agent payload -> POST /api/agents/{user-activity,usb,browser-upload,
//   phishing-url}-events -> tables + user_sessions trigger -> UEBA sync ->
//   ueba_events (categories, identity, SID, session id) -> the existing
//   daily observation (baseline metric families consume the new events).
// Also the pure validators. Synthetic data, dummy credentials. The Windows
// side is NOT exercised here (see the agent tests and docs).
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const express = require('express');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { syncAll } = require('../src/lib/ueba/sync');
const {
  validateUserActivityEventItem, validateUserActivityConfig, validateProcessAttribution, validateUsbAttribution,
} = require('../src/lib/userActivity');
const { normalizeSourceRow } = require('../src/lib/ueba/normalize');

const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
const DAY = '2026-12-01';
const NOW = new Date('2026-12-02T12:00:00.000Z');

function activity(o = {}) {
  return {
    event_id: randomUUID(), schema_version: 1, event_type: 'session.logon', occurred_at: `${DAY}T08:00:00.000Z`,
    session_key: o.session_key || randomUUID(), windows_session_id: 2, user_sid: SID, user_name: 'ACME\\Alice',
    user_resolution: 'session_token', account_scope: 'domain', session_kind: 'console', source: 'scm', confidence: 'confirmed',
    ...o,
  };
}
const app = (o = {}) => activity({
  event_type: 'app.usage', source: 'helper', process_name: 'EXCEL.EXE', process_id: 4242, foreground_seconds: 1800, activations: 5,
  started_at: `${DAY}T09:00:00.000Z`, ended_at: `${DAY}T09:59:59.000Z`, occurred_at: `${DAY}T09:59:59.000Z`, ...o,
});

describe('validators (pure)', () => {
  const now = Date.parse(`${DAY}T12:00:00Z`);
  const err = (o) => validateUserActivityEventItem(activity(o), 0, now);

  test('a well-formed event of every kind passes', () => {
    assert.equal(err({}), null);
    assert.equal(validateUserActivityEventItem(app(), 0, now), null);
    assert.equal(err({ event_type: 'session.observed', source: 'wts_reconcile', confidence: 'inferred' }), null);
    assert.equal(err({ event_type: 'session.end_unobserved', source: 'agent', confidence: 'inferred', end_reason: 'system_restart' }), null);
    assert.equal(err({ event_type: 'activity.active', source: 'helper', idle_seconds: 600 }), null);
    assert.equal(err({ event_type: 'session.logoff', end_reason: 'logoff', ended_at: `${DAY}T08:00:00.000Z` }), null);
    assert.equal(err({ user_resolution: 'unresolved', user_sid: null, user_name: null }), null);
  });

  test('nothing beyond metadata can be sent', () => {
    for (const k of ['window_title', 'keystrokes', 'url', 'clipboard_text', 'screenshot']) {
      assert.match(err({ [k]: 'x' }), /not an accepted field/, k);
    }
  });

  test('identity rules: no service accounts, no session 0, unresolved carries nothing', () => {
    for (const sid of ['S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-90-0-2', 'S-1-5-96-0-2']) assert.match(err({ user_sid: sid }), /service or system account/);
    assert.match(err({ windows_session_id: 0 }), /session 0/);
    assert.match(err({ user_resolution: 'unresolved' }), /unresolved user/);
    assert.match(err({ user_name: 'A\u0007B' }), /user_name/);
  });

  test('source and confidence: SCM types confirmed from the SCM; observed / unobserved inferred; no invented end time', () => {
    assert.match(err({ source: 'helper' }), /Service Control Manager/);
    assert.match(err({ confidence: 'inferred' }), /Service Control Manager/);
    assert.match(err({ event_type: 'session.observed', source: 'wts_reconcile', confidence: 'confirmed' }), /inferred/);
    assert.match(err({ event_type: 'session.end_unobserved', source: 'agent', confidence: 'inferred', end_reason: 'agent_restart', ended_at: `${DAY}T09:00:00Z` }), /never invented/);
    assert.match(err({ event_type: 'activity.idle', source: 'scm' }), /session helper/);
  });

  test('app.usage: executable name only, bounded interval, foreground within it', () => {
    assert.match(validateUserActivityEventItem(app({ process_name: 'C:\\Windows\\notepad.exe' }), 0, now), /no path/);
    assert.match(validateUserActivityEventItem(app({ ended_at: `${DAY}T10:00:01.000Z` }), 0, now), /0\.\.1 hour/);
    assert.match(validateUserActivityEventItem(app({ started_at: `${DAY}T09:50:00.000Z`, foreground_seconds: 900 }), 0, now), /exceeds the interval/);
    assert.match(err({ process_name: 'x.exe' }), /only for app.usage/);
  });

  test('clocks far in the future are refused', () => {
    assert.match(err({ occurred_at: '2027-01-01T00:00:00Z' }), /future/);
  });

  test('policy config: defaults, bounds, unknown keys', () => {
    assert.deepEqual(validateUserActivityConfig(null), { value: null });
    assert.deepEqual(validateUserActivityConfig({ idle_threshold_seconds: 600, excluded_users: [' ACME\\svc ', 'ACME\\svc'] }).value,
      { idle_threshold_seconds: 600, excluded_users: ['ACME\\svc'] });
    assert.ok(validateUserActivityConfig({ idle_threshold_seconds: 30 }).error);
    assert.ok(validateUserActivityConfig({ capture_window_titles: true }).error);
  });

  test('attribution validators', () => {
    assert.equal(validateProcessAttribution({}, 'e'), null, 'older agents send nothing');
    assert.equal(validateProcessAttribution({ user_attribution: 'process_token', user_name: 'ACME\\a', user_sid: SID, windows_session_id: 3 }, 'e'), null);
    assert.match(validateProcessAttribution({ user_attribution: 'process_token' }, 'e'), /user_name/);
    assert.match(validateProcessAttribution({ user_attribution: 'unresolved', user_name: 'ACME\\a' }, 'e'), /unresolved/);
    assert.match(validateProcessAttribution({ user_attribution: 'process_token', user_name: 'NT AUTHORITY\\SYSTEM', user_sid: 'S-1-5-18' }, 'e'), /service/);
    assert.equal(validateUsbAttribution({ user_attribution: 'console_locked' }, 'e'), null);
    assert.match(validateUsbAttribution({ user_attribution: 'console_locked', attributed_user_name: 'ACME\\a' }, 'e'), /only console_session/);
    assert.match(validateUsbAttribution({ user_attribution: 'console_session', attributed_user_name: 'ACME\\a' }, 'e'), /attributed_session_id/);
  });

  test('normalizer: a service SID is never a person, even with a plausible name', () => {
    const r = normalizeSourceRow('browser_upload_events', {
      id: randomUUID(), endpoint_id: randomUUID(), browser_process_name: 'chrome.exe', confidence: 'low',
      user_attribution: 'process_token', user_name: 'ACME\\alice', user_sid: 'S-1-5-18', occurred_at: `${DAY}T09:00:00Z`, ingest_ts: `${DAY}T09:00:01Z`,
    }, { now: NOW });
    assert.equal(r.event.user_id, null);
    assert.ok(r.event.quality_flags.includes('service_account'));
    assert.equal(r.event.user_sid, null);
  });
});

describe('ingest -> sessions -> UEBA (PostgreSQL)', () => {
  let db;
  let server;
  let base;
  let restore;
  let endpointId;
  let client;
  const key = randomUUID();

  before(async () => {
    ({ db } = await createMigratedDb());
    client = makeRpcClient(db);
    endpointId = await createEndpoint(db);
    const a = express();
    a.use(express.json());
    a.use('/api/agents', agents.router);
    server = a.listen(0);
    base = `http://127.0.0.1:${server.address().port}`;
    restore = routeFileEventsToDb(supabase, db, () => endpointId,
      ['user_activity_events', 'usb_device_events', 'browser_upload_events', 'phishing_url_events']);
  });
  after(async () => {
    restore();
    server.close();
    await db.close();
  });

  const post = async (path, events) => {
    const res = await fetch(`${base}/api/agents/${path}`, {
      method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer test-token' }, body: JSON.stringify({ events }),
    });
    return { status: res.status, body: await res.json() };
  };
  const q = async (sql, p = []) => (await db.query(sql, p)).rows;

  test('a day of session activity is ingested once, with the session lifecycle', async () => {
    const day = [
      activity({ session_key: key }),
      activity({ session_key: key, event_type: 'activity.idle', source: 'helper', occurred_at: `${DAY}T10:30:00.000Z` }),
      activity({ session_key: key, event_type: 'activity.active', source: 'helper', idle_seconds: 1200, occurred_at: `${DAY}T10:50:00.000Z` }),
      app({ session_key: key }),
      activity({ session_key: key, event_type: 'session.lock', occurred_at: `${DAY}T12:00:00.000Z` }),
      activity({ session_key: key, event_type: 'session.unlock', occurred_at: `${DAY}T12:45:00.000Z` }),
      activity({ session_key: key, event_type: 'session.logoff', end_reason: 'logoff', occurred_at: `${DAY}T17:30:00.000Z`, ended_at: `${DAY}T17:30:00.000Z` }),
    ];
    // Delivered out of order and then re-sent: the result must be the same.
    const shuffled = [day[6], day[2], day[0], day[4], day[1], day[5], day[3]];
    assert.equal((await post('user-activity-events', shuffled)).status, 200);
    assert.equal((await post('user-activity-events', day)).status, 200);
    assert.equal((await q('select count(*)::int n from public.user_activity_events'))[0].n, 7);
    const s = (await q('select * from public.user_sessions where session_key = $1', [key]))[0];
    assert.equal(s.state, 'ended');
    assert.equal(s.end_status, 'ended');
    assert.equal(s.start_confidence, 'confirmed');
    assert.equal(Number(s.duration_seconds), 9.5 * 3600);
    assert.equal(s.lock_count, 1);
    assert.equal(Number(s.idle_seconds), 1200);
    assert.equal(Number(s.app_foreground_seconds), 1800);
  });

  test('invalid batches are refused whole, nothing stored', async () => {
    const before = (await q('select count(*)::int n from public.user_activity_events'))[0].n;
    const r = await post('user-activity-events', [activity(), activity({ user_sid: 'S-1-5-18' })]);
    assert.equal(r.status, 400);
    assert.match(r.body.error, /events\[1\]/);
    assert.equal((await q('select count(*)::int n from public.user_activity_events'))[0].n, before);
  });

  test('USB events carry console-session attribution; older agents still accepted', async () => {
    const base = {
      event_type: 'connected', device_key: 'dev-0123456789abcdef01234567', occurred_at: `${DAY}T11:00:00.000Z`,
      device: {
        vendor_id: '0781', product_id: '5581', revision: '0100', serial_status: 'not_reported', serial_hash: null, serial_suffix: null,
        device_class: 'mass_storage', classes: ['mass_storage'], interfaces: [], is_composite: false, is_hub: false, parent_device_key: null,
        friendly_name: 'USB Mass Storage Device', manufacturer: null, service: 'USBSTOR', setup_class: 'USB', storage_driver: 'usbstor',
        is_system_disk: false, essential: false, essential_reasons: [], problem_code: 0, metadata_source: 'windows_device_record',
        descriptor_access: 'not_attempted', metadata_status: 'complete', metadata_errors: [],
      },
      decision: 'allow', decision_reason: 'default_allow', matched_rule: null, would_block: false, policy_source: 'monitor_usb_devices',
      policy_hash: 'h', policy_id: null, enforcement_status: 'not_requested', enforcement_detail: null, enforcement_scope: 'none',
      mount_prevention: 'none', charging_status: 'not_affected',
    };
    const ev = (o) => ({ ...base, event_id: randomUUID(), connection_id: randomUUID(), ...o });
    assert.equal((await post('usb-events', [
      ev({ user_attribution: 'console_session', attributed_user_name: 'ACME\\Alice', attributed_user_sid: SID, attributed_session_id: 2 }),
      ev({ event_type: 'removed', occurred_at: `${DAY}T11:30:00.000Z`, user_attribution: 'console_locked' }),
      ev({ occurred_at: `${DAY}T11:40:00.000Z` }), // an agent from before 0058
    ])).status, 200);
    const r = await post('usb-events', [ev({ user_attribution: 'console_locked', attributed_user_name: 'ACME\\Alice' })]);
    assert.equal(r.status, 400);
    const rows = await q('select user_attribution, attributed_user_name from public.usb_device_events order by occurred_at');
    assert.deepEqual(rows.map((x) => x.user_attribution), ['console_session', 'console_locked', null]);
    assert.equal(rows[0].attributed_user_name, 'ACME\\Alice');
    assert.equal(rows[1].attributed_user_name, null);
  });

  test('browser uploads and phishing URLs carry the browser process account', async () => {
    assert.equal((await post('browser-upload-events', [{
      browser_process_name: 'chrome.exe', browser_process_id: 100, confidence: 'medium', notes: 'dialog', occurred_at: `${DAY}T13:00:00.000Z`,
      selected_file_extension: 'xlsx', user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID, windows_session_id: 2,
    }])).status, 200);
    assert.equal((await post('phishing-url-events', [{
      url: 'https://evil.example/', host: 'evil.example', browser_process_name: 'msedge.exe', browser_process_id: 200,
      match_type: 'blocklist', blocklist_source: 'urlhaus', notes: 'n', occurred_at: `${DAY}T13:10:00.000Z`,
      user_attribution: 'unresolved', windows_session_id: 3,
    }])).status, 200);
    const b = (await q('select user_attribution, user_name, user_sid from public.browser_upload_events'))[0];
    assert.deepEqual(b, { user_attribution: 'process_token', user_name: 'ACME\\Alice', user_sid: SID });
    const p = (await q('select user_attribution, user_name from public.phishing_url_events'))[0];
    assert.deepEqual(p, { user_attribution: 'unresolved', user_name: null });
  });

  test('the UEBA sync maps every new event with the right category and identity; idle/active stay out', async () => {
    const results = await syncAll({ client, now: NOW });
    assert.ok(results.every((r) => !r.error), JSON.stringify(results));
    const rows = await q(`select source, event_type, activity_category, user_id, identity_source, user_sid, windows_session_id,
                                 application_name, quality_flags, metadata from public.ueba_events order by occurred_at`);
    const by = (t) => rows.filter((r) => r.event_type === t);
    assert.equal(by('session.logon')[0].activity_category, 'authentication_activity');
    assert.equal(by('session.logon')[0].user_id, 'acme\\alice');
    assert.equal(by('session.logon')[0].user_sid, SID);
    assert.equal(by('session.logon')[0].windows_session_id, 2);
    assert.equal(by('session.unlock')[0].activity_category, 'authentication_activity');
    assert.equal(by('session.lock')[0].activity_category, 'session_activity');
    assert.equal(by('session.logoff')[0].activity_category, 'session_activity');
    assert.equal(by('app.usage')[0].activity_category, 'application_usage');
    assert.equal(by('app.usage')[0].application_name, 'EXCEL.EXE');
    assert.equal(by('app.usage')[0].metadata.foreground_seconds, 1800);
    assert.equal(rows.filter((r) => r.event_type.startsWith('activity.')).length, 0, 'idle/active are state, not activity');

    const usb = by('usb.connected');
    const attributed = usb.find((r) => r.user_id);
    assert.equal(attributed.identity_source, 'inferred');
    assert.ok(attributed.quality_flags.includes('identity_inferred'));
    assert.equal(attributed.activity_category, 'device_activity');
    assert.equal(usb.filter((r) => !r.user_id).every((r) => r.identity_source === 'unresolved'), true, 'device-level when no reliable user');
    assert.equal(by('usb.removed')[0].user_id, null, 'locked console: device-level only');

    const upload = by('browser.upload_selected')[0];
    assert.equal(upload.user_id, 'acme\\alice');
    assert.equal(upload.identity_source, 'event');
    assert.equal(by('phishing.url_detected')[0].user_id, null);
  });

  test('the existing daily observation counts the new events in the existing metric families', async () => {
    const r = (await q(`select public.ueba_daily_observation('acme\\alice', $1::date, 'UTC', null, 1, 30, $2::timestamptz, 0) as o`,
      [DAY, NOW.toISOString()]))[0].o;
    const metrics = new Map((r.metrics || []).map((m) => [`${m.activity_type}/${m.metric_key}`, Number(m.observed_value)]));
    assert.equal(metrics.get('overall_activity/category:authentication_activity'), 2, 'logon + unlock');
    assert.equal(metrics.get('overall_activity/category:session_activity'), 2, 'lock + logoff');
    assert.equal(metrics.get('overall_activity/category:device_activity'), 1, 'only the attributed plug-in');
    assert.ok(metrics.get('application_usage/app:excel.exe') >= 1);
  });
});
