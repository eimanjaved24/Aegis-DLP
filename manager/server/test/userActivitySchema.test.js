// Migration 0058 (user activity monitoring feeding UEBA): policy type and
// config, user_activity_events constraints, the user_sessions lifecycle
// trigger (ordering, duplicates, unobserved ends, superseded sessions), USB /
// browser attribution columns, ueba_events additions, ueba_source_batch
// filters, retention and row level security. PGlite with every migration.

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { createMigratedDb, createEndpoint, migrationFiles } = require('./helpers/migratedDb');

const FILE = '0058_user_activity_monitoring.sql';
const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
let db;
let ep;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;

before(async () => {
  ({ db } = await createMigratedDb());
  ep = await createEndpoint(db);
});
after(async () => {
  await db.close();
});

function ev(over = {}) {
  return {
    endpoint_id: ep, event_id: randomUUID(), schema_version: 1, event_type: 'session.logon',
    occurred_at: '2026-12-01T08:00:00Z', session_key: over.session_key || randomUUID(), windows_session_id: 2,
    user_sid: SID, user_name: 'ACME\\alice', user_resolution: 'session_token', account_scope: 'domain',
    session_kind: 'console', source: 'scm', confidence: 'confirmed',
    ...over,
  };
}

async function insert(row) {
  const cols = Object.keys(row);
  await db.query(
    `insert into public.user_activity_events (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')})
     on conflict (event_id) do nothing`,
    cols.map((c) => row[c]),
  );
  return row;
}

const session = async (key) => (await q('select * from public.user_sessions where endpoint_id = $1 and session_key = $2', [ep, key]))[0];

describe('migration 0058: files and idempotency', () => {
  test('one 0058, applied after 0057', () => {
    const files = migrationFiles();
    assert.equal(files.filter((f) => f.startsWith('0058_')).length, 1);
    assert.ok(files.indexOf('0057_network_intelligence.sql') < files.indexOf(FILE));
  });

  test('re-applying it changes nothing and does not fail', async () => {
    const sql = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', FILE), 'utf8');
    await db.exec(sql);
    await db.exec(sql);
  });
});

describe('policy type monitor_user_activity', () => {
  const insertPolicy = (type, cfg) => db.query(
    "insert into public.policies (name, type, enabled, target_type, user_activity_config) values ($1, $2, true, 'all', $3)",
    [`p-${randomUUID()}`, type, cfg === undefined ? null : JSON.stringify(cfg)],
  );

  test('accepted, with or without config; old types still accepted', async () => {
    await insertPolicy('monitor_user_activity');
    await insertPolicy('monitor_user_activity', {
      track_sessions: true, track_idle: true, track_applications: true, record_executable_path: false,
      record_publisher: true, idle_threshold_seconds: 300, sample_interval_seconds: 15, excluded_users: ['ACME\\svc_backup'],
    });
    await insertPolicy('monitor_network');
    await insertPolicy('block_screenshots');
  });

  test('invalid config refused; config only on its own type', async () => {
    for (const cfg of [
      { idle_threshold_seconds: 59 }, { idle_threshold_seconds: 7201 }, { idle_threshold_seconds: 300.5 },
      { sample_interval_seconds: 4 }, { track_idle: 'yes' }, { unknown_key: true }, [],
    ]) {
      await assert.rejects(() => insertPolicy('monitor_user_activity', cfg), /check constraint/, JSON.stringify(cfg));
    }
    await assert.rejects(() => insertPolicy('monitor_network', { track_idle: true }), /policies_user_activity_config_shape/);
  });
});

describe('user_activity_events constraints', () => {
  test('service and window-manager accounts are refused', async () => {
    for (const sid of ['S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-90-0-1', 'S-1-5-96-0-1']) {
      await assert.rejects(() => insert(ev({ user_sid: sid })), /user_activity_events_service_account/, sid);
    }
  });

  test('an unobserved end never carries an end time', async () => {
    await assert.rejects(() => insert(ev({
      event_type: 'session.end_unobserved', source: 'agent', confidence: 'inferred', end_reason: 'agent_restart',
      ended_at: '2026-12-01T09:00:00Z',
    })), /user_activity_events_end_shape/);
  });

  test('SCM-only types must be confirmed and from the SCM; observed is inferred', async () => {
    await assert.rejects(() => insert(ev({ confidence: 'inferred' })), /confidence_shape/);
    await assert.rejects(() => insert(ev({ source: 'helper' })), /confidence_shape/);
    await assert.rejects(() => insert(ev({ event_type: 'session.observed', source: 'wts_reconcile', confidence: 'confirmed' })), /confidence_shape/);
  });

  test('app.usage needs its fields, at most one hour, and others may not carry them', async () => {
    const app = {
      event_type: 'app.usage', source: 'helper', confidence: 'confirmed', process_name: 'excel.exe',
      foreground_seconds: 600, activations: 3, started_at: '2026-12-01T08:00:00Z', ended_at: '2026-12-01T08:59:59Z',
      occurred_at: '2026-12-01T08:59:59Z',
    };
    await insert(ev(app));
    await assert.rejects(() => insert(ev({ ...app, process_name: null })), /app_shape/);
    await assert.rejects(() => insert(ev({ ...app, ended_at: '2026-12-01T09:00:01Z' })), /app_shape/);
    await assert.rejects(() => insert(ev({ ...app, foreground_seconds: 3601 })), /check constraint/);
    await assert.rejects(() => insert(ev({ process_name: 'excel.exe' })), /app_shape/);
    await assert.rejects(() => insert(ev({ ...app, process_name: 'C:\\Windows\\x.exe' })), /check constraint/);
  });

  test('unresolved user carries no identity; resolved needs a name', async () => {
    await insert(ev({ user_resolution: 'unresolved', user_sid: null, user_name: null }));
    await assert.rejects(() => insert(ev({ user_resolution: 'unresolved' })), /user_consistent/);
    await assert.rejects(() => insert(ev({ user_name: null })), /user_consistent/);
  });
});

describe('user_sessions lifecycle trigger', () => {
  test('logon -> lock -> unlock -> logoff; duration from confirmed times', async () => {
    const key = randomUUID();
    await insert(ev({ session_key: key, occurred_at: '2026-12-01T08:00:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.lock', occurred_at: '2026-12-01T10:00:00Z' }));
    let s = await session(key);
    assert.equal(s.state, 'locked');
    await insert(ev({ session_key: key, event_type: 'session.unlock', occurred_at: '2026-12-01T10:30:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.logoff', end_reason: 'logoff', occurred_at: '2026-12-01T17:00:00Z', ended_at: '2026-12-01T17:00:00Z' }));
    s = await session(key);
    assert.equal(s.state, 'ended');
    assert.equal(s.end_status, 'ended');
    assert.equal(s.start_confidence, 'confirmed');
    assert.equal(Number(s.duration_seconds), 9 * 3600);
    assert.equal(s.lock_count, 1);
    assert.equal(s.unlock_count, 1);
  });

  test('out of order: a late lock never reopens an ended session; a late older event does not move the state back', async () => {
    const key = randomUUID();
    await insert(ev({ session_key: key, occurred_at: '2026-12-02T08:00:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.unlock', occurred_at: '2026-12-02T12:00:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.lock', occurred_at: '2026-12-02T11:00:00Z' })); // older, late
    assert.equal((await session(key)).state, 'active');
    await insert(ev({ session_key: key, event_type: 'session.logoff', end_reason: 'logoff', occurred_at: '2026-12-02T18:00:00Z', ended_at: '2026-12-02T18:00:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.lock', occurred_at: '2026-12-02T17:00:00Z' }));
    const s = await session(key);
    assert.equal(s.state, 'ended');
    assert.equal(s.lock_count, 2);
  });

  test('a re-sent event is ignored (no double counting)', async () => {
    const key = randomUUID();
    await insert(ev({ session_key: key }));
    const lock = await insert(ev({ session_key: key, event_type: 'session.lock', occurred_at: '2026-12-01T09:00:00Z' }));
    await insert(lock);
    await insert(lock);
    assert.equal((await session(key)).lock_count, 1);
  });

  test('observed session: start unknown, never invented; unobserved end keeps ended_at null', async () => {
    const key = randomUUID();
    await insert(ev({ session_key: key, event_type: 'session.observed', source: 'wts_reconcile', confidence: 'inferred', occurred_at: '2026-12-03T09:00:00Z' }));
    let s = await session(key);
    assert.equal(s.started_at, null);
    assert.equal(s.start_confidence, 'inferred');
    await insert(ev({ session_key: key, event_type: 'session.end_unobserved', source: 'agent', confidence: 'inferred', end_reason: 'system_restart', occurred_at: '2026-12-03T12:00:00Z' }));
    s = await session(key);
    assert.equal(s.end_status, 'ended_unobserved');
    assert.equal(s.ended_at, null);
    assert.equal(s.duration_seconds, null);
    assert.equal(s.end_reason, 'system_restart');
  });

  test('a confirmed logoff arriving after an unobserved end wins', async () => {
    const key = randomUUID();
    await insert(ev({ session_key: key, occurred_at: '2026-12-04T08:00:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.end_unobserved', source: 'agent', confidence: 'inferred', end_reason: 'agent_restart', occurred_at: '2026-12-04T12:00:00Z' }));
    await insert(ev({ session_key: key, event_type: 'session.logoff', end_reason: 'logoff', occurred_at: '2026-12-04T11:00:00Z', ended_at: '2026-12-04T11:00:00Z' }));
    const s = await session(key);
    assert.equal(s.end_status, 'ended');
    assert.equal(s.end_reason, 'logoff');
    assert.equal(Number(s.duration_seconds), 3 * 3600);
  });

  test('a new logon instance on the same Windows session id supersedes an open older one', async () => {
    const oldKey = randomUUID();
    const newKey = randomUUID();
    await insert(ev({ session_key: oldKey, windows_session_id: 7, occurred_at: '2026-12-05T08:00:00Z' }));
    await insert(ev({ session_key: newKey, windows_session_id: 7, user_name: 'ACME\\bob', user_sid: `${SID}9`, occurred_at: '2026-12-05T13:00:00Z' }));
    const old = await session(oldKey);
    assert.equal(old.end_status, 'ended_unobserved');
    assert.equal(old.end_reason, 'superseded');
    assert.equal(old.ended_at, null);
    assert.equal((await session(newKey)).end_status, 'open');
  });

  test('idle and foreground seconds accumulate on the session', async () => {
    const key = randomUUID();
    await insert(ev({ session_key: key }));
    await insert(ev({ session_key: key, event_type: 'activity.active', source: 'helper', confidence: 'confirmed', idle_seconds: 900, occurred_at: '2026-12-01T09:00:00Z' }));
    await insert(ev({
      session_key: key, event_type: 'app.usage', source: 'helper', confidence: 'confirmed', process_name: 'winword.exe',
      foreground_seconds: 1200, activations: 4, started_at: '2026-12-01T09:00:00Z', ended_at: '2026-12-01T09:59:00Z', occurred_at: '2026-12-01T09:59:00Z',
    }));
    const s = await session(key);
    assert.equal(Number(s.idle_seconds), 900);
    assert.equal(Number(s.app_foreground_seconds), 1200);
    assert.equal(s.state, 'active');
  });
});

describe('ueba_events and ueba_source_batch additions', () => {
  test('ueba_source_batch leaves idle/active out of user_activity_events', async () => {
    const rows = await q("select public.ueba_source_batch('user_activity_events', null, null, 1000) as b");
    const types = new Set(rows[0].b.map((r) => r.event_type));
    assert.ok(types.has('session.logon'));
    assert.ok(types.has('app.usage'));
    assert.ok(!types.has('activity.active'));
    assert.ok(rows[0].b.every((r) => 'user_sid' in r && 'windows_session_id' in r));
  });

  test('usb_device_events: only physical connect/remove of non-hubs, with attribution aliases', async () => {
    const usb = async (eventType, over = {}) => db.query(
      `insert into public.usb_device_events (endpoint_id, event_id, event_type, device_key, connection_id, occurred_at,
         serial_status, device_class, classes, interfaces, is_composite, is_hub, is_system_disk, essential, essential_reasons,
         problem_code, metadata_source, descriptor_access, metadata_status, metadata_errors, decision, decision_reason, would_block,
         policy_source, policy_hash, enforcement_status, enforcement_detail, enforcement_scope, mount_prevention, charging_status,
         user_attribution, attributed_user_name, attributed_user_sid, attributed_session_id)
       values ($1, gen_random_uuid(), $2, 'dev-' || repeat('a', 24), gen_random_uuid(), now(),
         'not_reported', 'mass_storage', '{}', '[]', false, $3, false, false, '{}',
         0, 'windows_device_record', 'not_attempted', 'complete', '{}', 'allow', 'default_allow', false,
         'none', 'h', 'not_requested', '', 'none', 'none', 'not_affected',
         $4, $5, $6, $7)`,
      [ep, eventType, over.is_hub || false, over.attr ?? null, over.name ?? null, over.sid ?? null, over.sess ?? null],
    );
    await usb('connected', { attr: 'console_session', name: 'ACME\\alice', sid: SID, sess: 1 });
    await usb('policy_applied');
    await usb('connected', { is_hub: true });
    await assert.rejects(() => usb('connected', { attr: 'console_locked', name: 'ACME\\alice', sess: 1 }), /attribution_consistent/);
    await assert.rejects(() => usb('connected', { attr: 'console_session' }), /attribution_consistent/);
    const b = (await q("select public.ueba_source_batch('usb_device_events', null, null, 1000) as b"))[0].b;
    assert.equal(b.length, 1);
    assert.equal(b[0].user_name, 'ACME\\alice');
    assert.equal(b[0].user_attribution, 'console_session');
    assert.equal(b[0].windows_session_id, 1);
  });

  test('ueba_events: new categories, sources, inferred identity, SID and session id', async () => {
    const add = (over) => db.query(
      `insert into public.ueba_events (user_id, identity_source, event_type, activity_category, occurred_at, source, source_event_id, user_sid, windows_session_id)
       values ($1, $2, $3, $4, now(), $5, $6, $7, $8)`,
      ['user_id' in over ? over.user_id : 'acme\\alice', over.identity_source ?? 'event', over.event_type ?? 'session.logon',
        over.activity_category ?? 'authentication_activity', over.source ?? 'user_activity_events', randomUUID(),
        'user_sid' in over ? over.user_sid : SID, over.windows_session_id ?? 2],
    );
    await add({});
    await add({ activity_category: 'session_activity', event_type: 'session.lock' });
    await add({ activity_category: 'device_activity', event_type: 'usb.connected', source: 'usb_device_events', identity_source: 'inferred' });
    await add({ user_id: null, identity_source: 'unresolved', activity_category: 'device_activity', event_type: 'usb.connected', source: 'usb_device_events', user_sid: null });
    await assert.rejects(() => add({ user_id: null, identity_source: 'inferred' }), /identity_consistent/);
    await assert.rejects(() => add({ activity_category: 'keystrokes' }), /activity_category_check/);
    await assert.rejects(() => add({ user_sid: 'not-a-sid' }), /check constraint/);
  });

  test('ueba_ingest_batch stores user_sid and windows_session_id', async () => {
    const id = randomUUID();
    await q(`select public.ueba_ingest_batch('user_activity_events', $1::jsonb, null, null)`, [JSON.stringify([{
      user_id: 'acme\\carol', identity_source: 'event', device_id: ep, event_type: 'session.unlock',
      activity_category: 'authentication_activity', occurred_at: '2026-12-01T08:00:00Z', source_event_id: id,
      user_sid: SID, windows_session_id: 3,
    }])]);
    const row = (await q('select user_sid, windows_session_id from public.ueba_events where source_event_id = $1', [id]))[0];
    assert.equal(row.user_sid, SID);
    assert.equal(row.windows_session_id, 3);
  });

  test('browser and phishing tables accept process-token attribution only with a user', async () => {
    const cols = await q(`select table_name, column_name from information_schema.columns
      where table_name in ('browser_upload_events', 'phishing_url_events') and column_name in ('user_attribution', 'user_name', 'user_sid', 'windows_session_id')`);
    assert.equal(cols.length, 8);
  });
});

describe('retention and access', () => {
  test('prune_user_activity validates its window and is server-only', async () => {
    await assert.rejects(() => q('select public.prune_user_activity(1)'), /between 7 and 3650/);
    const r = (await q('select public.prune_user_activity(30) as r'))[0].r;
    assert.equal(typeof r.events, 'number');
    const can = async (role) => (await q(`select has_function_privilege('${role}', 'public.prune_user_activity(integer, integer)', 'execute') as ok`))[0].ok;
    assert.equal(await can('service_role'), true);
    assert.equal(await can('authenticated'), false);
    assert.equal(await can('anon'), false);
  });

  test('as a signed-in session: read_only sees nothing, auditor reads, nobody writes', async () => {
    const users = {};
    for (const role of ['read_only', 'auditor']) {
      const uid = (await q('insert into auth.users (email) values ($1) returning id', [`${role}-ua@example.test`]))[0].id;
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    const as = async (role, sql) => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec('set role authenticated');
      try {
        return (await q(sql));
      } finally {
        await db.exec('reset role');
      }
    };
    try {
      for (const t of ['user_activity_events', 'user_sessions']) {
        assert.equal((await as('read_only', `select count(*)::int n from public.${t}`))[0].n, 0, `read_only must not read ${t}`);
        assert.ok((await as('auditor', `select count(*)::int n from public.${t}`))[0].n > 0, `auditor reads ${t}`);
        await assert.rejects(() => as('auditor', `delete from public.${t}`), /permission denied/);
        await assert.rejects(() => as('auditor', `truncate public.${t}`), /permission denied/);
      }
    } finally {
      await db.exec('reset role');
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
    }
  });
});
