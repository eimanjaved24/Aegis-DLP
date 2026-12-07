// Migration 0053 (UEBA behavioural alerts): files and idempotency, table
// constraints, allowed-value restatements (every pre-existing value still
// accepted), row level security incl. the MFA mandate, grants. PGlite with
// every real migration applied. Synthetic data only.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');

const FILE = '0053_ueba_behavioural_alerts.sql';
const SQL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', FILE), 'utf8');
let db;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;

// The lists as they were BEFORE 0053, copied from the live definitions of
// 0019 (alerts), 0017 (notification_rules) and 0046 (audit_logs).
const OLD_ALERT_TYPES = ['incident_created', 'agent_offline', 'policy_changed', 'uninstall_token_generated', 'tamper_attempt'];
const OLD_RULE_TYPES = ['incident_created', 'agent_offline', 'policy_changed'];
const OLD_AUDIT_ACTIONS = [
  'endpoint.rename', 'endpoint.remove', 'group.create', 'group.rename', 'group.remove',
  'policy.create', 'policy.update', 'policy.delete', 'user.role_change',
  'enrollment_code.generate', 'incident.update', 'alert.acknowledge',
  'ueba.working_hours_set', 'ueba.working_hours_delete',
];
const NEW_AUDIT_ACTIONS = ['ueba.alert_acknowledge', 'ueba.alert_resolve', 'ueba.alert_dismiss', 'ueba.alert_reopen'];

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});

async function accepted(sql, params) {
  await db.query('savepoint s');
  try {
    await db.query(sql, params);
    await db.query('release savepoint s');
    return true;
  } catch (err) {
    await db.query('rollback to savepoint s');
    if (!/check constraint/.test(err.message)) throw err;
    return false;
  }
}

describe('migration 0053: files and idempotency', () => {
  test('one 0053, applied after 0052', () => {
    const files = migrationFiles();
    assert.equal(files.filter((f) => f.startsWith('0053_')).length, 1);
    assert.ok(files.indexOf('0052_ueba_user_risk_scores.sql') < files.indexOf(FILE));
    // directly after 0052 (later phases add 0054+)
    assert.equal(files[files.indexOf(FILE) - 1], '0052_ueba_user_risk_scores.sql');
  });

  test('re-applying it changes nothing and does not fail, with rows present', async () => {
    await db.query("insert into public.alerts (type, message, severity) values ('ueba_behavioral_alert', 'm', 'info')");
    await db.exec(SQL);
    await db.exec(SQL);
    assert.equal((await q("select count(*)::int n from public.alerts where type = 'ueba_behavioral_alert'"))[0].n, 1);
    await db.exec("delete from public.alerts where type = 'ueba_behavioral_alert'");
  });

  test('no tenant column (single-tenant platform)', async () => {
    const cols = await q("select column_name from information_schema.columns where table_name in ('ueba_behavioral_alerts','ueba_behavioral_alert_occurrences')");
    assert.ok(cols.length > 20);
    assert.ok(!cols.some((c) => /tenant|org/.test(c.column_name)));
  });
});

describe('migration 0053: allowed values keep every previous value', () => {
  beforeEach(async () => {
    await db.query('begin');
  });
  const end = async () => db.query('rollback');

  test('alerts.type: all 5 previous types + ueba_behavioral_alert; others still rejected', async () => {
    try {
      for (const type of [...OLD_ALERT_TYPES, 'ueba_behavioral_alert']) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await accepted('insert into public.alerts (type, message, severity) values ($1, $2, $3)', [type, 'synthetic', 'info']), true, type);
      }
      assert.equal(await accepted('insert into public.alerts (type, message, severity) values ($1, $2, $3)', ['ueba_alert', 'x', 'info']), false);
      // severity list untouched
      assert.equal(await accepted('insert into public.alerts (type, message, severity) values ($1, $2, $3)', ['agent_offline', 'x', 'high']), false);
    } finally { await end(); }
  });

  test('notification_rules.alert_type: all 3 previous types + ueba_behavioral_alert; R12 types still rejected', async () => {
    try {
      const channel = (await q("insert into public.notification_channels (type, name) values ('webhook', 'synthetic') returning id"))[0].id;
      for (const type of [...OLD_RULE_TYPES, 'ueba_behavioral_alert']) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await accepted('insert into public.notification_rules (alert_type, channel_id) values ($1, $2)', [type, channel]), true, type);
      }
      // unchanged behaviour (master plan R12): never accepted, still not accepted
      for (const type of ['uninstall_token_generated', 'tamper_attempt', 'unknown']) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await accepted('insert into public.notification_rules (alert_type, channel_id) values ($1, $2)', [type, channel]), false, type);
      }
    } finally { await end(); }
  });

  test('audit_logs.action: all 14 previous actions + the 4 UEBA alert actions', async () => {
    try {
      for (const action of [...OLD_AUDIT_ACTIONS, ...NEW_AUDIT_ACTIONS]) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await accepted(
          'insert into public.audit_logs (actor_email, action, target_type) values ($1, $2, $3)',
          ['synthetic@example.test', action, 'test'],
        ), true, action);
      }
      assert.equal(await accepted('insert into public.audit_logs (actor_email, action, target_type) values ($1, $2, $3)', ['x@example.test', 'ueba.alert_delete', 't']), false);
    } finally { await end(); }
  });

  test('the live definitions are exactly the previous lists plus the new values', async () => {
    const def = async (name) => (await q('select pg_get_constraintdef(oid) d from pg_constraint where conname = $1', [name]))[0].d;
    const values = (d) => [...d.matchAll(/'([^']+)'::text/g)].map((m) => m[1]);
    await end();
    assert.deepEqual(values(await def('alerts_type_check')), [...OLD_ALERT_TYPES, 'ueba_behavioral_alert']);
    assert.deepEqual(values(await def('notification_rules_alert_type_check')), [...OLD_RULE_TYPES, 'ueba_behavioral_alert']);
    assert.deepEqual(values(await def('audit_logs_action_check')), [...OLD_AUDIT_ACTIONS, ...NEW_AUDIT_ACTIONS]);
    await db.query('begin');
  });

  test('incident workflow constraints are untouched (regression)', async () => {
    try {
      const def = async (name) => (await q('select pg_get_constraintdef(oid) d from pg_constraint where conname = $1', [name]))[0].d;
      assert.match(await def('incidents_source_check'), /'network'::text/);
      assert.doesNotMatch(await def('incidents_source_check'), /ueba/);
      const nullable = (await q("select is_nullable from information_schema.columns where table_name = 'incidents' and column_name = 'endpoint_id'"))[0].is_nullable;
      assert.equal(nullable, 'NO');
    } finally { await end(); }
  });
});

describe('migration 0053: alert constraints', () => {
  const USER = 'acme\\alice';
  let n = 0;
  const base = (over = {}) => {
    n += 1;
    return {
      user_id: USER, trigger_type: 'extreme_anomaly', activity_type: 'file_access', severity: 'medium',
      status: 'open', title: 't', summary: 's', dedupe_key: `extreme:k${n}`,
      first_seen_at: '2026-10-20T00:00:00Z', last_seen_at: '2026-10-20T00:00:00Z', ...over,
    };
  };
  async function insert(over) {
    const row = base(over);
    const cols = Object.keys(row);
    return (await db.query(
      `insert into public.ueba_behavioral_alerts (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')}) returning id`,
      cols.map((c) => row[c]),
    )).rows[0].id;
  }
  const rejects = (over, pattern) => assert.rejects(() => insert(over), pattern, JSON.stringify(over));

  beforeEach(async () => {
    await db.exec('truncate public.ueba_behavioral_alerts cascade');
  });

  test('lifecycle: status, timestamps and resolution must agree', async () => {
    await insert();
    await rejects({ acknowledged_at: '2026-10-20T01:00:00Z' }, /lifecycle_check/);
    await rejects({ status: 'acknowledged' }, /lifecycle_check/);
    await rejects({ status: 'resolved', resolved_at: '2026-10-20T01:00:00Z' }, /lifecycle_check/); // no resolution
    await rejects({ status: 'dismissed', resolved_at: '2026-10-20T01:00:00Z', resolution: 'benign' }, /lifecycle_check/);
    await rejects({ status: 'open', resolution_note: 'n' }, /lifecycle_check/);
    await insert({ status: 'resolved', resolved_at: '2026-10-20T01:00:00Z', resolution: 'true_positive', resolution_note: 'n' });
    await insert({ status: 'dismissed', resolved_at: '2026-10-20T01:00:00Z', activity_type: 'clipboard_activity' });
  });

  test('enumerations, lengths, ordering and the activity rule', async () => {
    await rejects({ status: 'closed' }, /check/);
    await rejects({ severity: 'urgent' }, /check/);
    // an unknown trigger is refused ('risk_escalation' is added by 0054 and
    // tested in uebaEscalationSchema.test.js)
    await rejects({ trigger_type: 'risk_unknown' }, /check/);
    await rejects({ title: '' }, /check/);
    await rejects({ summary: 'x'.repeat(1001) }, /check/);
    await rejects({ first_seen_at: '2026-10-21T00:00:00Z' }, /seen_order_check/);
    await rejects({ occurrence_count: 0 }, /check/);
    await rejects({ trigger_type: 'risk_threshold' }, /activity_check/); // user-level with an activity
    await rejects({ activity_type: '' }, /activity_check/); // behaviour-level without one
    await rejects({ risk_status: 'scored', risk_as_of: '2026-10-20T00:00:00Z' }, /risk_context_check/);
    await rejects({ user_id: 'x'.repeat(129) }, /check/);
  });

  test('one open alert per user + trigger + activity; closed ones do not count', async () => {
    await insert();
    await rejects({}, /ueba_behavioral_alerts_one_open_key/);
    await rejects({ status: 'acknowledged', acknowledged_at: '2026-10-20T01:00:00Z' }, /one_open_key/);
    await insert({ status: 'resolved', resolved_at: '2026-10-20T01:00:00Z', resolution: 'benign' });
    await insert({ activity_type: 'clipboard_activity' });
    await insert({ user_id: 'acme\\bob' });
  });

  test('dedupe keys are unique', async () => {
    await insert({ dedupe_key: 'extreme:same' });
    await rejects({ dedupe_key: 'extreme:same', activity_type: 'x' }, /ueba_behavioral_alerts_dedupe_key/);
  });

  test('indexes exist', async () => {
    const idx = (await q("select indexname from pg_indexes where tablename in ('ueba_behavioral_alerts','ueba_behavioral_alert_occurrences')")).map((r) => r.indexname);
    for (const name of ['ueba_behavioral_alerts_one_open_key', 'ueba_behavioral_alerts_queue_idx', 'ueba_behavioral_alerts_user_idx',
      'ueba_behavioral_alerts_dedupe_key', 'ueba_behavioral_alert_occurrences_pkey', 'ueba_behavioral_alert_occurrences_alert_idx']) {
      assert.ok(idx.includes(name), `missing index ${name}`);
    }
  });
});

describe('migration 0053: access (UEBA roles + MFA, server-only writes)', () => {
  const TABLES = ['ueba_behavioral_alerts', 'ueba_behavioral_alert_occurrences'];

  test('RLS on; one SELECT policy each with the UEBA rule', async () => {
    const rls = await q('select relname, relrowsecurity from pg_class where relname = any($1)', [TABLES]);
    assert.equal(rls.length, 2);
    assert.ok(rls.every((r) => r.relrowsecurity));
    const policies = await q('select cmd, roles::text, qual from pg_policies where tablename = any($1)', [TABLES]);
    assert.equal(policies.length, 2);
    for (const p of policies) {
      assert.equal(p.cmd, 'SELECT');
      assert.match(p.roles, /authenticated/);
      assert.match(p.qual, /admin.*auditor.*super_admin/s);
      assert.match(p.qual, /session_meets_role_requirements/);
      assert.doesNotMatch(p.qual, /read_only/);
    }
  });

  test('anon/public have nothing; authenticated cannot write or truncate', async () => {
    for (const table of TABLES) {
      for (const role of ['anon', 'public']) {
        // eslint-disable-next-line no-await-in-loop
        assert.deepEqual(await q('select privilege_type from information_schema.role_table_grants where table_name = $1 and grantee = $2', [table, role]), [], `${role} on ${table}`);
      }
      for (const priv of ['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal((await q(`select has_table_privilege('authenticated', 'public.${table}', '${priv}') as ok`))[0].ok, false, `${priv} on ${table}`);
      }
    }
  });

  test('every function is executable by the server role only', async () => {
    for (const sig of [
      'public.ueba_alert_upsert(jsonb, timestamptz)',
      'public.ueba_alert_transition(uuid, text, jsonb, text, text, timestamptz)',
      'public.ueba_alert_notify(text, boolean, timestamptz)',
      'public.ueba_alert_severity_rank(text)',
    ]) {
      const can = async (role) => (await q(`select has_function_privilege('${role}', '${sig}', 'execute') as ok`))[0].ok;
      assert.equal(await can('service_role'), true, sig);
      assert.equal(await can('anon'), false, sig);
      assert.equal(await can('authenticated'), false, sig);
    }
  });

  test('no security-definer function; search_path pinned on all four', async () => {
    const fns = await q(`select proname, prosecdef, proconfig::text cfg from pg_proc
      where proname in ('ueba_alert_upsert','ueba_alert_transition','ueba_alert_notify','ueba_alert_severity_rank')`);
    assert.equal(fns.length, 4);
    for (const f of fns) {
      assert.equal(f.prosecdef, false, f.proname);
      assert.match(f.cfg, /search_path=public, pg_temp/, f.proname);
    }
  });

  test('as a signed-in session: read_only none; auditor reads; admin needs MFA (aal2)', async () => {
    await db.exec('truncate public.ueba_behavioral_alerts cascade');
    await db.query(`insert into public.ueba_behavioral_alerts (user_id, trigger_type, activity_type, severity, title, summary, dedupe_key, first_seen_at, last_seen_at)
      values ('acme\\alice', 'extreme_anomaly', 'file_access', 'medium', 't', 's', 'extreme:rls', now(), now())`);
    const users = {};
    for (const role of ['read_only', 'auditor', 'admin']) {
      // eslint-disable-next-line no-await-in-loop
      const uid = (await q('insert into auth.users (email) values ($1) returning id', [`${role}.alerts@example.test`]))[0].id;
      // eslint-disable-next-line no-await-in-loop
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    await db.exec("create or replace function auth.jwt() returns jsonb language sql stable as $$ select jsonb_build_object('aal', nullif(current_setting('test.aal', true), '')) $$");
    const visible = async (role, aal, table = 'ueba_behavioral_alerts') => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec(`set test.aal = '${aal}'`);
      await db.exec('set role authenticated');
      try {
        return (await q(`select count(*)::int n from public.${table}`))[0].n;
      } finally {
        await db.exec('reset role');
      }
    };
    try {
      assert.equal(await visible('read_only', 'aal2'), 0, 'read_only must not read UEBA alerts');
      assert.equal(await visible('auditor', 'aal1'), 1);
      assert.equal(await visible('admin', 'aal1'), 0, 'admin without MFA reads nothing');
      assert.equal(await visible('admin', 'aal2'), 1);
      // writes are refused for everyone signed in
      await db.exec(`set test.uid = '${users.admin}'`);
      await db.exec("set test.aal = 'aal2'");
      await db.exec('set role authenticated');
      await assert.rejects(() => db.query("update public.ueba_behavioral_alerts set status = 'dismissed'"), /permission denied/);
      await assert.rejects(() => db.query("select public.ueba_alert_transition(gen_random_uuid(), 'dismiss', '{}'::jsonb, null, null, now())"), /permission denied/);
      await db.exec('reset role');
    } finally {
      await db.exec('reset role');
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
      await db.exec("create or replace function auth.jwt() returns jsonb language sql stable as 'select null::jsonb'");
    }
  });
});
