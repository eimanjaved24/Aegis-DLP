// UEBA behavioural risk escalation (Phase 4): migration 0054 on PGlite with
// every real migration applied. Idempotency, allowed values (every previous
// value kept), constraints, the append-only guard, RLS as a signed-in
// session, grants and function properties. Synthetic data only.

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb, migrationFiles } = require('./helpers/migratedDb');
const { CONFIG_HASH, snapshotPayload, dayIso } = require('./helpers/uebaEscalationFixtures');

const FILE = '0054_ueba_risk_escalation.sql';
const SQL = fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', FILE), 'utf8');
const USER = 'acme\\alice';
const HASH = 'c'.repeat(64);
let db;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;

// Live definitions before 0054 (0053), read from pg_constraint.
const OLD_TRIGGERS = ['persistent_anomaly', 'extreme_anomaly', 'risk_threshold'];
// The shared lists 0054 must NOT change (as left by 0053).
const ALERT_TYPES = ['incident_created', 'agent_offline', 'policy_changed', 'uninstall_token_generated', 'tamper_attempt',
  'ueba_behavioral_alert'];
const RULE_TYPES = ['incident_created', 'agent_offline', 'policy_changed', 'ueba_behavioral_alert'];
const AUDIT_ACTIONS = [
  'endpoint.rename', 'endpoint.remove', 'group.create', 'group.rename', 'group.remove',
  'policy.create', 'policy.update', 'policy.delete', 'user.role_change',
  'enrollment_code.generate', 'incident.update', 'alert.acknowledge',
  'ueba.working_hours_set', 'ueba.working_hours_delete',
  'ueba.alert_acknowledge', 'ueba.alert_resolve', 'ueba.alert_dismiss', 'ueba.alert_reopen',
];

before(async () => {
  ({ db } = await createMigratedDb());
});
after(async () => {
  await db.close();
});

// Runs one statement in a savepoint; returns null on success or the error.
async function attempt(sql, params) {
  await db.query('savepoint s');
  try {
    await db.query(sql, params);
    await db.query('release savepoint s');
    return null;
  } catch (err) {
    await db.query('rollback to savepoint s');
    return err;
  }
}

const listOf = async (conname) => {
  const def = (await q('select pg_get_constraintdef(oid) d from pg_constraint where conname = $1', [conname]))[0].d;
  return [...def.matchAll(/'([^']+)'::text/g)].map((m) => m[1]);
};

function escalationRow(over = {}) {
  const r = {
    user_id: USER,
    trigger_type: 'level_increase',
    escalation_key: `level:medium:${Math.random()}`,
    severity: 'medium',
    to_status: 'scored',
    to_level: 'medium',
    to_score: 30,
    to_as_of: '2026-10-05T00:00:00Z',
    scoring_version: 1,
    config_hash: HASH,
    policy_version: 1,
    policy_hash: HASH,
    policy: '{"version":1}',
    risk_alert_min_level: 'high',
    summary: 's',
    alert_effect: 'covered',
    created_at: '2026-10-05T03:00:00Z',
    ...over,
  };
  const cols = Object.keys(r);
  return { sql: `insert into public.ueba_risk_escalations (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')}) returning id`, params: Object.values(r) };
}
const tryEscalation = async (over) => {
  const { sql, params } = escalationRow(over);
  return attempt(sql, params);
};
const insertEscalation = async (over) => {
  const { sql, params } = escalationRow(over);
  return (await q(sql, params))[0].id;
};

describe('migration 0054: files and idempotency', () => {
  test('one 0054, directly after 0053', () => {
    const files = migrationFiles();
    assert.equal(files.filter((f) => f.startsWith('0054_')).length, 1);
    assert.equal(files[files.indexOf(FILE) - 1], '0053_ueba_behavioural_alerts.sql');
  });

  test('re-applying it changes nothing and does not fail, with rows present', async () => {
    const alertId = (await q(`insert into public.ueba_behavioral_alerts (user_id, trigger_type, activity_type, severity, title, summary, dedupe_key, first_seen_at, last_seen_at)
      values ($1, 'risk_escalation', '', 'high', 't', 's', 'escalation:reapply', now(), now()) returning id`, [USER]))[0].id;
    await insertEscalation({ alert_id: alertId, escalation_key: 'level:high:reapply', severity: 'high', to_level: 'high', to_score: 60, alert_effect: 'created' });
    await db.exec(SQL);
    await db.exec(SQL);
    assert.equal((await q('select count(*)::int n from public.ueba_risk_escalations'))[0].n, 1);
    assert.equal((await q("select count(*)::int n from public.ueba_behavioral_alerts where trigger_type = 'risk_escalation'"))[0].n, 1);
    await db.exec('truncate public.ueba_risk_escalations, public.ueba_behavioral_alerts cascade');
  });

  test('no tenant column (single-tenant platform)', async () => {
    const cols = await q("select column_name from information_schema.columns where table_name = 'ueba_risk_escalations'");
    assert.ok(cols.length > 25);
    assert.ok(!cols.some((c) => /tenant|org/.test(c.column_name)));
  });

  test('touches no incident or endpoint object', () => {
    assert.doesNotMatch(SQL, /public\.incidents|public\.endpoints|incidents_source_check/);
  });
});

describe('migration 0054: allowed values', () => {
  test('both alert trigger lists: the three previous values + risk_escalation, nothing else', async () => {
    for (const con of ['ueba_behavioral_alerts_trigger_type_check', 'ueba_behavioral_alert_occurrences_trigger_type_check']) {
      // eslint-disable-next-line no-await-in-loop
      assert.deepEqual(await listOf(con), [...OLD_TRIGGERS, 'risk_escalation'], con);
    }
  });

  test('every previous trigger still inserts (with its activity rule); risk_escalation is user-level', async () => {
    await db.query('begin');
    try {
      const insert = (trigger, activity, key) => attempt(
        `insert into public.ueba_behavioral_alerts (user_id, trigger_type, activity_type, severity, title, summary, dedupe_key, first_seen_at, last_seen_at)
         values ($1, $2, $3, 'medium', 't', 's', $4, now(), now())`, [USER, trigger, activity, key],
      );
      assert.equal(await insert('persistent_anomaly', 'file_access', 'k1'), null);
      assert.equal(await insert('extreme_anomaly', 'clipboard_activity', 'k2'), null);
      assert.equal(await insert('risk_threshold', '', 'k3'), null);
      assert.equal(await insert('risk_escalation', '', 'k4'), null);
      assert.match((await insert('risk_escalation', 'file_access', 'k5')).message, /activity_check/);
      assert.match((await insert('persistent_anomaly', '', 'k6')).message, /activity_check/);
      assert.match((await insert('risk_unknown', 'file_access', 'k7')).message, /trigger_type_check/);
      const alertId = (await q("select id from public.ueba_behavioral_alerts where dedupe_key = 'k4'"))[0].id;
      for (const [i, t] of [...OLD_TRIGGERS, 'risk_escalation'].entries()) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await attempt(
          `insert into public.ueba_behavioral_alert_occurrences (dedupe_key, alert_id, trigger_type, severity, evidence_at, effect)
           values ($1, $2, $3, 'low', now(), 'grouped')`, [`occ${i}`, alertId, t],
        ), null, t);
      }
      assert.match((await attempt(
        `insert into public.ueba_behavioral_alert_occurrences (dedupe_key, alert_id, trigger_type, severity, evidence_at, effect)
         values ('occx', $1, 'risk_unknown', 'low', now(), 'grouped')`, [alertId],
      )).message, /trigger_type_check/);
    } finally {
      await db.query('rollback');
    }
  });

  test('alerts and notification_rules lists are as 0053 left them; audit_logs adds only the 0088 action', async () => {
    assert.deepEqual(await listOf('alerts_type_check'), ALERT_TYPES);
    assert.deepEqual(await listOf('notification_rules_alert_type_check'), RULE_TYPES);
    assert.deepEqual(await listOf('audit_logs_action_check'), [...AUDIT_ACTIONS, 'endpoint.context_update']);
  });

  test('every previous alert type, rule type and audit action still inserts', async () => {
    await db.query('begin');
    try {
      for (const t of ALERT_TYPES) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await attempt("insert into public.alerts (type, message, severity) values ($1, 'm', 'info')", [t]), null, t);
      }
      const channel = (await q("insert into public.notification_channels (type, name) values ('webhook', 'synthetic') returning id"))[0].id;
      for (const t of RULE_TYPES) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await attempt('insert into public.notification_rules (alert_type, channel_id) values ($1, $2)', [t, channel]), null, t);
      }
      for (const a of AUDIT_ACTIONS) {
        // eslint-disable-next-line no-await-in-loop
        assert.equal(await attempt("insert into public.audit_logs (actor_email, action, target_type) values ('x@example.test', $1, 'x')", [a]), null, a);
      }
      assert.match((await attempt("insert into public.alerts (type, message, severity) values ('ueba_risk_escalation', 'm', 'info')")).message, /alerts_type_check/);
    } finally {
      await db.query('rollback');
    }
  });
});

describe('ueba_risk_escalations: constraints', () => {
  test('a valid row of each trigger inserts', async () => {
    await db.query('begin');
    try {
      assert.equal(await tryEscalation({}), null);
      assert.equal(await tryEscalation({
        trigger_type: 'score_jump', from_status: 'scored', from_level: 'low', from_score: 5, from_as_of: '2026-10-04T00:00:00Z',
        delta: 25, alert_effect: 'suppressed',
      }), null);
      assert.equal(await tryEscalation({
        trigger_type: 'sustained_critical', severity: 'critical', to_level: 'critical', to_score: 80,
        level_since: '2026-10-01T00:00:00Z', alert_effect: 'created',
      }), null);
      assert.equal(await tryEscalation({
        trigger_type: 'de_escalation', severity: null, from_status: 'scored', from_level: 'high', from_score: 60,
        from_as_of: '2026-10-04T00:00:00Z', alert_effect: 'none',
      }), null);
    } finally {
      await db.query('rollback');
    }
  });

  test('invalid rows are refused', async () => {
    await db.query('begin');
    try {
      const cases = [
        [{ trigger_type: 'level_drop', from_status: 'scored', from_level: 'high', from_score: 60, from_as_of: '2026-10-04T00:00:00Z' }, /trigger_type_check/],
        [{ alert_effect: 'none' }, /effect_check/], // only de_escalation has no alert
        [{ severity: null }, /effect_check/],
        [{ trigger_type: 'de_escalation', severity: null, from_status: 'scored', from_level: 'high', from_score: 60, from_as_of: '2026-10-04T00:00:00Z' }, /effect_check/],
        [{ severity: 'high' }, /shape_check/], // severity must be the to_level
        [{ trigger_type: 'score_jump' }, /shape_check/], // a jump needs a delta
        [{ trigger_type: 'sustained_critical', severity: 'critical', to_level: 'critical', to_score: 80 }, /shape_check/],
        [{ from_status: 'scored', from_score: 10, from_level: 'low', from_as_of: '2026-10-05T00:00:00Z' }, /from_check/],
        [{ from_level: 'low' }, /from_check/],
        [{ delta: 5 }, /delta_matches_check/],
        [{ from_status: 'scored', from_score: 10, from_level: 'low', from_as_of: '2026-10-04T00:00:00Z', delta: 5 }, /delta_matches_check/],
        [{ to_status: 'insufficient_data' }, /to_check/],
        [{ source: 'manual' }, /source_check/],
        [{ policy_hash: 'x' }, /policy_hash_check/],
        [{ summary: '' }, /summary_check/],
        [{ risk_alert_min_level: 'medium' }, /risk_alert_min_level_check/],
        [{ details: '[]' }, /details_check/],
      ];
      for (const [over, re] of cases) {
        // eslint-disable-next-line no-await-in-loop
        const err = await tryEscalation(over);
        assert.ok(err, `accepted ${JSON.stringify(over)}`);
        assert.match(err.message, re, JSON.stringify(over));
      }
      await insertEscalation({ escalation_key: 'dup' });
      assert.match((await tryEscalation({ escalation_key: 'dup' })).message, /ueba_risk_escalations_key/);
    } finally {
      await db.query('rollback');
    }
  });

  test('indexes', async () => {
    const idx = (await q("select indexname from pg_indexes where tablename = 'ueba_risk_escalations'")).map((r) => r.indexname).sort();
    assert.deepEqual(idx, ['ueba_risk_escalations_cooldown_idx', 'ueba_risk_escalations_key', 'ueba_risk_escalations_pkey',
      'ueba_risk_escalations_time_idx', 'ueba_risk_escalations_user_idx']);
  });
});

describe('ueba_risk_escalations: append-only', () => {
  test('no update, no delete', async () => {
    const id = await insertEscalation({ escalation_key: 'ao1', alert_effect: 'suppressed' });
    await assert.rejects(() => db.query("update public.ueba_risk_escalations set summary = 'changed' where id = $1", [id]), /append-only/);
    await assert.rejects(() => db.query("update public.ueba_risk_escalations set alert_effect = 'created' where id = $1", [id]), /append-only/);
    await assert.rejects(() => db.query("update public.ueba_risk_escalations set to_score = 99 where id = $1", [id]), /append-only/);
    await assert.rejects(() => db.query('delete from public.ueba_risk_escalations where id = $1', [id]), /append-only/);
    assert.equal((await q("select summary from public.ueba_risk_escalations where id = $1", [id]))[0].summary, 's');
  });

  test('an alert link cannot be moved; a deleted alert or score only clears the reference', async () => {
    // two users: one open risk_escalation alert per user
    const mk = async (user, key) => (await q(`insert into public.ueba_behavioral_alerts (user_id, trigger_type, activity_type, severity, title, summary, dedupe_key, first_seen_at, last_seen_at)
      values ($1, 'risk_escalation', '', 'medium', 't', 's', $2, now(), now()) returning id`, [user, key]))[0].id;
    const a1 = await mk(USER, 'escalation:link1');
    const a2 = await mk('acme\\bob', 'escalation:link2');
    const stored = await q('select public.ueba_risk_store($1::jsonb, now()) r', [JSON.stringify(snapshotPayload(USER, dayIso(4), 30))]);
    const scoreId = stored[0].r.snapshot.id;
    const id = await insertEscalation({ escalation_key: 'ao2', alert_effect: 'created', alert_id: a1, to_score_id: scoreId, config_hash: CONFIG_HASH });
    await assert.rejects(() => db.query('update public.ueba_risk_escalations set alert_id = $2 where id = $1', [id, a2]), /append-only/);
    await db.query('delete from public.ueba_behavioral_alerts where id = $1', [a1]);
    await db.query('delete from public.ueba_user_risk_scores where id = $1', [scoreId]);
    const row = (await q('select alert_id, to_score_id, to_score, alert_effect from public.ueba_risk_escalations where id = $1', [id]))[0];
    assert.deepEqual(row, { alert_id: null, to_score_id: null, to_score: 30, alert_effect: 'created' });
    await assert.rejects(() => db.query('update public.ueba_risk_escalations set alert_id = $2 where id = $1', [id, a2]), /append-only/);
    await db.exec('truncate public.ueba_risk_escalations, public.ueba_behavioral_alerts, public.ueba_user_risk_state, public.ueba_user_risk_scores cascade');
  });

  test('a pending row cannot be committed; finalising it in the same transaction can', async () => {
    await db.exec('truncate public.ueba_risk_escalations, public.ueba_behavioral_alerts cascade');
    await assert.rejects(() => tryEscalationCommitted({ escalation_key: 'p1', alert_effect: 'pending' }), /pending escalation cannot be committed/);
    assert.equal((await q("select count(*)::int n from public.ueba_risk_escalations where escalation_key = 'p1'"))[0].n, 0);

    const alertId = (await q(`insert into public.ueba_behavioral_alerts (user_id, trigger_type, activity_type, severity, title, summary, dedupe_key, first_seen_at, last_seen_at)
      values ($1, 'risk_escalation', '', 'medium', 't', 's', 'escalation:p2', now(), now()) returning id`, [USER]))[0].id;
    await db.query('begin');
    const id = await insertEscalation({ escalation_key: 'p2', alert_effect: 'pending' });
    await db.query("update public.ueba_risk_escalations set alert_effect = 'created', alert_id = $2 where id = $1", [id, alertId]);
    await db.query('commit');
    assert.equal((await q('select alert_effect from public.ueba_risk_escalations where id = $1', [id]))[0].alert_effect, 'created');
    // pending -> covered/suppressed/none is not a finalisation
    await db.query('begin');
    const id2 = await insertEscalation({ escalation_key: 'p3', alert_effect: 'pending' });
    await assert.rejects(() => db.query("update public.ueba_risk_escalations set alert_effect = 'covered' where id = $1", [id2]), /append-only/);
    await db.query('rollback');
    await db.exec('truncate public.ueba_risk_escalations, public.ueba_behavioral_alerts cascade');
  });
});

async function tryEscalationCommitted(over) {
  const { sql, params } = escalationRow(over);
  await db.query(sql, params); // autocommit: the deferred check runs at commit
}

describe('ueba_risk_escalations: access', () => {
  test('RLS on; one SELECT policy with the UEBA rule', async () => {
    assert.equal((await q("select relrowsecurity from pg_class where relname = 'ueba_risk_escalations'"))[0].relrowsecurity, true);
    const policies = await q("select cmd, roles::text, qual from pg_policies where tablename = 'ueba_risk_escalations'");
    assert.equal(policies.length, 1);
    assert.equal(policies[0].cmd, 'SELECT');
    assert.match(policies[0].roles, /authenticated/);
    assert.match(policies[0].qual, /admin.*auditor.*super_admin/s);
    assert.match(policies[0].qual, /session_meets_role_requirements/);
    assert.doesNotMatch(policies[0].qual, /read_only/);
  });

  test('anon/public have nothing; authenticated cannot write or truncate', async () => {
    for (const role of ['anon', 'public']) {
      // eslint-disable-next-line no-await-in-loop
      assert.deepEqual(await q("select privilege_type from information_schema.role_table_grants where table_name = 'ueba_risk_escalations' and grantee = $1", [role]), [], role);
    }
    for (const priv of ['INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await q(`select has_table_privilege('authenticated', 'public.ueba_risk_escalations', '${priv}') as ok`))[0].ok, false, priv);
    }
  });

  test('the two callable functions are executable by the server role only; the trigger functions by nobody', async () => {
    const can = async (role, sig) => (await q(`select has_function_privilege('${role}', '${sig}', 'execute') as ok`))[0].ok;
    for (const sig of ['public.ueba_escalation_record(jsonb, timestamptz)', 'public.ueba_alert_upsert(jsonb, timestamptz)']) {
      assert.equal(await can('service_role', sig), true, sig);
      assert.equal(await can('anon', sig), false, sig);
      assert.equal(await can('authenticated', sig), false, sig);
    }
    for (const sig of ['public.ueba_risk_escalations_guard()', 'public.ueba_risk_escalations_no_pending()']) {
      assert.equal(await can('anon', sig), false, sig);
      assert.equal(await can('authenticated', sig), false, sig);
    }
  });

  test('no security-definer function; search_path pinned', async () => {
    const fns = await q(`select proname, prosecdef, proconfig::text cfg from pg_proc
      where proname in ('ueba_escalation_record','ueba_alert_upsert','ueba_risk_escalations_guard','ueba_risk_escalations_no_pending')`);
    assert.equal(fns.length, 4);
    for (const f of fns) {
      assert.equal(f.prosecdef, false, f.proname);
      assert.match(f.cfg, /search_path=public, pg_temp/, f.proname);
    }
  });

  test('as a signed-in session: read_only none; auditor reads; admin and super_admin need MFA; no writes', async () => {
    await db.exec('truncate public.ueba_risk_escalations cascade');
    await insertEscalation({ escalation_key: 'rls' });
    const users = {};
    for (const role of ['read_only', 'auditor', 'admin', 'super_admin']) {
      // eslint-disable-next-line no-await-in-loop
      const uid = (await q('insert into auth.users (email) values ($1) returning id', [`${role}.escalations@example.test`]))[0].id;
      // eslint-disable-next-line no-await-in-loop
      await db.query('update public.profiles set role = $1 where id = $2', [role, uid]);
      users[role] = uid;
    }
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    await db.exec("create or replace function auth.jwt() returns jsonb language sql stable as $$ select jsonb_build_object('aal', nullif(current_setting('test.aal', true), '')) $$");
    const as = async (role, aal, fn) => {
      await db.exec(`set test.uid = '${users[role]}'`);
      await db.exec(`set test.aal = '${aal}'`);
      await db.exec('set role authenticated');
      try {
        return await fn();
      } finally {
        await db.exec('reset role');
      }
    };
    const visible = (role, aal) => as(role, aal, async () => (await q('select count(*)::int n from public.ueba_risk_escalations'))[0].n);
    try {
      assert.equal(await visible('read_only', 'aal2'), 0, 'read_only must not read escalations');
      assert.equal(await visible('auditor', 'aal1'), 1);
      assert.equal(await visible('admin', 'aal1'), 0, 'admin without MFA reads nothing');
      assert.equal(await visible('admin', 'aal2'), 1);
      assert.equal(await visible('super_admin', 'aal1'), 0, 'super_admin without MFA reads nothing');
      assert.equal(await visible('super_admin', 'aal2'), 1);
      await as('super_admin', 'aal2', async () => {
        await assert.rejects(() => db.query("update public.ueba_risk_escalations set summary = 'x'"), /permission denied/);
        await assert.rejects(() => db.query('delete from public.ueba_risk_escalations'), /permission denied/);
        await assert.rejects(() => db.query("select public.ueba_escalation_record('{}'::jsonb, now())"), /permission denied/);
      });
      await as('admin', 'aal2', async () => {
        await assert.rejects(() => db.query(escalationRow({ escalation_key: 'x' }).sql, escalationRow({ escalation_key: 'x' }).params), /permission denied/);
      });
    } finally {
      await db.exec('reset role');
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
      await db.exec("create or replace function auth.jwt() returns jsonb language sql stable as 'select null::jsonb'");
    }
  });
});
