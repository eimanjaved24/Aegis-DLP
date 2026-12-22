// Migration 0073: audit_logs is append-only and hash-chained. PGlite with
// every real migration applied. Synthetic data only.

const { test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createMigratedDb } = require('./helpers/migratedDb');

const SQL = fs.readFileSync(
  path.join(__dirname, '..', '..', 'supabase', 'migrations', '0073_audit_log_tamper_resistance.sql'), 'utf8');
let db;
const q = async (sql, params = []) => (await db.query(sql, params)).rows;
const verify = async () => (await q('select * from public.verify_audit_log_chain()'))[0];

async function write(action = 'policy.update', extra = {}) {
  const rows = await q(
    `insert into public.audit_logs (actor_email, action, target_type, target_id, new_value)
     values ($1, $2, 'policy', $3, $4) returning *`,
    [extra.email || 'admin@example.test', action, extra.target || 'p1', JSON.stringify(extra.value || { a: 1 })]);
  return rows[0];
}

async function rejected(sql, params = []) {
  await db.query('begin');
  try {
    await db.query(sql, params);
    return null;
  } catch (err) {
    return err.message;
  } finally {
    await db.query('rollback');
  }
}

// Bypasses the guard the way a superuser could, to show the chain catches it.
async function tamper(sql, params = []) {
  await db.query('alter table public.audit_logs disable trigger audit_logs_append_only');
  try { await db.query(sql, params); } finally {
    await db.query('alter table public.audit_logs enable trigger audit_logs_append_only');
  }
}

before(async () => { ({ db } = await createMigratedDb()); });
after(async () => { await db.close(); });
beforeEach(async () => { await db.query('truncate public.audit_logs'); });

test('new rows are chained in order, and the chain verifies', async () => {
  const a = await write();
  const b = await write('policy.create', { value: { b: 2 } });
  assert.equal(Number(a.seq), 1);
  assert.equal(a.prev_hash, null);
  assert.match(a.row_hash, /^[0-9a-f]{64}$/);
  assert.equal(Number(b.seq), 2);
  assert.equal(b.prev_hash, a.row_hash);
  const v = await verify();
  assert.equal(v.ok, true);
  assert.equal(Number(v.checked), 2);
});

test('chain fields sent by a client are replaced', async () => {
  const rows = await q(
    `insert into public.audit_logs (actor_email, action, target_type, seq, prev_hash, row_hash)
     values ('x@example.test', 'policy.update', 'policy', 99, 'bogus', 'bogus') returning *`);
  assert.equal(Number(rows[0].seq), 1);
  assert.equal(rows[0].prev_hash, null);
  assert.notEqual(rows[0].row_hash, 'bogus');
  assert.equal((await verify()).ok, true);
});

test('updates and deletes are rejected', async () => {
  const a = await write();
  assert.match(await rejected('update public.audit_logs set actor_email = $1 where id = $2', ['evil@example.test', a.id]), /append-only/);
  assert.match(await rejected('delete from public.audit_logs where id = $1', [a.id]), /append-only/);
  assert.equal((await q('select actor_email from public.audit_logs'))[0].actor_email, 'admin@example.test');
});

test('deleting the actor profile may still clear actor_id, and the chain stays valid', async () => {
  const a = await write();
  // the foreign key's own action: actor_id to null, nothing else
  await db.query('update public.audit_logs set actor_id = null where id = $1', [a.id]);
  assert.match(
    await rejected("update public.audit_logs set actor_id = null, target_id = 'other' where id = $1", [a.id]),
    /append-only/);
  assert.equal((await verify()).ok, true);
});

test('a row changed behind the guard is detected', async () => {
  await write();
  const b = await write();
  await write();
  await tamper("update public.audit_logs set new_value = '{\"a\":999}' where id = $1", [b.id]);
  const v = await verify();
  assert.equal(v.ok, false);
  assert.equal(Number(v.first_bad_seq), 2);
  assert.match(v.reason, /changed/);
});

test('a row removed behind the guard is detected', async () => {
  await write();
  const b = await write();
  await write();
  await tamper('delete from public.audit_logs where id = $1', [b.id]);
  const v = await verify();
  assert.equal(v.ok, false);
  assert.equal(Number(v.first_bad_seq), 3);
  assert.match(v.reason, /removed/);
});

test('the API roles cannot update, delete or truncate', async () => {
  for (const role of ['service_role', 'authenticated', 'anon']) {
    for (const priv of ['UPDATE', 'DELETE', 'TRUNCATE']) {
      const [{ has }] = await q('select has_table_privilege($1, $2, $3) as has', [role, 'public.audit_logs', priv]);
      assert.equal(has, false, `${role} ${priv}`);
    }
  }
  const [{ exec }] = await q("select has_function_privilege('authenticated', 'public.verify_audit_log_chain()', 'execute') as exec");
  assert.equal(exec, false);
});

test('rows written before the migration are backfilled, and re-running keeps the hashes', async () => {
  await db.query('alter table public.audit_logs disable trigger audit_logs_chain');
  await db.query(`insert into public.audit_logs (actor_email, action, target_type, created_at) values
    ('old1@example.test', 'policy.update', 'policy', now() - interval '2 days'),
    ('old2@example.test', 'policy.update', 'policy', now() - interval '1 day')`);
  await db.query('alter table public.audit_logs enable trigger audit_logs_chain');
  await db.exec(SQL);
  const rows = await q('select actor_email, seq, row_hash from public.audit_logs order by seq');
  assert.deepEqual(rows.map((r) => [r.actor_email, Number(r.seq)]), [['old1@example.test', 1], ['old2@example.test', 2]]);
  const before2 = rows.map((r) => r.row_hash);
  await db.exec(SQL);
  await write();
  const after2 = (await q('select row_hash from public.audit_logs order by seq')).map((r) => r.row_hash);
  assert.deepEqual(after2.slice(0, 2), before2);
  assert.equal((await verify()).ok, true);
});

test('chain fields of a chained row cannot be rewritten', async () => {
  const a = await write();
  assert.match(await rejected("update public.audit_logs set row_hash = 'x' where id = $1", [a.id]), /append-only/);
});

// GET /api/audit-logs/integrity over the same database.
test('the integrity route reports intact and tampered chains, and is role gated', async () => {
  process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
  process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';
  const express = require('express');
  const { supabase } = require('../src/lib/supabaseClient');
  const { makeRpcClient } = require('./helpers/uebaDb');
  const router = require('../src/routes/auditLogs');
  const roles = { 'u-auditor': 'auditor', 'u-readonly': 'read_only' };
  const original = { auth: supabase.auth, from: supabase.from, rpc: supabase.rpc };
  const rpc = makeRpcClient(db);
  supabase.rpc = rpc.rpc.bind(rpc);
  supabase.auth = { getUser: async (t) => ({ data: { user: { id: t, email: `${t}@x.test` } }, error: null }) };
  supabase.from = () => {
    let id;
    const c = { select: () => c, eq: (_c, v) => { id = v; return c; },
      maybeSingle: async () => ({ data: roles[id] ? { role: roles[id] } : null, error: null }) };
    return c;
  };
  const app = express();
  app.use('/api', router);
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  const get = (who) => fetch(`http://127.0.0.1:${server.address().port}/api/audit-logs/integrity`,
    { headers: { authorization: `Bearer ${who}` } });
  try {
    await write();
    const b = await write();
    let res = await get('u-auditor');
    assert.equal(res.status, 200);
    let body = await res.json();
    assert.equal(body.ok, true);
    assert.equal(body.checked, 2);

    await tamper("update public.audit_logs set target_id = 'p9' where id = $1", [b.id]);
    body = await (await get('u-auditor')).json();
    assert.equal(body.ok, false);
    assert.equal(body.firstBadSeq, 2);
    assert.equal(body.firstBadId, b.id);

    assert.equal((await get('u-readonly')).status, 403);
  } finally {
    Object.assign(supabase, original);
    await new Promise((r) => server.close(r));
  }
});
