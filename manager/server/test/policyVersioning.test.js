// Policy versioning, rollback and content hashing (migration 0059):
// database objects (PGlite with every migration), the real policies and
// agents routers over that database (auth stubbed; roles and MFA real), and
// the JS mirror of the canonical hash. Synthetic data only.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { policyContentHash, computeEffectiveSetHash, RESOLVED_HASH_VERSION } = require('../src/lib/policyHash');
const { resolveEffectivePolicies } = require('../src/lib/policyResolver');

let db;
const q = async (sql, p = []) => (await db.query(sql, p)).rows;
const one = async (sql, p = []) => (await q(sql, p))[0];

async function insertPolicy(over = {}) {
  const row = { name: 'USB', type: 'monitor_usb_devices', enabled: true, target_type: 'all', ...over };
  const cols = Object.keys(row);
  return one(`insert into public.policies (${cols.join(', ')}) values (${cols.map((_, i) => `$${i + 1}`).join(', ')}) returning *`,
    cols.map((c) => (row[c] !== null && typeof row[c] === 'object' && !Array.isArray(row[c]) ? JSON.stringify(row[c]) : row[c])));
}
const versions = (id) => q('select * from public.policy_versions where policy_id = $1 order by version', [id]);

before(async () => {
  // Apply up to 0058, create a policy, then 0059: the backfill must give it a baseline.
  ({ db } = await createMigratedDb((f) => f < '0059'));
  await insertPolicy({ name: 'pre-existing' });
  const fs = require('node:fs');
  const path = require('node:path');
  await db.exec(fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0059_policy_versioning.sql'), 'utf8'));
});
after(async () => {
  await db.close();
});

describe('0059: schema, backfill, triggers', () => {
  test('an existing policy gets version 1, a content hash and a baseline version row', async () => {
    const p = await one("select * from public.policies where name = 'pre-existing'");
    assert.equal(p.version, 1);
    assert.match(p.content_hash, /^[0-9a-f]{64}$/);
    const v = await versions(p.id);
    assert.equal(v.length, 1);
    assert.equal(v[0].operation, 'baseline');
    assert.equal(v[0].content_hash, p.content_hash);
  });

  test('re-applying 0059 changes nothing', async () => {
    const before = await q('select policy_id, version from public.policy_versions order by policy_id, version');
    const fs = require('node:fs');
    const path = require('node:path');
    await db.exec(fs.readFileSync(path.join(__dirname, '..', '..', 'supabase', 'migrations', '0059_policy_versioning.sql'), 'utf8'));
    assert.deepEqual(await q('select policy_id, version from public.policy_versions order by policy_id, version'), before);
  });

  test('create is version 1; content changes are sequential versions; a no-op save is not a version', async () => {
    const p = await insertPolicy({ name: 'seq' });
    assert.equal(p.version, 1);
    await q("update public.policies set enabled = false where id = $1", [p.id]);
    await q("update public.policies set usb_config = '{\"unknown_device_action\":\"block\"}' where id = $1", [p.id]);
    const before = await one('select version, content_hash from public.policies where id = $1', [p.id]);
    await q('update public.policies set updated_at = now() + interval \'1 hour\' where id = $1', [p.id]); // timestamp only
    const after = await one('select version, content_hash from public.policies where id = $1', [p.id]);
    assert.deepEqual(after, before);
    assert.deepEqual((await versions(p.id)).map((v) => [v.version, v.operation, v.previous_version]),
      [[1, 'create', null], [2, 'update', 1], [3, 'update', 2]]);
  });

  test('a rename is a new version with the same content hash', async () => {
    const p = await insertPolicy({ name: 'before-rename' });
    await q("update public.policies set name = 'after-rename' where id = $1", [p.id]);
    const v = await versions(p.id);
    assert.equal(v.length, 2);
    assert.equal(v[1].content_hash, v[0].content_hash);
    assert.equal(v[1].policy_name, 'after-rename');
  });

  test('the hash cannot be set by a client and the version cannot be forged', async () => {
    const p = await insertPolicy({ name: 'forge' });
    await q("update public.policies set content_hash = repeat('0', 64), version = 99 where id = $1", [p.id]);
    const r = await one('select version, content_hash from public.policies where id = $1', [p.id]);
    assert.equal(r.version, 1);
    assert.equal(r.content_hash, p.content_hash);
  });

  test('versions are append-only for every role, the table owner included', async () => {
    const p = await insertPolicy({ name: 'immutable' });
    await assert.rejects(() => q("update public.policy_versions set change_note = 'x' where policy_id = $1", [p.id]), /append-only/);
    await assert.rejects(() => q('delete from public.policy_versions where policy_id = $1', [p.id]), /append-only/);
    await assert.rejects(() => q('truncate public.policy_versions'), /append-only/);
    await assert.rejects(
      () => q("insert into public.policy_versions (policy_id, version, operation, snapshot, content_hash, policy_name, policy_type, enabled) values ($1, 1, 'update', '{}', repeat('a', 64), 'x', 'monitor_usb_devices', true)", [p.id]),
      /duplicate key|unique/,
    );
  });

  test('deleting a policy keeps its history and adds a delete record', async () => {
    const p = await insertPolicy({ name: 'to-delete' });
    await q("update public.policies set enabled = false where id = $1", [p.id]);
    await q('delete from public.policies where id = $1', [p.id]);
    const v = await versions(p.id);
    assert.deepEqual(v.map((x) => [x.version, x.operation]), [[1, 'create'], [2, 'update'], [3, 'delete']]);
    assert.equal(v[2].snapshot.enabled, false);
  });

  test('USB scenario: v1 log, v2 block, v3 block with exception; rollback to v1 makes v4 equal to v1', async () => {
    const p = await insertPolicy({ name: 'USB Protection' });
    await q("update public.policies set type = 'block_usb_devices', usb_config = '{\"blocked_classes\":[\"mass_storage\"]}' where id = $1", [p.id]);
    await q("update public.policies set usb_config = '{\"blocked_classes\":[\"mass_storage\"],\"allowed_devices\":[\"0781:5581\"]}' where id = $1", [p.id]);
    const v3 = await versions(p.id);
    const r = await one('select public.policy_rollback($1, 1, null, null) as row', [p.id]);
    assert.equal(r.row.version, 4);
    const v = await versions(p.id);
    assert.equal(v.length, 4);
    assert.equal(v[3].operation, 'rollback');
    assert.equal(v[3].restored_from_version, 1);
    assert.equal(v[3].content_hash, v[0].content_hash);
    assert.equal(v[3].change_note, 'rollback to version 1');
    assert.deepEqual(v.slice(0, 3), v3, 'versions 1-3 untouched');
    const now = await one('select type, usb_config, content_hash from public.policies where id = $1', [p.id]);
    assert.equal(now.type, 'monitor_usb_devices');
    assert.equal(now.usb_config, null);
    await assert.rejects(() => q('select public.policy_rollback($1, 4, null, null)', [p.id]), /already matches/);
    await assert.rejects(() => q('select public.policy_rollback($1, 99, null, null)', [p.id]), /not found/);
  });

  test('the database function restores a stale group target as-is (the API is what refuses it)', async () => {
    const g = await one("insert into public.endpoint_groups (name) values ('temp') returning id");
    const p = await insertPolicy({ name: 'group-target', target_type: 'group', target_id: g.id });
    await q("update public.policies set target_type = 'all', target_id = null where id = $1", [p.id]);
    await q('delete from public.endpoint_groups where id = $1', [g.id]);
    const before = await versions(p.id);
    // target_id has no FK, so the old group id is restored as-is: the API's
    // validatePolicyInput is what refuses a missing group (route test below).
    const r = await one('select public.policy_rollback($1, 1, null, null) as row', [p.id]);
    assert.equal(r.row.target_type, 'group');
    assert.equal((await versions(p.id)).length, before.length + 1);
  });

  test('signed-in roles can read history but never write it or call rollback', async () => {
    await db.exec("create or replace function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('test.uid', true), '')::uuid $$");
    const uid = (await one("insert into auth.users (email) values ('ro-pv@example.test') returning id")).id;
    await q("update public.profiles set role = 'read_only' where id = $1", [uid]);
    const p = await insertPolicy({ name: 'rls' });
    await db.exec(`set test.uid = '${uid}'`);
    await db.exec('set role authenticated');
    try {
      assert.ok((await q('select count(*)::int n from public.policy_versions where policy_id = $1', [p.id]))[0].n >= 1);
      await assert.rejects(() => q("insert into public.policy_versions (policy_id, version, operation, snapshot, content_hash, policy_name, policy_type, enabled) values ($1, 9, 'update', '{}', repeat('a', 64), 'x', 'monitor_usb_devices', true)", [p.id]), /permission denied/);
      await assert.rejects(() => q('select public.policy_rollback($1, 1, null, null)', [p.id]), /permission denied/);
    } finally {
      await db.exec('reset role');
      await db.exec("create or replace function auth.uid() returns uuid language sql stable as 'select null::uuid'");
    }
  });
});

describe('content hash: database and JS mirror agree', () => {
  test('identical for every policy row, including nested configs, arrays and non-ASCII text', async () => {
    await insertPolicy({
      name: 'mirror',
      type: 'block_usb_devices',
      usb_config: { blocked_classes: ['mass_storage', 'audio'], allowed_devices: ['0781:5581'], unknown_device_action: 'alert' },
    });
    await insertPolicy({
      name: 'mirror-unicode',
      type: 'monitor_user_activity',
      user_activity_config: { excluded_users: ['DÖMÄIN\\jürgen "x"', 'CORP\\李'], idle_threshold_seconds: 600 },
    });
    const rows = await q('select * from public.policies');
    assert.ok(rows.length >= 5);
    for (const r of rows) assert.equal(policyContentHash(r), r.content_hash, r.name);
  });

  test('the serializer reproduces jsonb text exactly (escapes, control characters, nesting, key order)', async () => {
    const { canonicalJsonb } = require('../src/lib/policyHash');
    const samples = [
      { b: 1, a: [3, 1, { zz: null, y: true }], longer_key: 'x', é: 'ü' },
      { s: 'quote " backslash \\ tab \t nl \n cr \r bs \b ff \f ctl \u0001 \u001f del \u007f emoji 😀 ä' },
      { n: [0, -1, 1.5, 123456789, 0.25], empty: {}, arr: [], nested: { k: { j: { i: 'deep' } } } },
    ];
    for (const s of samples) {
      const dbText = (await one('select $1::jsonb::text as t', [JSON.stringify(s)])).t;
      assert.equal(canonicalJsonb(s), dbText);
    }
  });

  test('key order, timestamps and name do not change it; behaviour does', () => {
    const base = { id: '11111111-1111-4111-8111-111111111111', type: 'block_usb_devices', enabled: true, target_type: 'all', target_id: null,
      excluded_group_id: null, usb_config: { blocked_classes: ['mass_storage'], unknown_device_action: 'alert' }, updated_at: 'a', name: 'x' };
    const h = policyContentHash(base);
    assert.equal(policyContentHash({ ...base, usb_config: { unknown_device_action: 'alert', blocked_classes: ['mass_storage'] } }), h);
    assert.equal(policyContentHash({ ...base, updated_at: 'b', name: 'y', version: 7 }), h);
    for (const change of [
      { enabled: false }, { usb_config: { blocked_classes: ['mass_storage'], unknown_device_action: 'block' } },
      { target_type: 'group', target_id: '22222222-2222-4222-8222-222222222222' }, { excluded_group_id: '33333333-3333-4333-8333-333333333333' },
      { usb_config: { blocked_classes: ['audio', 'mass_storage'], unknown_device_action: 'alert' } },
    ]) assert.notEqual(policyContentHash({ ...base, ...change }), h, JSON.stringify(change));
  });

  test('effective-set hash: order-independent, empty set fixed, follows content not timestamps', () => {
    const a = { id: 'a', type: 'block_usb_devices', content_hash: 'a'.repeat(64), updated_at: '1' };
    const b = { id: 'b', type: 'monitor_clipboard', content_hash: 'b'.repeat(64), updated_at: '1' };
    assert.equal(computeEffectiveSetHash([a, b]), computeEffectiveSetHash([b, a]));
    assert.equal(computeEffectiveSetHash([]), computeEffectiveSetHash([]));
    assert.notEqual(computeEffectiveSetHash([]), computeEffectiveSetHash([a]));
    assert.equal(computeEffectiveSetHash([{ ...a, updated_at: '2' }, b]), computeEffectiveSetHash([a, b]));
    assert.notEqual(computeEffectiveSetHash([{ ...a, content_hash: 'c'.repeat(64) }, b]), computeEffectiveSetHash([a, b]));
    assert.equal(RESOLVED_HASH_VERSION, 2);
  });
});

describe('API: versions, compare, rollback, agent download', () => {
  let server; let base; let restore; let ep;
  const users = {};
  const token = (sub, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-secret');
  const call = async (method, path, who = 'admin', body, aal) => {
    const r = await fetch(`${base}${path}`, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(who === 'agent' ? { authorization: 'Bearer agent-test-token' } : who ? { authorization: `Bearer ${token(users[who], aal)}` } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    return { status: r.status, body: r.status === 204 ? null : await r.json() };
  };

  before(async () => {
    for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) {
      users[role] = (await one('insert into auth.users (email) values ($1) returning id', [`${role}-api@example.test`])).id;
      await q('update public.profiles set role = $1 where id = $2', [role, users[role]]);
    }
    ep = await createEndpoint(db);
    const client = postgrestOverDb(db);
    const original = { auth: supabase.auth, from: supabase.from, rpc: supabase.rpc };
    supabase.from = client.from;
    supabase.rpc = client.rpc;
    supabase.auth = {
      getUser: async (t) => {
        const p = jwt.decode(t);
        return p?.sub ? { data: { user: { id: p.sub, email: `${p.sub}@example.test` } }, error: null } : { data: {}, error: { message: 'bad' } };
      },
    };
    // The agent routes authenticate the endpoint via endpoint_secrets: stub it for ep.
    const realFrom = supabase.from;
    supabase.from = (table) => {
      if (table === 'endpoint_secrets') {
        const c = { select: () => c, eq: () => c, maybeSingle: async () => ({ data: { endpoint_id: ep }, error: null }) };
        return c;
      }
      if (table === 'endpoints') {
        const c = { select: () => c, eq: () => c, update: () => c, maybeSingle: async () => ({ data: { id: ep, group_id: null }, error: null }) };
        return c;
      }
      return realFrom(table);
    };
    restore = () => Object.assign(supabase, original);
    const app = express();
    app.use(express.json());
    // Production order (src/index.js): the policies router applies requireAuth
    // to everything under /api, so the agent router must come first.
    app.use('/api/agents', require('../src/routes/agents').router);
    app.use('/api', require('../src/routes/policies'));
    await new Promise((r) => { server = app.listen(0, '127.0.0.1', r); });
    base = `http://127.0.0.1:${server.address().port}/api`;
  });
  after(() => {
    restore();
    server.close();
  });

  test('create → v1, update → v2, no-op save → still v2; history, version and compare are readable', async () => {
    const created = await call('POST', '/policies', 'admin', { name: 'API USB', type: 'monitor_usb_devices', enabled: true, target_type: 'all', change_note: 'initial' });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const id = created.body.id;
    assert.equal(created.body.version, 1);
    const upd = await call('PATCH', `/policies/${id}`, 'admin', { type: 'block_usb_devices', usb_config: { blocked_classes: ['mass_storage'] }, change_note: 'block storage' });
    assert.equal(upd.status, 200, JSON.stringify(upd.body));
    assert.equal(upd.body.version, 2);
    const noop = await call('PATCH', `/policies/${id}`, 'admin', { enabled: true });
    assert.equal(noop.body.version, 2);
    assert.equal(noop.body.content_hash, upd.body.content_hash);

    const list = await call('GET', `/policies/${id}/versions`, 'read_only');
    assert.equal(list.status, 200);
    assert.equal(list.body.current_version, 2);
    assert.deepEqual(list.body.versions.map((v) => [v.version, v.operation, v.change_note]), [[2, 'update', 'block storage'], [1, 'create', 'initial']]);
    assert.equal(list.body.versions[0].author_id, users.admin);
    assert.equal(list.body.versions[0].author_email, null, 'read_only does not see author e-mails');
    const asAuditor = await call('GET', `/policies/${id}/versions`, 'auditor');
    assert.equal(asAuditor.body.versions[0].author_email, 'admin-api@example.test');

    const v1 = await call('GET', `/policies/${id}/versions/1`, 'auditor');
    assert.equal(v1.body.snapshot.type, 'monitor_usb_devices');
    const cmp = await call('GET', `/policies/${id}/versions/compare?from=1&to=2`, 'auditor');
    assert.equal(cmp.body.behaviour_changed, true);
    assert.deepEqual(cmp.body.changes.map((c) => c.field), ['type', 'usb_config']);
    assert.equal((await call('GET', `/policies/${id}/versions/9`, 'auditor')).status, 404);
    assert.equal((await call('GET', `/policies/${id}/versions/abc`, 'auditor')).status, 400);
  });

  test('rollback: roles, MFA, validation, new version, audit, and the agent sees it', async () => {
    // Device-targeted so it wins its slot on this endpoint whatever other tests left behind.
    const id = (await call('POST', '/policies', 'admin', { name: 'RB', type: 'monitor_usb_devices', enabled: true, target_type: 'device', target_id: ep })).body.id;
    await call('PATCH', `/policies/${id}`, 'admin', { type: 'block_usb_devices', usb_config: { blocked_classes: ['mass_storage'] } });

    const agentBefore = await call('GET', '/agents/policy', 'agent');
    assert.equal(agentBefore.status, 200);
    assert.equal(agentBefore.body.hash_version, 2);
    const item = agentBefore.body.policies.find((p) => p.id === id);
    assert.ok(item, 'the device-targeted policy is effective on this endpoint');
    assert.equal(item.version, 2);
    assert.match(item.content_hash, /^[0-9a-f]{64}$/);

    assert.equal((await call('POST', `/policies/${id}/rollback`, 'read_only', { version: 1 })).status, 403);
    assert.equal((await call('POST', `/policies/${id}/rollback`, 'auditor', { version: 1 })).status, 403);
    assert.equal((await call('POST', `/policies/${id}/rollback`, 'admin', { version: 1 }, 'aal1')).status, 403, 'MFA required');
    assert.equal((await call('POST', `/policies/${id}/rollback`, 'admin', { version: 0 })).status, 400);
    assert.equal((await call('POST', `/policies/${id}/rollback`, 'admin', { version: 42 })).status, 404);
    assert.equal((await call('POST', `/policies/${id}/rollback`, 'admin', { version: 2 })).status, 409, 'current version');

    const rb = await call('POST', `/policies/${id}/rollback`, 'super_admin', { version: 1, change_note: 'too strict' });
    assert.equal(rb.status, 200, JSON.stringify(rb.body));
    assert.equal(rb.body.version, 3);
    assert.equal(rb.body.restored_from_version, 1);
    const hist = (await call('GET', `/policies/${id}/versions`, 'admin')).body.versions;
    assert.deepEqual(hist.map((v) => [v.version, v.operation, v.restored_from_version]), [[3, 'rollback', 1], [2, 'update', null], [1, 'create', null]]);
    assert.equal(hist[0].change_note, 'too strict');
    assert.equal(hist[0].author_id, users.super_admin);
    assert.equal(hist[0].content_hash, hist[2].content_hash);

    const audit = await one("select action, target_id, actor_id, new_value from public.audit_logs where new_value->>'operation' = 'rollback' order by created_at desc limit 1");
    assert.equal(audit.action, 'policy.update');
    assert.equal(audit.target_id, id);
    assert.equal(audit.actor_id, users.super_admin);
    assert.equal(audit.new_value.restored_from_version, 1);

    const agentAfter = await call('GET', '/agents/policy', 'agent');
    assert.notEqual(agentAfter.body.resolved_hash, agentBefore.body.resolved_hash);
    const after = agentAfter.body.policies.find((p) => p.id === id);
    assert.equal(after.version, 3);
    assert.equal(after.type, 'monitor_usb_devices');
  });

  test('a timestamp-only save does not change what the agent must re-apply', async () => {
    const before = (await call('GET', '/agents/policy', 'agent')).body.resolved_hash;
    const anyId = (await q("select id from public.policies where name = 'RB'"))[0].id;
    await call('PATCH', `/policies/${anyId}`, 'admin', { enabled: true });
    assert.equal((await call('GET', '/agents/policy', 'agent')).body.resolved_hash, before);
  });

  test('a version that fails today\'s validation is not restored (422) and nothing changes', async () => {
    const g = await one("insert into public.endpoint_groups (name) values ('gone') returning id");
    const id = (await call('POST', '/policies', 'admin', { name: 'G', type: 'monitor_usb_devices', enabled: true, target_type: 'group', target_id: g.id })).body.id;
    await call('PATCH', `/policies/${id}`, 'admin', { target_type: 'all', target_id: null });
    await q('delete from public.endpoint_groups where id = $1', [g.id]);
    const r = await call('POST', `/policies/${id}/rollback`, 'admin', { version: 1 });
    assert.equal(r.status, 422, JSON.stringify(r.body));
    assert.equal((await call('GET', `/policies/${id}/versions`, 'admin')).body.current_version, 2);
  });

  test('deleted policy: history stays readable, rollback is refused', async () => {
    const id = (await call('POST', '/policies', 'admin', { name: 'Del', type: 'monitor_usb_devices', enabled: false, target_type: 'all' })).body.id;
    assert.equal((await call('DELETE', `/policies/${id}`, 'admin')).status, 204);
    const list = await call('GET', `/policies/${id}/versions`, 'auditor');
    assert.equal(list.status, 200);
    assert.equal(list.body.deleted, true);
    assert.deepEqual(list.body.versions.map((v) => [v.version, v.operation]), [[2, 'delete'], [1, 'create']]);
    assert.equal(list.body.versions[0].author_id, users.admin);
    assert.equal((await call('POST', `/policies/${id}/rollback`, 'admin', { version: 1 })).status, 404);
  });

  test('effective-set hash on the wire equals the resolver over the database rows', async () => {
    const agent = await call('GET', '/agents/policy', 'agent');
    const rows = await q('select * from public.policies');
    const winners = resolveEffectivePolicies(rows, { id: ep, group_id: null });
    assert.equal(agent.body.resolved_hash, computeEffectiveSetHash(winners));
  });
});
