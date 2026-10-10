// Role guards stay on their own routes. The console routers are all mounted
// at /api (src/index.js), so a pathless router.use(requireRole(...)) in one
// of them used to gate every later /api route by that role: read_only users
// got 403 on print/file activity, alerts, incidents..., and admins got 403
// on everything mounted after the super_admin-only users router.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');

// Token payload -> role/aal; the stubbed client answers every other query
// with an empty result.
const roleOf = new Map();
const original = { getUser: supabase.auth.getUser, from: supabase.from };
function emptyQuery(table, userId) {
  const result = table === 'profiles'
    ? { data: roleOf.has(userId) ? { role: roleOf.get(userId) } : null, error: null }
    : { data: [], error: null, count: 0 };
  const chain = new Proxy({}, {
    get(_, prop) {
      if (prop === 'then') return (resolve, reject) => Promise.resolve(result).then(resolve, reject);
      return () => chain;
    },
  });
  return chain;
}

let server;
let base;
let lastUser;
before(async () => {
  supabase.auth.getUser = async (token) => {
    const p = jwt.decode(token);
    lastUser = p.sub;
    return { data: { user: { id: p.sub, email: `${p.sub}@aegis.test` } }, error: null };
  };
  supabase.from = (table) => emptyQuery(table, lastUser);

  const app = express();
  app.use(express.json());
  // Same order as src/index.js.
  for (const mod of ['endpoints', 'enrollmentCodes', 'groups', 'auth', 'users', 'policies', 'fileEvents',
    'browserUploadEvents', 'printEvents', 'piiScanEvents', 'incidents', 'alerts']) {
    const exported = require(`../src/routes/${mod}`);
    app.use('/api', exported.router || exported);
  }
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => {
  supabase.auth.getUser = original.getUser;
  supabase.from = original.from;
  server?.close();
});

const tokenFor = (role, aal = role === 'admin' || role === 'super_admin' ? 'aal2' : 'aal1') => {
  const sub = `${role}-user`;
  roleOf.set(sub, role);
  return jwt.sign({ sub, aal }, 'test-only');
};
const call = async (method, url, role) => (await fetch(base + url, {
  method, headers: { authorization: `Bearer ${tokenFor(role)}`, 'content-type': 'application/json' }, body: method === 'GET' ? undefined : '{}',
})).status;

test('read_only and auditor can read activity, incidents and alerts', async () => {
  for (const role of ['read_only', 'auditor']) {
    for (const url of ['/api/print-events?page=1&pageSize=5', '/api/file-events?page=1&pageSize=5', '/api/alerts?limit=5']) {
      assert.notEqual(await call('GET', url, role), 403, `${role} GET ${url}`);
    }
  }
});

test('admin is not gated by the super_admin-only users router', async () => {
  assert.notEqual(await call('GET', '/api/print-events?page=1&pageSize=5', 'admin'), 403);
  assert.equal(await call('GET', '/api/users', 'admin'), 403);
  assert.notEqual(await call('GET', '/api/users', 'super_admin'), 403);
});

test('the scoped guards still protect their own routes', async () => {
  assert.equal(await call('POST', '/api/enrollment-codes', 'read_only'), 403);
  assert.equal(await call('POST', '/api/groups', 'read_only'), 403);
  assert.equal(await call('PATCH', '/api/users/00000000-0000-0000-0000-000000000000/role', 'admin'), 403);
  assert.equal(await call('POST', '/api/policies', 'read_only'), 403);
});
