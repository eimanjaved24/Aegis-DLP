// Every request is checked live (middleware/auth.js): a revoked session or a
// changed role applies to the very next request, read or write. The session and
// role checks run together, which must never let an unverified token's role count.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const { requireAuth, requireRole } = require('../src/middleware/auth');

const ADMIN = '11111111-1111-4111-8111-111111111111';
const READER = '22222222-2222-4222-8222-222222222222';
const original = { getUser: supabase.auth.getUser, from: supabase.from };
let roles;
let answer; // what Supabase Auth says about the token
let log;

beforeEach(() => {
  roles = { [ADMIN]: 'admin', [READER]: 'read_only' };
  answer = (token) => ({ data: { user: { id: jwt.decode(token).sub, email: 'a@aegis.test' } }, error: null });
  log = [];
  supabase.auth.getUser = async (token) => {
    log.push('session asked');
    await new Promise((r) => setTimeout(r, 10));
    log.push('session answered');
    return answer(token);
  };
  supabase.from = () => {
    let id;
    const chain = {
      select: () => chain,
      eq: (_, value) => { id = value; return chain; },
      maybeSingle: async () => { log.push(`role asked ${id}`); return { data: roles[id] ? { role: roles[id] } : null, error: null }; },
    };
    return chain;
  };
});
after(() => {
  supabase.auth.getUser = original.getUser;
  supabase.from = original.from;
});

const token = (sub = ADMIN, aal = 'aal2') => jwt.sign({ sub, aal }, 'test-only', { expiresIn: '1h' });
// Status the guards answer with; 200 = let through.
async function call(method, bearer) {
  const req = { method, headers: { authorization: `Bearer ${bearer}` } };
  const res = { status(code) { this.code = code; return this; }, json() { return this; } };
  let passed = false;
  await requireAuth(req, res, () => { passed = true; });
  if (!passed) return res.code;
  passed = false;
  await requireRole(['admin'])(req, res, () => { passed = true; });
  return passed ? 200 : res.code;
}
const refused = { data: { user: null }, error: { name: 'AuthApiError', status: 403, message: 'session not found' } };

test('a revoked session is refused on the very next read and write', async () => {
  const t = token();
  assert.equal(await call('GET', t), 200);
  answer = () => refused;
  assert.equal(await call('GET', t), 401);
  assert.equal(await call('PATCH', t), 401);
});

test('a changed role applies to the very next read', async () => {
  const t = token();
  assert.equal(await call('GET', t), 200);
  roles[ADMIN] = 'read_only';
  assert.equal(await call('GET', t), 403);
});

test('the role is asked once, without waiting for the session answer', async () => {
  assert.equal(await call('GET', token()), 200);
  assert.deepEqual([...log].sort(), [`role asked ${ADMIN}`, 'session answered', 'session asked']);
  assert.ok(log.indexOf(`role asked ${ADMIN}`) < log.indexOf('session answered'));
});

test('a forged token naming an admin gets nothing', async () => {
  answer = () => refused;
  assert.equal(await call('GET', token(ADMIN)), 401);
});

test('the role of the verified user counts, not of the user the token names', async () => {
  answer = () => ({ data: { user: { id: READER, email: 'r@aegis.test' } }, error: null });
  assert.equal(await call('GET', token(ADMIN)), 403);
});

test('the MFA rule still applies', async () => {
  assert.equal(await call('GET', token(ADMIN, 'aal1')), 403);
});

test('a check that could not be made is refused as 503, not as a bad session', async () => {
  for (const error of [{ name: 'AuthRetryableFetchError', status: 0, message: 'fetch failed' }, { name: 'AuthApiError', status: 429, message: 'rate' }]) {
    answer = () => ({ data: { user: null }, error });
    assert.equal(await call('GET', token()), 503);
  }
});
