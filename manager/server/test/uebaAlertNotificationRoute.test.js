// Phase 3: POST /api/notification-rules accepts 'ueba_behavioral_alert' (so
// admins can route the non-identifying UEBA bridge rows to email/webhook),
// keeps accepting every previous alert type, keeps rejecting the rest, and
// keeps its admin + MFA guard. Auth and the database are stubbed on the
// shared supabase client (pattern of the other route tests); dummy
// credentials only.
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { supabase } = require('../src/lib/supabaseClient');
const notificationSettings = require('../src/routes/notificationSettings');

const CHANNEL = '00000000-0000-4000-8000-00000000c0de';
const USER = '00000000-0000-4000-8000-00000000a0a0';
let role = 'admin';
let inserted = [];
let original;
let app;

function token(aal) {
  return jwt.sign({ sub: USER, aal }, 'test-only-secret');
}

before(() => {
  original = { from: supabase.from, getUser: supabase.auth.getUser };
  supabase.auth.getUser = async () => ({ data: { user: { id: USER, email: 'admin@example.test' } }, error: null });
  supabase.from = (table) => {
    if (table === 'profiles') {
      return { select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: { role }, error: null }) }) }) };
    }
    if (table === 'notification_channels') {
      return { select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: { id: CHANNEL }, error: null }) }) }) };
    }
    if (table === 'notification_rules') {
      return {
        insert: (row) => ({
          select: () => ({
            single: async () => {
              inserted.push(row);
              return { data: { id: 'rule', ...row }, error: null };
            },
          }),
        }),
      };
    }
    throw new Error(`unexpected table ${table}`);
  };
  app = express();
  app.use(express.json());
  app.use('/api', notificationSettings);
});
after(() => {
  supabase.from = original.from;
  supabase.auth.getUser = original.getUser;
});

async function post(alertType, aal = 'aal2') {
  const server = app.listen(0);
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/api/notification-rules`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token(aal)}` },
      body: JSON.stringify({ alert_type: alertType, channel_id: CHANNEL }),
    });
    return { status: res.status, body: await res.json() };
  } finally {
    server.close();
  }
}

describe('POST /api/notification-rules alert types', () => {
  test('every previously accepted type and ueba_behavioral_alert are accepted', async () => {
    role = 'admin';
    inserted = [];
    for (const type of ['incident_created', 'agent_offline', 'policy_changed', 'ueba_behavioral_alert']) {
      // eslint-disable-next-line no-await-in-loop
      const r = await post(type);
      assert.equal(r.status, 201, type);
    }
    assert.deepEqual(inserted.map((r) => r.alert_type), ['incident_created', 'agent_offline', 'policy_changed', 'ueba_behavioral_alert']);
  });

  test('other types stay rejected (incl. the two the table has never accepted, R12)', async () => {
    inserted = [];
    for (const type of ['tamper_attempt', 'uninstall_token_generated', 'ueba_alert', '']) {
      // eslint-disable-next-line no-await-in-loop
      const r = await post(type);
      assert.equal(r.status, 400, type);
    }
    assert.equal(inserted.length, 0);
  });

  test('the guard is unchanged: admin needs MFA; auditor and read_only are refused', async () => {
    inserted = [];
    role = 'admin';
    assert.equal((await post('ueba_behavioral_alert', 'aal1')).status, 403);
    for (const r of ['auditor', 'read_only']) {
      role = r;
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await post('ueba_behavioral_alert')).status, 403, r);
    }
    role = 'super_admin';
    assert.equal((await post('ueba_behavioral_alert')).status, 201);
    assert.equal(inserted.length, 1);
  });
});
