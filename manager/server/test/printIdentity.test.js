'use strict';
// Completing the spooler's bare user name. SYNTHETIC events; the route runs against
// the migrated schema (PGlite), not a real printer.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const express = require('express');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { supabase } = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { completePrintUsers, fullName } = require('../src/lib/printIdentity');
const { resetSettingsCache } = require('../src/lib/ueba/risk/riskSettings');
const { getRanking } = require('../src/lib/ueba/risk/rankingService');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');

test('a name is completed only from exactly one matching account', () => {
  for (const [reported, known, expected] of [
    ['Affaf', ['PC1\\Affaf'], 'PC1\\Affaf'],
    ['affaf ', ['PC1\\Affaf', 'pc1\\affaf'], 'pc1\\affaf'], // one account, written twice
    ['alice', ['PC1\\alice', 'CORP\\alice'], null], // two different accounts
    ['alice', ['PC1\\bob', 'alice', null, 'CORP\\alice2', '\\alice', 'a\\b\\alice'], null],
    ['MALAIKA', ['MALAIKA\\malai'], null], // the computer name is not the account
  ]) assert.equal(fullName(reported, known), expected, `${reported} ${known}`);
});

const local = { session_attribution: 'matched_single_session' };
const row = (o = {}) => ({ user_name: 'alice', user_context: local, ...o });
function client({ device = 'CORP\\alice', sessions = [], error = null } = {}) {
  let reads = 0;
  return { reads: () => reads, from: (t) => { reads += 1;
    const b = { select: () => b, eq: () => b, gte: () => b, order: () => b,
      limit: async () => ({ data: t === 'endpoints' ? [{ logged_in_user: device }] : sessions.map((user_name) => ({ user_name })), error }) };
    return b; } };
}

test('remote jobs, old agents, full names and missing names stay as reported', async () => {
  const rows = [row({ user_context: { session_attribution: 'remote_submission' } }), row({ user_context: undefined }),
    row({ user_name: 'OTHER\\alice' }), row({ user_name: 'alice@corp.test' }), row({ user_name: null })];
  const c = client();
  assert.deepEqual(await completePrintUsers(c, 'e', rows), rows);
  assert.equal(c.reads(), 0);
  assert.deepEqual((await completePrintUsers(client(), 'e', [...rows, row()])).map((r) => r.user_name),
    ['alice', 'alice', 'OTHER\\alice', 'alice@corp.test', null, 'CORP\\alice']);
});

test('someone else signed in now: the session list still finds the owner, and nobody is guessed', async () => {
  assert.equal((await completePrintUsers(client({ device: 'CORP\\bob', sessions: ['CORP\\alice'] }), 'e', [row()]))[0].user_name, 'CORP\\alice');
  assert.equal((await completePrintUsers(client({ device: 'CORP\\bob' }), 'e', [row()]))[0].user_name, 'alice');
});

test('a failed read does not stop ingestion', async (t) => {
  const log = t.mock.method(console, 'error', () => {});
  assert.equal((await completePrintUsers(client({ error: { message: 'timeout' } }), 'e', [row()]))[0].user_name, 'alice');
  assert.match(log.mock.calls[0].arguments.join(' '), /timeout/);
});

test('a print sent to the agent route counts in the same user as other activity', async () => {
  const { db } = await createMigratedDb();
  let restore = () => {};
  const real = supabaseOverDb(db);
  resetSettingsCache();
  try {
    const ep = await createEndpoint(db);
    await db.query("update public.endpoints set logged_in_user = 'DESKTOP-1\\Affaf' where id = $1", [ep]);
    const now = new Date().toISOString();
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level, formula_version, config_hash,
      input_hash, factors, missing, user_id) values ('clipboard', 'c1', $1, $2, 'scored', 60, 'high', 2, 'h', 'i', '[]', '[]', 'desktop-1\\affaf')`, [ep, now]);
    restore = routeFileEventsToDb(supabase, db, () => ep, ['print_events', 'event_risk_scores']);
    const routed = supabase.from;
    supabase.from = (t) => {
      if (['user_sessions', 'risk_settings_versions'].includes(t)) return real.from(t);
      if (t !== 'endpoints') return routed(t);
      const auth = routed(t);
      return { ...auth, select: (cols) => (cols === 'logged_in_user' ? real.from(t).select(cols) : auth.select(cols)) };
    };
    const event = {
      outcome: 'blocked', document_name: '*4532 0151 1283 0366 - Notepad', printer_name: 'P', user_name: 'Affaf', page_count: 1, occurred_at: now, event_id: crypto.randomUUID(),
      job_key: 'p|1|1', job_id: 1, lifecycle: 'gone', decision: 'block', decision_reason: 'sensitive_content', matched_rule: null, would_block: false,
      policy_source: 'block_sensitive_printing', policy_hash: 'h', policy_id: null, enforcement_result: 'succeeded', enforcement_detail: null,
      possible_leakage: false, hold_result: 'deleted', destination_type: 'local_physical', destination_confidence: 'high', destination_evidence: null,
      printer_meta: { printer_id: 'p', is_network: false, is_shared: false, is_local: true, starts_after_last_page: false, metadata_status: 'complete' },
      document_meta: { source_path_status: 'not_provided_by_spooler', title_available: true },
      user_context: { user_name: 'Affaf', submitting_machine: 'DESKTOP-1', session_id: 5, session_attribution: 'matched_single_session', application_attribution: 'unavailable' },
      inspection_status: 'inspected', inspection_detail: null,
      findings: [{ detector: 'card_number', category: 'financial', confidence: 0.95, masked_value: '**** 0366', count: 1, reason: 'card' }],
      verdict: 'sensitive', confidence: 0.95, risk_score: 54, risk_band: 'high', risk_reasons: [{ code: 'content:card_number', points: 54, description: 'card' }],
      submitted_at: now, observed_at: now };
    const app = express().use(express.json()).use('/api/agents', agents.router);
    const server = app.listen(0);
    try {
      const res = await fetch(`http://127.0.0.1:${server.address().port}/api/agents/print-events`, { method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer t' }, body: JSON.stringify({ events: [event] }) });
      assert.equal(res.status, 200, await res.text());
    } finally { server.close(); }
    const stored = (await db.query('select user_name, user_context, document_name from public.print_events')).rows[0];
    assert.equal(stored.document_name, '*'.concat('**** 0366 - Notepad'));
    assert.doesNotMatch(JSON.stringify((await db.query('select summary from public.incidents')).rows), /4532/);
    assert.deepEqual([stored.user_name, stored.user_context.user_name], ['DESKTOP-1\\Affaf', 'Affaf']);
    const { items } = await getRanking(real, { kind: 'users' });
    assert.deepEqual(items.map((i) => [i.id, [...i.sources].sort()]), [['desktop-1\\affaf', ['clipboard', 'print']]]);
  } finally {
    restore();
    resetSettingsCache();
    await db.close();
  }
});
