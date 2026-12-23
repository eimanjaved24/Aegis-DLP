'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const assert = require('node:assert');
const { getSessionRisk } = require('../src/lib/ueba/risk/sessionService');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const SESSION = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';
const NOW = new Date('2026-01-10T12:00:00Z');

test('session risk uses only that session, once per activity', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    const session = (key, winId, user, state, end, conf = 'confirmed') => db.query(`insert into public.user_sessions
      (endpoint_id, session_key, windows_session_id, user_name, session_kind, started_at, first_seen_at, start_confidence,
       end_status, ended_at, state, state_at, last_event_at)
      values ($1,$2,$3,$4,'console','2026-01-10T08:00:00Z','2026-01-10T08:00:00Z',$7,$5,$6,$8,'2026-01-10T08:00:00Z','2026-01-10T11:00:00Z')`,
      [endpoint, key, winId, user, end, end === 'ended' ? '2026-01-10T11:30:00Z' : null, conf, state]);
    await session(SESSION, 1, 'lab\\alice', 'locked', 'open');
    await session(OTHER, 2, null, 'active', 'open', 'inferred');
    const score = (id, source, n, sessionId, at, score, group) => db.query(`insert into public.event_risk_scores
      (source, source_event_id, endpoint_id, occurred_at, status, score, level, formula_version, config_hash, input_hash,
       factors, missing, windows_session_id, group_key)
      values ($1,$2,$3,$4,'scored',$5,'medium',2,$6,'i','[]','[]',$7,$8)`, [source, id, endpoint, at, score, `h${n}`, sessionId, group]);
    await score('a', 'usb', 1, 1, '2026-01-10T09:00:00Z', 60, 'conn1');
    await score('a', 'usb', 2, 1, '2026-01-10T09:00:00Z', 60, 'conn1'); // same event, new config hash
    await score('b', 'usb', 1, 1, '2026-01-10T09:05:00Z', 55, 'conn1'); // same connection
    await score('c', 'browser_upload', 1, 2, '2026-01-10T10:00:00Z', 70, null); // another session
    await score('d', 'file', 1, 1, '2026-01-09T10:00:00Z', 70, null); // before this session
    const client = supabaseOverDb(db);

    const one = await getSessionRisk(client, endpoint, SESSION, NOW);
    assert.deepStrictEqual([one.status, one.score, one.events_read, one.user_attributed, one.state], ['scored', 60, 3, true, 'locked']);
    const two = await getSessionRisk(client, endpoint, OTHER, NOW);
    assert.deepStrictEqual([two.score, two.user_attributed, two.history_complete], [70, false, false]);
    assert.strictEqual(await getSessionRisk(client, endpoint, '33333333-3333-4333-8333-333333333333', NOW), null);
    await db.query("delete from public.event_risk_scores where source = 'usb'");
    assert.deepStrictEqual([(await getSessionRisk(client, endpoint, SESSION, NOW)).status], ['insufficient_data']);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
