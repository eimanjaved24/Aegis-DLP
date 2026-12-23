'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { getRanking } = require('../src/lib/ueba/risk/rankingService');
const { explainRisk, getEventRisk } = require('../src/lib/ueba/risk/explain');
const { recordHistory, listHistory } = require('../src/lib/ueba/risk/history');
const { previewSettings } = require('../src/lib/ueba/risk/preview');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const NOW = new Date('2026-01-10T10:00:00Z');

async function setup() {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  const endpoint = await createEndpoint(db);
  await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
    formula_version, config_hash, input_hash, factors, missing, user_id, windows_session_id) values ('usb','e1',$1,$2,'scored',78,'critical',2,'h','i','[]','[]','alice',1)`,
  [endpoint, NOW.toISOString()]);
  // the test client has no rpc for the new function, so call it directly
  const base = supabaseOverDb(db);
  const rpc = async (name, a) => {
    if (name !== 'risk_history_record') return base.rpc(name, a);
    const r = await db.query('select public.risk_history_record($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9) as added',
      [a.p_kind, a.p_entity, a.p_score, a.p_level, a.p_formula, a.p_config_hash, a.p_settings, JSON.stringify(a.p_sources), a.p_now]);
    return { data: r.rows[0].added, error: null };
  };
  return { db, endpoint, client: { from: (n) => base.from(n), rpc } };
}

test('explanation, event details, history and preview', async () => {
  const { db, endpoint, client } = await setup();
  try {
    const x = await explainRisk(client, 'devices', endpoint, undefined, NOW);
    assert.strictEqual(x.events[0].source_event_id, 'e1');
    assert.strictEqual(x.current.score, 78);
    assert.match(x.narrative.headline, /^This device is at critical risk with a score of 78/);
    assert.ok(x.narrative.points.some((p) => p.startsWith('The strongest single event was USB activity')));
    assert.match((await getEventRisk(client, 'usb', 'e1')).narrative.headline, /USB activity event scored 78/);
    assert.strictEqual(x.previous_score, null); // nothing 24 hours earlier
    assert.strictEqual((await getEventRisk(client, 'usb', 'e1')).records.length, 1);
    assert.strictEqual(await getEventRisk(client, 'usb', 'nope'), null);
    await assert.rejects(() => getEventRisk(client, 'bad', 'e1'), /unknown source/);

    assert.strictEqual((await recordHistory(client, NOW)).history_recorded, 2); // user and device
    assert.strictEqual((await recordHistory(client, NOW)).history_recorded, 0); // unchanged
    assert.strictEqual((await listHistory(client, 'device', endpoint)).items.length, 1);

    const preview = await previewSettings(client, { device: { medium: 25, high: 50, critical: 90 } }, NOW);
    assert.deepStrictEqual(preview.changes.map((c) => [c.kind, c.to.level]), [['devices', 'high']]);
    await assert.rejects(() => previewSettings(client, { device: { high: 1 } }, NOW), settingsLib.SettingsError);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});

test('ranking filters and session ranking', async () => {
  const { db, endpoint, client } = await setup();
  try {
    const ids = async (q) => (await getRanking(client, q, NOW)).items.map((i) => i.id);
    assert.deepStrictEqual(await ids({ kind: 'users', level: 'critical', user_id: 'ALI' }), ['alice']);
    assert.deepStrictEqual(await ids({ kind: 'users', level: 'low' }), []);
    assert.deepStrictEqual(await ids({ kind: 'devices', endpoint_id: endpoint }), [endpoint]);
    assert.deepStrictEqual(await ids({ kind: 'users', trend: 'down' }), []);
    assert.deepStrictEqual(await ids({ kind: 'sessions' }), []); // no session rows
    await assert.rejects(() => getRanking(client, { level: 'x' }, NOW), /level must be/);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});

test('a session is ranked from its own events', async () => {
  const { db, endpoint, client } = await setup();
  try {
    const key = '11111111-1111-4111-8111-111111111111';
    await db.query(`insert into public.user_sessions (endpoint_id, session_key, windows_session_id, user_name, session_kind, started_at,
      first_seen_at, start_confidence, end_status, state, state_at, last_event_at)
      values ($1,$2,1,'alice','console','2026-01-10T08:00:00Z','2026-01-10T08:00:00Z','confirmed','open','active','2026-01-10T08:00:00Z','2026-01-10T10:00:00Z')`, [endpoint, key]);
    const items = (await getRanking(client, { kind: 'sessions' }, NOW)).items;
    assert.deepStrictEqual(items.map((i) => [i.id, i.score]), [[`${endpoint}/${key}`, 78]]);
    const x = await explainRisk(client, 'sessions', endpoint, key, NOW);
    assert.strictEqual(x.events.length, 1);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
