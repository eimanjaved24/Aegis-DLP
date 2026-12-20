'use strict';
// Synthetic data. A flood of newer informational events must not hide an older serious one.
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { getDeviceRisk } = require('../src/lib/ueba/risk/deviceService');
const { getRanking } = require('../src/lib/ueba/risk/rankingService');
const { getCompositeRisk } = require('../src/lib/ueba/risk/compositeService');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const NOW = new Date('2026-01-10T12:00:00Z');

test('1500 newer low events do not crowd out one older high event', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level, formula_version,
      config_hash, input_hash, factors, missing, user_id) values ('usb','serious',$1,$2,'scored',78,'critical',2,'h','i','[]','[]','alice')`,
    [endpoint, new Date(NOW.getTime() - 3600000).toISOString()]);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level, formula_version,
      config_hash, input_hash, factors, missing, user_id)
      select 'file', 'noise' || n, $1, $2::timestamptz - (n || ' seconds')::interval, 'scored', 4, 'low', 2, 'h', 'i', '[]', '[]', 'alice'
      from generate_series(1, 1500) n`, [endpoint, NOW.toISOString()]);
    const client = supabaseOverDb(db);

    const device = await getDeviceRisk(client, endpoint, NOW);
    assert.deepStrictEqual([device.score, device.truncated, device.events_read], [77, false, 1]);
    const ranking = await getRanking(client, { kind: 'devices' }, NOW);
    assert.deepStrictEqual(ranking.items.map((i) => i.score), [77]);
    const user = await getCompositeRisk(client, 'alice', NOW);
    assert.strictEqual(user.score, 77);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
