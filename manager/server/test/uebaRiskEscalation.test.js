'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const esc = require('../src/lib/ueba/risk/escalationService');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const NOW = new Date('2026-01-10T10:00:00Z');

test('escalation lifecycle: open once, acknowledge, lower, recover, reopen', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    const client = supabaseOverDb(db);
    const add = (id, score) => db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id) values ('usb',$1,$2,$3,'scored',$4,'high',2,'h','i','[]','[]','alice')`,
    [id, endpoint, NOW.toISOString(), score]);
    const kinds = async () => (await db.query(`select e.event_type from public.risk_entity_escalation_events e
      join public.risk_entity_escalations x on x.id = e.escalation_id where x.entity_kind = 'user' order by e.id`)).rows.map((r) => r.event_type);

    await add('e1', 78);
    const first = await esc.evaluateEscalations(client, NOW);
    assert.strictEqual(first.opened, 2); // the user and the device
    const again = await esc.evaluateEscalations(client, NOW);
    assert.deepStrictEqual([again.opened, again.unchanged], [0, 2]); // no repeat
    const { rows: [open] } = await db.query("select id, level from public.risk_entity_escalations where entity_kind = 'user'");
    assert.strictEqual(open.level, 'critical');

    assert.deepStrictEqual(await esc.actOnEscalation(client, open.id, 'acknowledge', null, 'looking', NOW), { ok: true });
    await assert.rejects(esc.actOnEscalation(client, open.id, 'acknowledge', null, null, NOW), /cannot acknowledge/);
    assert.strictEqual(await esc.actOnEscalation(client, '00000000-0000-4000-8000-000000000000', 'resolve', null, null, NOW), null);

    await db.query('delete from public.event_risk_scores');
    await add('e2', 55); // high, not critical
    assert.strictEqual((await esc.evaluateEscalations(client, NOW)).lowered, 2);
    await db.query('delete from public.event_risk_scores');
    assert.strictEqual((await esc.evaluateEscalations(client, NOW)).recovered, 2);
    assert.deepStrictEqual(await kinds(), ['opened', 'acknowledged', 'lowered', 'recovered']);
    assert.strictEqual((await esc.listEscalations(client, { status: 'unresolved' })).items.length, 0);

    await add('e3', 60);
    assert.strictEqual((await esc.evaluateEscalations(client, NOW)).opened, 2); // a new escalation, not the old one
    assert.strictEqual((await db.query('select count(*)::int as n from public.risk_entity_escalations')).rows[0].n, 4);
    await assert.rejects(esc.listEscalations(client, { status: 'bogus' }), /invalid status/);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});

test('a manually resolved escalation does not reopen at the same level, but does after the quiet period', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    const client = supabaseOverDb(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id) values ('usb','e1',$1,$2,'scored',78,'high',2,'h','i','[]','[]','alice')`,
    [endpoint, NOW.toISOString()]);
    assert.strictEqual((await esc.evaluateEscalations(client, NOW)).opened, 2);
    for (const { id } of (await db.query('select id from public.risk_entity_escalations')).rows) {
      await esc.actOnEscalation(client, id, 'resolve', null, 'reviewed', NOW);
    }
    const later = new Date(NOW.getTime() + 3600 * 1000);
    const quiet = await esc.evaluateEscalations(client, later);
    assert.deepStrictEqual([quiet.opened, quiet.suppressed], [0, 2]);
    const after = new Date(NOW.getTime() + 25 * 3600 * 1000); // quiet period over; the score is still high
    assert.strictEqual((await esc.evaluateEscalations(client, after)).opened, 2);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
