'use strict';
// SYNTHETIC end-to-end scenario on PGlite with the repository migrations. It is not a
// Windows or Supabase validation. The behaviour score is injected (the UEBA pipeline
// that produces it is covered by its own tests); everything else runs for real.
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { recordRisk } = require('../src/lib/ueba/risk/eventRiskStore');
const { getSessionRisk } = require('../src/lib/ueba/risk/sessionService');
const { getDeviceRisk } = require('../src/lib/ueba/risk/deviceService');
const { computeCompositeRisk, resolveCompositeConfig } = require('../src/lib/ueba/risk/compositeRisk');
const esc = require('../src/lib/ueba/risk/escalationService');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const NOW = new Date('2026-01-10T12:00:00Z');
const SESSION = '44444444-4444-4444-8444-444444444444';

test('behaviour anomaly + sensitive file + USB + upload + network: scored once, aggregated, escalated', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    const base = supabaseOverDb(db);
    const client = { rpc: (...a) => base.rpc(...a), from: (t) => (t !== 'event_risk_scores' ? base.from(t) : {
      upsert: async (rows) => {
        for (const r of rows) {
          const cols = Object.keys(r);
          await db.query(`insert into public.event_risk_scores (${cols}) values (${cols.map((_, i) => `$${i + 1}`)}) on conflict do nothing`, cols.map((c) => r[c]));
        }
        return { error: null };
      },
      select: (...a) => base.from(t).select(...a),
    }) };
    await db.query(`insert into public.user_sessions (endpoint_id, session_key, windows_session_id, user_name, session_kind, started_at, first_seen_at,
      start_confidence, end_status, state, state_at, last_event_at) values ($1,$2,1,'lab\\alice','console','2026-01-10T08:00:00Z','2026-01-10T08:00:00Z',
      'confirmed','open','active','2026-01-10T08:00:00Z','2026-01-10T11:50:00Z')`, [endpoint, SESSION]);
    const at = '2026-01-10T11:50:00Z';

    const file = { endpoint_id: endpoint, occurred_at: at, event_type: 'create', location_type: 'usb', file_path: 'C:\\synthetic\\plan.docx',
      file_name: 'plan.docx', user_name: 'LAB\\Alice', windows_session_id: 1 };
    await recordRisk(client, 'file', [file]);
    await recordRisk(client, 'file', [file]); // redelivery of the same event
    await recordRisk(client, 'usb', [{ event_id: 'u1', endpoint_id: endpoint, occurred_at: at, decision: 'block', would_block: false,
      enforcement_status: 'disabled_confirmed', connection_id: 'c1', attributed_session_id: 1 }]);
    await recordRisk(client, 'browser_upload', [{ event_id: 'b1', endpoint_id: endpoint, occurred_at: at, confidence: 'high', windows_session_id: 1 }]);
    await recordRisk(client, 'network', [{ event_id: 'n1', endpoint_id: endpoint, observed_at: at, risk_score: 60, baseline: false }]);

    // each activity has one score, the redelivered file event did not add one
    assert.strictEqual((await db.query('select count(*)::int as n from public.event_risk_scores')).rows[0].n, 4);

    const session = await getSessionRisk(client, endpoint, SESSION, NOW);
    assert.deepStrictEqual(session.sources.map((s) => s.source).sort(), ['browser_upload', 'file', 'usb']); // network has no session
    assert.strictEqual(session.events_read, 3);
    assert.ok(session.score >= 48 && session.score <= 100, `session ${session.score}`);

    const device = await getDeviceRisk(client, endpoint, NOW);
    assert.strictEqual(device.sources.reduce((n, s) => n + s.activities, 0), 4); // 4 activities, none twice
    assert.ok(device.sources.some((s) => s.source === 'network'));
    assert.ok(device.score >= session.score);
    assert.ok(['high', 'critical'].includes(device.level), `device level ${device.level}`);

    // the user: behaviour score stays visible and the composite counts only alice's own event
    const aliceRows = (await db.query("select source, source_event_id, score, occurred_at from public.event_risk_scores where user_id = 'lab\\alice'")).rows;
    assert.strictEqual(aliceRows.length, 1);
    const events = aliceRows.map((r) => ({ key: `${r.source}:${r.source_event_id}`, score: r.score, source: r.source, occurredAt: new Date(r.occurred_at).toISOString() }));
    const behaviour = { status: 'scored', score: 55 };
    const composite = computeCompositeRisk({ behaviour, events }, resolveCompositeConfig(), { asOf: NOW.toISOString() });
    const behaviourOnly = computeCompositeRisk({ behaviour }, resolveCompositeConfig(), { asOf: NOW.toISOString() });
    assert.strictEqual(composite.behaviour_score, 55);
    assert.strictEqual(behaviourOnly.score, 55);
    assert.ok(composite.score > 55 && composite.score < 55 + 28, `composite ${composite.score}`); // damped, not added

    // the device crosses the high threshold: one escalation, not repeated
    const first = await esc.evaluateEscalations(client, NOW);
    assert.strictEqual(first.opened, 1);
    const second = await esc.evaluateEscalations(client, NOW);
    assert.deepStrictEqual([second.opened, second.unchanged], [0, 1]);
    const { rows } = await db.query("select entity_kind, level from public.risk_entity_escalations");
    assert.deepStrictEqual(rows.map((r) => r.entity_kind), ['device']);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
