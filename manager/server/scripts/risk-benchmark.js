'use strict';
// Dev tool: measures the risk engine on SYNTHETIC data using the in-process PostgreSQL
// from the test helpers. It is not a Supabase or Windows measurement. Run:
//   node scripts/risk-benchmark.js [events]
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { performance } = require('node:perf_hooks');
const { scoreEvent } = require('../src/lib/ueba/risk/eventRisk');
const { recordRisk } = require('../src/lib/ueba/risk/eventRiskStore');
const { getRanking } = require('../src/lib/ueba/risk/rankingService');
const { getDeviceRisk } = require('../src/lib/ueba/risk/deviceService');
const { evaluateEscalations } = require('../src/lib/ueba/risk/escalationService');
const { createMigratedDb, createEndpoint } = require('../test/helpers/migratedDb');
const { supabaseOverDb } = require('../test/helpers/uebaPersistenceDb');

const N = Number(process.argv[2]) || 5000;
const NOW = new Date('2026-01-10T12:00:00Z');
const time = async (label, fn, out) => { const t = performance.now(); const r = await fn(); out[label] = Math.round(performance.now() - t); return r; };

(async () => {
  const out = {};
  const sources = ['usb', 'browser_upload', 'file', 'print'];
  const t0 = performance.now();
  let acc = 0;
  for (let i = 0; i < 50000; i += 1) acc += scoreEvent({ id: String(i), source: sources[i % 4], severity: 'medium', confidence: 'high', sensitivity: 'internal' }).score;
  out.score_50000_events_ms = Math.round(performance.now() - t0);

  const { db } = await createMigratedDb();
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
  const endpoints = [];
  for (let i = 0; i < 20; i += 1) endpoints.push(await createEndpoint(db));
  const rows = Array.from({ length: N }, (_, i) => ({ event_id: `b${i}`, endpoint_id: endpoints[i % 20], occurred_at: new Date(NOW.getTime() - (i % 5000) * 1000).toISOString(),
    decision: 'block', would_block: false, enforcement_status: 'disabled_confirmed', connection_id: `c${i}`, attributed_session_id: 1 }));
  await time(`ingest_${N}_events_in_batches_of_500_ms`, async () => { for (let i = 0; i < N; i += 500) await recordRisk(client, 'usb', rows.slice(i, i + 500)); }, out);
  await time(`ingest_same_${N}_again_ms`, async () => { for (let i = 0; i < N; i += 500) await recordRisk(client, 'usb', rows.slice(i, i + 500)); }, out);
  out.rows_after_two_passes = (await db.query('select count(*)::int as n from public.event_risk_scores')).rows[0].n;
  await time('ranking_devices_ms', () => getRanking(client, { kind: 'devices', limit: 20 }, NOW), out);
  await time('device_risk_one_ms', () => getDeviceRisk(client, endpoints[0], NOW), out);
  await time('escalation_evaluate_ms', () => evaluateEscalations(client, NOW), out);
  out.escalations_opened = (await db.query('select count(*)::int as n from public.risk_entity_escalations')).rows[0].n;
  console.log(JSON.stringify({ synthetic: true, events: N, node: process.version, ...out, checksum: acc }, null, 2));
  await db.close();
})();
