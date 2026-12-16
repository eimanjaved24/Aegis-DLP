'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
const { recordRisk } = require('../src/lib/ueba/risk/eventRiskStore');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');

test('scores carry the UEBA user id; service accounts and unknowns do not', async () => {
  const { db } = await createMigratedDb();
  const endpoint = await createEndpoint(db);
  const stored = [];
  const supabase = { from: () => ({ upsert: async (rows) => { stored.push(...rows); return { error: null }; } }) };
  try {
    const row = (user_name, n) => ({ endpoint_id: endpoint, occurred_at: new Date().toISOString(),
      event_type: 'create', location_type: 'usb', file_path: `synthetic-${n}`, file_name: 'x', user_name });
    await recordRisk(supabase, 'file', [row('LAB\\Alice', 1), row('SYSTEM', 2), row(null, 3)]);
    assert.deepStrictEqual(stored.map((r) => r.user_id), ['lab\\alice', null, null]);
    for (const r of stored) {
      const cols = Object.keys(r);
      await db.query(`insert into public.event_risk_scores (${cols}) values (${cols.map((_, i) => `$${i + 1}`)})`, cols.map((c) => r[c]));
    }
    assert.strictEqual((await db.query('select count(*)::int as n from public.event_risk_scores')).rows[0].n, 3);
  } finally {
    await db.close();
  }
});
