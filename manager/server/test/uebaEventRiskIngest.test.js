'use strict';
// Synthetic data; real route and migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const express = require('express');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const supabase = require('../src/lib/supabaseClient');
const agents = require('../src/routes/agents');
const { recordBluetoothRisk } = require('../src/lib/ueba/risk/eventRiskStore');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { routeFileEventsToDb } = require('./helpers/agentRouteToDb');

test('stored bluetooth rows are scored once and are immutable', async () => {
  const { db } = await createMigratedDb();
  const endpoint = await createEndpoint(db);
  const restore = routeFileEventsToDb(supabase, db, () => endpoint, ['event_risk_scores']);
  try {
    const row = { event_id: crypto.randomUUID(), endpoint_id: endpoint, occurred_at: new Date().toISOString(),
      risk_score: 75, identity_status: 'address' };
    assert.strictEqual(await recordBluetoothRisk(supabase, [row, row]), true);
    assert.strictEqual(await recordBluetoothRisk(supabase, [row]), true);
    const { rows } = await db.query('select score, level from public.event_risk_scores');
    assert.deepStrictEqual(rows, [{ score: 61, level: 'high' }]);
    // PostgREST stores a pre-stringified value as a jsonb string, so the store
    // must hand over arrays.
    const sent = [];
    await recordBluetoothRisk({ from: () => ({ upsert: async (r) => { sent.push(...r); return { error: null }; } }) }, [row]);
    assert.ok(Array.isArray(sent[0].factors) && Array.isArray(sent[0].missing));
    const types = await db.query('select jsonb_typeof(factors) as f, jsonb_typeof(missing) as m from public.event_risk_scores');
    assert.deepStrictEqual(types.rows, [{ f: 'array', m: 'array' }]);
    await assert.rejects(db.query('update public.event_risk_scores set score = 1'), /immutable/);
  } finally {
    restore();
    await db.close();
  }
});
