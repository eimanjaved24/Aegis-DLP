'use strict';
// Synthetic data; real migrations on PGlite.
const test = require('node:test');
const assert = require('node:assert');
process.env.SUPABASE_URL ||= 'http://localhost:1';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'test';
const { getRanking, parseOptions } = require('../src/lib/ueba/risk/rankingService');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');

const NOW = new Date('2026-01-10T10:00:00Z'); // same instant as the events, so no decay

test('option validation', () => {
  for (const q of [{ kind: 'x' }, { limit: 0 }, { days: 'a' }, { source: 'nope' }, { min_score: 101 }]) {
    assert.throws(() => parseOptions(q), /must be|unknown/);
  }
});

test('ranking orders by score, filters, dedupes and ignores unattributed users', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const [d1, d2] = [await createEndpoint(db), await createEndpoint(db)];
    const add = (id, endpoint, user, source, score, version = 2, at = '2026-01-10T10:00:00Z') => db.query(
      `insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
        formula_version, config_hash, input_hash, factors, missing, user_id)
       values ($1,$2,$3,$4,'scored',$5,'medium',$6,$7,'i','[]','[]',$8)`, [source, id, endpoint, at, score, version, `h${version}`, user]);
    await add('e1', d1, 'alice', 'usb', 78);
    await add('e1', d1, 'alice', 'usb', 40, 1); // older formula version of the same event: ignored
    await add('e2', d2, 'bob', 'file', 30);
    await add('e3', d2, null, 'file', 50); // device-level, no user
    await add('e4', d2, 'bob', 'file', 90, 2, '2025-12-01T00:00:00Z'); // outside the window
    const client = supabaseOverDb(db);

    const users = await getRanking(client, { kind: 'users' }, NOW);
    assert.deepStrictEqual(users.items.map((i) => [i.id, i.score]), [['alice', 78], ['bob', 30]]);
    const devices = await getRanking(client, { kind: 'devices' }, NOW);
    assert.deepStrictEqual(devices.items.map((i) => i.id), [d1, d2]);
    assert.deepStrictEqual(devices.items.map((i) => i.score), [78, 55]);
    const files = await getRanking(client, { kind: 'users', source: 'file' }, NOW);
    assert.deepStrictEqual(files.items.map((i) => i.id), ['bob']);
    const events = await getRanking(client, { kind: 'events', min_score: 45, limit: 5 }, NOW);
    assert.deepStrictEqual(events.items.map((i) => [i.event_id, i.score]), [['e1', 78], ['e3', 50]]);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});

test('ranking shows the change since 24 hours ago', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    const add = (id, user, score, at) => db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id) values ('usb',$1,$2,$3,'scored',$4,'medium',2,'h','i','[]','[]',$5)`, [id, endpoint, at, score, user]);
    await add('old', 'alice', 60, '2026-01-08T10:00:00Z'); // two days before NOW
    await add('new', 'alice', 78, '2026-01-10T10:00:00Z');
    await add('fresh', 'bob', 60, '2026-01-10T10:00:00Z'); // nothing yesterday
    const items = (await getRanking(supabaseOverDb(db), { kind: 'users' }, NOW)).items;
    const alice = items.find((i) => i.id === 'alice');
    assert.deepStrictEqual([alice.previous_score, alice.change], [48, alice.score - 48]);
    assert.ok(alice.change > 0);
    const bob = items.find((i) => i.id === 'bob');
    assert.deepStrictEqual([bob.previous_score, bob.change], [null, null]);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});

test('user ranking includes behaviour risk, like the lookup', async () => {
  const { db } = await createMigratedDb();
  settingsLib.resetSettingsCache();
  try {
    const endpoint = await createEndpoint(db);
    await db.query(`insert into public.event_risk_scores (source, source_event_id, endpoint_id, occurred_at, status, score, level,
      formula_version, config_hash, input_hash, factors, missing, user_id) values ('file','e1',$1,$2,'scored',28,'medium',2,'h','i','[]','[]','alice')`,
    [endpoint, NOW.toISOString()]);
    // in-memory behaviour rows: the composite only needs status and score
    const real = supabaseOverDb(db);
    const rows = {
      ueba_user_risk_state: [{ user_id: 'alice', status: 'scored', score: 78 }, { user_id: 'carol', status: 'scored', score: 60 }],
      ueba_user_risk_scores: [{ user_id: 'alice', status: 'scored', score: 50, as_of: '2026-01-09T00:00:00Z' }],
    };
    const fake = (list) => {
      const q = { select: () => q, order: () => q, limit: () => q,
        eq: (k, v) => fake(list.filter((r) => r[k] === v)), in: (k, v) => fake(list.filter((r) => v.includes(r[k]))),
        lte: (k, v) => fake(list.filter((r) => Date.parse(r[k]) <= Date.parse(v))),
        then: (ok, no) => Promise.resolve({ data: list, error: null }).then(ok, no) };
      return q;
    };
    const client = { from: (n) => (rows[n] ? fake(rows[n]) : real.from(n)), rpc: (...a) => real.rpc(...a) };

    const items = (await getRanking(client, { kind: 'users' }, NOW)).items;
    assert.deepStrictEqual(items.map((i) => [i.id, i.behaviour_score]), [['alice', 78], ['carol', 60]]);
    assert.ok(items[0].score > 78); // composite, not the event score of 28
    assert.deepStrictEqual([items[0].previous_score, items[0].change], [50, items[0].score - 50]);
    assert.strictEqual(items[1].previous_score, null); // no snapshot yesterday
    const eventOnly = (await getRanking(client, { kind: 'users' }, NOW, { includeBehaviour: false })).items;
    assert.deepStrictEqual(eventOnly.map((i) => [i.id, i.score]), [['alice', 28]]);
    const filtered = (await getRanking(client, { kind: 'users', source: 'file' }, NOW)).items;
    assert.deepStrictEqual(filtered.map((i) => [i.id, i.score]), [['alice', 28]]);
  } finally {
    settingsLib.resetSettingsCache();
    await db.close();
  }
});
