// Automatic enforcement at a risk threshold (FYP-1 Module 8): settings
// validation, the pure plan, and the real path on PGlite with every
// migration applied (0070): commands queued, the action recorded, the
// cooldown, expiry, the append-only table and the command type constraint.
// Synthetic data only.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb, createEndpoint } = require('./helpers/migratedDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const {
  DEFAULT_ENFORCEMENT_CONFIG, resolveEnforcementConfig, planAutoEnforcement, applyAutoEnforcement, listAutoEnforcements,
} = require('../src/lib/ueba/risk/autoEnforcement');
const settingsLib = require('../src/lib/ueba/risk/riskSettings');

const ON = resolveEnforcementConfig({ enabled: true });
const NOW = new Date('2026-12-22T10:00:00Z');

test('settings: off by default, validated, never coerced', () => {
  assert.equal(DEFAULT_ENFORCEMENT_CONFIG.enabled, false);
  assert.equal(DEFAULT_ENFORCEMENT_CONFIG.threshold, 90);
  assert.equal(settingsLib.resolveSettings({}).enforcement.enabled, false);
  assert.equal(settingsLib.resolveSettings({ enforcement: { enabled: true, threshold: 95 } }).enforcement.threshold, 95);
  for (const bad of [{ threshold: 101 }, { threshold: 40 }, { threshold: '90' }, { enabled: 'yes' }, { clipboardMinutes: 0 },
    { cooldownMinutes: 2 }, { unknown: 1 }, { enabled: true, lockWorkstation: false, disableClipboard: false }]) {
    assert.throws(() => settingsLib.resolveSettings({ enforcement: bad }), settingsLib.SettingsError, JSON.stringify(bad));
  }
});

test('plan: only scores at the threshold, users on their latest endpoint, one action per endpoint', () => {
  const epA = '11111111-1111-4111-8111-111111111111';
  const epB = '22222222-2222-4222-8222-222222222222';
  const plan = planAutoEnforcement({
    devices: [{ id: epA, score: 92, level: 'critical' }, { id: epB, score: 89, level: 'critical' }],
    users: [{ id: 'corp\\alice', score: 97, level: 'critical' }, { id: 'corp\\bob', score: 99 }, { id: 'corp\\carol', score: 91 }],
  }, new Map([['corp\\alice', epA], ['corp\\carol', epB]]), ON);
  // bob has no known endpoint; alice (97) wins endpoint A over the device row (92); carol takes B
  assert.deepEqual(plan.map((p) => [p.entity_kind, p.entity_id, p.endpoint_id]),
    [['user', 'corp\\alice', epA], ['user', 'corp\\carol', epB]]);
  assert.deepEqual(planAutoEnforcement({ devices: [{ id: epA, score: 100 }] }, new Map(), DEFAULT_ENFORCEMENT_CONFIG), []);
  const devicesOnly = resolveEnforcementConfig({ enabled: true, includeUsers: false });
  assert.deepEqual(planAutoEnforcement({ devices: [{ id: epA, score: 95 }], users: [{ id: 'corp\\alice', score: 99 }] },
    new Map([['corp\\alice', epA]]), devicesOnly).map((p) => p.entity_kind), ['device']);
});

test('database: queues lock + clipboard lockdown once per cooldown, records it append-only', async () => {
  const { db } = await createMigratedDb();
  try {
    const client = postgrestOverDb(db);
    const ep = await createEndpoint(db);
    const ranked = { devices: [{ id: ep, score: 94, level: 'critical', sources: ['usb', 'pii'] }], users: [] };

    const off = await applyAutoEnforcement(client, ranked, DEFAULT_ENFORCEMENT_CONFIG, 3, NOW);
    assert.equal(off.auto_enforced, 0);
    assert.equal((await db.query('select count(*)::int n from public.remote_commands')).rows[0].n, 0);

    const first = await applyAutoEnforcement(client, ranked, ON, 3, NOW);
    assert.equal(first.auto_enforced, 1);
    const cmds = (await db.query('select * from public.remote_commands order by command_type')).rows;
    assert.deepEqual(cmds.map((c) => c.command_type), ['disable_clipboard', 'lock_workstation']);
    assert.deepEqual(cmds[0].parameters, { minutes: '30' });
    assert.equal(cmds[0].status, 'pending');
    assert.equal(cmds[0].requested_by, null);
    assert.equal(new Date(cmds[0].expires_at).toISOString(), '2026-12-22T10:15:00.000Z');
    assert.match(cmds[0].reason, /risk 94 reached the enforcement threshold 90/);

    const rec = (await listAutoEnforcements(client)).items;
    assert.equal(rec.length, 1);
    assert.equal(rec[0].score, 94);
    assert.deepEqual([...rec[0].actions].sort(), ['disable_clipboard', 'lock_workstation']);
    assert.equal(rec[0].command_ids.length, 2);

    // still high 10 minutes later: inside the cooldown, nothing new
    const again = await applyAutoEnforcement(client, ranked, ON, 3, new Date(NOW.getTime() + 600000));
    assert.deepEqual([again.auto_enforced, again.auto_enforcement_cooldown], [0, 1]);
    // after the cooldown: enforced again
    const later = await applyAutoEnforcement(client, ranked, ON, 3, new Date(NOW.getTime() + 61 * 60000));
    assert.equal(later.auto_enforced, 1);

    // append-only
    await assert.rejects(db.query('update public.risk_auto_enforcements set score = 1'), /append-only/);
    await assert.rejects(db.query('delete from public.risk_auto_enforcements'), /append-only/);
    // ...but removing the endpoint removes its rows
    await db.query('delete from public.remote_commands where endpoint_id = $1', [ep]);
    await db.query('delete from public.endpoints where id = $1', [ep]);
    assert.equal((await db.query('select count(*)::int n from public.risk_auto_enforcements')).rows[0].n, 0);
  } finally {
    await db.close();
  }
});

test('database: a user is enforced on the endpoint of their latest scored event', async () => {
  const { db } = await createMigratedDb();
  try {
    const client = postgrestOverDb(db);
    const ep = await createEndpoint(db);
    const fake = {
      from: (t) => (t === 'event_risk_scores'
        ? { select: () => ({ in: (_c, ids) => ({ gte: () => ({ order: () => ({ limit: async () => ({ data: ids.map((u) => ({ user_id: u, endpoint_id: ep })), error: null }) }) }) }) }) }
        : client.from(t)),
    };
    const out = await applyAutoEnforcement(fake, { devices: [], users: [{ id: 'corp\\alice', score: 96, level: 'critical' }] }, ON, 1, NOW);
    assert.equal(out.auto_enforced, 1);
    const row = (await db.query('select entity_kind, entity_id, endpoint_id from public.risk_auto_enforcements')).rows[0];
    assert.deepEqual(row, { entity_kind: 'user', entity_id: 'corp\\alice', endpoint_id: ep });
  } finally {
    await db.close();
  }
});

test('database: disable_clipboard is an allowed command type; unknown types are still refused', async () => {
  const { db } = await createMigratedDb();
  try {
    const ep = await createEndpoint(db);
    await db.query("insert into public.remote_commands (endpoint_id, command_type) values ($1, 'disable_clipboard')", [ep]);
    await assert.rejects(db.query("insert into public.remote_commands (endpoint_id, command_type) values ($1, 'format_disk')", [ep]));
  } finally {
    await db.close();
  }
});
