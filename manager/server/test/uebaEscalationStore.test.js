// UEBA behavioural risk escalation (Phase 4) end to end on PGlite with every
// real migration: snapshots stored through the real ueba_risk_store (0052),
// Phase 3 alerts (0053), ueba_escalation_record (0054) and the alert
// lifecycle with audit. Synthetic users and values only.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const { snapshotPayload, dayIso, clockAt } = require('./helpers/uebaEscalationFixtures');
const {
  storeRiskSnapshot,
  evaluateUserAlerts,
  evaluateUserEscalations,
  evaluateEscalationCandidates,
  recordEscalation,
  listEscalations,
  getEscalation,
  transitionBehavioralAlert,
  resolveEscalationPolicy,
} = require('../src/lib/ueba');

const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';
let db;
let client;
const actors = {};
const q = async (sql, params = []) => (await db.query(sql, params)).rows;
const count = async (table, where = 'true') => (await q(`select count(*)::int n from public.${table} where ${where}`))[0].n;

before(async () => {
  ({ db } = await createMigratedDb());
  client = supabaseOverDb(db);
  for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) {
    // eslint-disable-next-line no-await-in-loop
    const id = (await q('insert into auth.users (email) values ($1) returning id', [`${role}.escalation@example.test`]))[0].id;
    // eslint-disable-next-line no-await-in-loop
    await db.query('update public.profiles set role = $1 where id = $2', [role, id]);
    actors[role] = { id, ip: '203.0.113.9' };
  }
});
after(async () => {
  await db.close();
});
beforeEach(async () => {
  await db.exec(`truncate public.ueba_risk_escalations, public.ueba_behavioral_alert_occurrences, public.ueba_behavioral_alerts,
    public.alerts, public.audit_logs, public.incidents, public.ueba_user_risk_state, public.ueba_user_risk_scores cascade`);
});

// Store one snapshot at day d (+hours) with the given score (null = insufficient).
async function store(user, d, score, { hours = 0, over = {} } = {}) {
  const r = await storeRiskSnapshot(client, snapshotPayload(user, dayIso(d, hours), score, over), { now: clockAt(d, hours + 3) });
  assert.equal(r.ok, true, JSON.stringify(r));
  return r.snapshot;
}
const escalate = (user, d, options = {}) => evaluateUserEscalations(client, user, { now: clockAt(d, 5), ...options });
const phase3 = (user, d, options = {}) => evaluateUserAlerts(client, user, { now: clockAt(d, 4), ...options });
const escalations = () => q('select * from public.ueba_risk_escalations order by to_as_of, trigger_type');
const escAlerts = () => q("select * from public.ueba_behavioral_alerts where trigger_type = 'risk_escalation' order by created_at, id");
const bridge = () => q("select * from public.alerts where type = 'ueba_behavioral_alert' order by created_at, id");

describe('no state, nothing to escalate', () => {
  test('a user never scored is not evaluated and nothing is written', async () => {
    assert.deepEqual(await escalate(ALICE, 1), { ok: true, evaluated: false, reason: 'no_risk_state' });
    assert.equal(await count('ueba_risk_escalations'), 0);
  });

  test('a first low score, or insufficient data, escalates nothing', async () => {
    await store(ALICE, 1, 10);
    assert.equal((await escalate(ALICE, 1)).candidates, 0);
    await store(ALICE, 2, null);
    assert.equal((await escalate(ALICE, 2)).candidates, 0);
    assert.equal(await count('ueba_risk_escalations'), 0);
  });
});

describe('first escalation, reruns and concurrency', () => {
  test('first score medium: level_increase recorded with its context, alert created, one non-identifying notification', async () => {
    const snap = await store(ALICE, 1, 30);
    const r = await escalate(ALICE, 1);
    assert.equal(r.ok, true);
    assert.equal(r.recorded, 1);
    assert.equal(r.created, 1);
    assert.equal(r.notified, 1);
    const [e] = await escalations();
    assert.equal(e.trigger_type, 'level_increase');
    assert.equal(e.escalation_key, `level:medium:${snap.id}`);
    assert.equal(e.from_score_id, null);
    assert.equal(e.from_status, null);
    assert.equal(e.to_score_id, snap.id);
    assert.equal(e.to_score, 30);
    assert.equal(e.to_level, 'medium');
    assert.equal(e.severity, 'medium');
    assert.equal(e.config_hash, snap.config_hash);
    assert.equal(e.scoring_version, 1);
    assert.equal(e.policy_version, 1);
    assert.match(e.policy_hash, /^[0-9a-f]{64}$/);
    assert.deepEqual(e.policy, { version: 1, min_escalation_level: 'medium', jump_points: 20, jump_days: 3, sustained_days: 3, cooldown_hours: 24 });
    assert.equal(e.risk_alert_min_level, 'high');
    assert.equal(e.source, 'system');
    assert.equal(e.alert_effect, 'created');
    assert.equal(new Date(e.created_at).toISOString(), dayIso(1, 5));

    const [a] = await escAlerts();
    assert.equal(e.alert_id, a.id);
    assert.equal(a.severity, 'medium');
    assert.equal(a.activity_type, '');
    assert.equal(a.status, 'open');
    assert.equal(a.risk_score_id, snap.id);
    const occ = await q('select * from public.ueba_behavioral_alert_occurrences where alert_id = $1', [a.id]);
    assert.equal(occ.length, 1);
    assert.equal(occ[0].dedupe_key, `escalation:${e.id}`);
    assert.equal(occ[0].escalation_id, e.id);
    assert.equal(occ[0].risk_score_id, snap.id);
    assert.equal(occ[0].details.escalation_trigger, 'level_increase');

    const b = await bridge();
    assert.equal(b.length, 1);
    assert.equal(b[0].severity, 'warning');
    assert.equal(b[0].incident_id, null);
    assert.equal(a.notification_alert_id, b[0].id);
    for (const text of [b[0].message, a.title, a.summary, e.summary, JSON.stringify(e.details)]) {
      assert.ok(!text.includes('alice'), text);
    }
  });

  test('rerunning writes nothing new', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const again = await escalate(ALICE, 1);
    assert.equal(again.duplicate, 1);
    assert.equal(again.recorded, 0);
    assert.equal(again.notified, 0);
    const later = await escalate(ALICE, 9); // much later wall clock, same evidence
    assert.equal(later.duplicate, 1);
    assert.equal(await count('ueba_risk_escalations'), 1);
    assert.equal(await count('ueba_behavioral_alerts'), 1);
    assert.equal((await bridge()).length, 1);
  });

  test('concurrent evaluations of the same transition record it once', async () => {
    await store(ALICE, 1, 20);
    await store(ALICE, 2, 60);
    const runs = await Promise.all([escalate(ALICE, 2), escalate(ALICE, 2), escalate(ALICE, 2),
      escalate(ALICE, 2, { alertConfig: { riskMinLevel: 'critical' } })]);
    assert.ok(runs.every((r) => r.ok && r.failed === 0), JSON.stringify(runs));
    const rows = await escalations();
    assert.deepEqual(rows.map((e) => e.trigger_type).sort(), ['level_increase', 'score_jump']);
    assert.equal(runs.reduce((s, r) => s + r.recorded, 0), 2);
  });
});

describe('Phase 3 overlap: one notification per event (owner decision)', () => {
  test('a rise into a level risk_threshold alerts on is history only, linked to that alert', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1); // medium: escalation alert + 1 notification
    await store(ALICE, 2, 60);
    const p3 = await phase3(ALICE, 2);
    assert.equal(p3.created, 1); // risk_threshold high
    const r = await escalate(ALICE, 2);
    assert.equal(r.covered, 2); // level_increase and the +30 jump of the same entry
    assert.equal(r.notified, 0);
    const risk = (await q("select id from public.ueba_behavioral_alerts where trigger_type = 'risk_threshold'"))[0].id;
    const day2 = (await escalations()).filter((e) => e.to_score === 60);
    assert.deepEqual(day2.map((e) => [e.trigger_type, e.alert_effect, e.alert_id]).sort(),
      [['level_increase', 'covered', risk], ['score_jump', 'covered', risk]]);
    assert.equal((await bridge()).length, 2); // medium escalation + risk_threshold high, nothing more
    const [esc] = await escAlerts();
    assert.equal(esc.severity, 'medium'); // the open escalation alert was not touched
    assert.equal(esc.occurrence_count, 1);
  });

  test('escalation evaluated before Phase 3: still covered, without a link', async () => {
    await store(ALICE, 1, 80);
    const r = await escalate(ALICE, 1);
    assert.equal(r.covered, 1);
    assert.equal((await escalations())[0].alert_id, null);
    assert.equal(await count('ueba_behavioral_alerts'), 0);
  });

  test('a level Phase 3 does not alert on (riskMinLevel critical) escalates: severity rises to high', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1, { alertConfig: { riskMinLevel: 'critical' } });
    await store(ALICE, 2, 45);
    await store(ALICE, 3, 55);
    const r = await escalate(ALICE, 3, { alertConfig: { riskMinLevel: 'critical' } });
    assert.equal(r.severity_raised, 1);
    const [a] = await escAlerts();
    assert.equal(a.severity, 'high');
    assert.equal(a.occurrence_count, 2);
    const b = await bridge();
    assert.equal(b.length, 2);
    assert.match(b[1].message, /raised to high severity/);
    assert.equal(b[1].severity, 'critical');
  });
});

describe('score_jump', () => {
  test('a jump within a level alerts; one point short or one day too late does not', async () => {
    await store(ALICE, 1, 26);
    await escalate(ALICE, 1); // medium alert
    await store(ALICE, 2, 45); // +19
    assert.equal((await escalate(ALICE, 2)).candidates, 0);
    await store(ALICE, 3, 25); // fall within medium
    await store(ALICE, 6, 45, { hours: 0 }); // +20 but 3 days later exactly: qualifies
    const r = await escalate(ALICE, 6);
    assert.equal(r.recorded, 1);
    assert.equal((await escalations()).at(-1).trigger_type, 'score_jump');
    await store(ALICE, 7, 25);
    await store(ALICE, 10, 45, { hours: 1 }); // 3 days + 1 h: too late
    assert.equal((await escalate(ALICE, 10)).candidates, 0);
  });

  test('simultaneous triggers of one transition group into one alert with one notification', async () => {
    await store(ALICE, 1, 10);
    await store(ALICE, 2, 55);
    const r = await escalate(ALICE, 2, { alertConfig: { riskMinLevel: 'critical' } });
    assert.equal(r.recorded, 2);
    assert.equal(r.created, 1);
    assert.equal(r.grouped, 1);
    assert.equal(r.notified, 1);
    const [a] = await escAlerts();
    assert.equal(a.occurrence_count, 2);
    assert.equal((await bridge()).length, 1);
  });
});

describe('cooldown (evidence time, owner decision)', () => {
  test('a second alerting escalation within 24 h of evidence is recorded but suppressed', async () => {
    await store(ALICE, 1, 30); // level_increase, alerted
    await escalate(ALICE, 1);
    await store(ALICE, 1, 12, { hours: 12 }); // de-escalation (re-entry below is +18: no jump)
    await escalate(ALICE, 1, { now: clockAt(1, 14) });
    await store(ALICE, 1, 30, { hours: 20 }); // back to medium 20 h after the first
    const r = await evaluateUserEscalations(client, ALICE, { now: clockAt(40) }); // wall clock irrelevant
    assert.equal(r.suppressed, 1);
    assert.equal(r.notified, 0);
    const rows = await escalations();
    assert.deepEqual(rows.map((e) => [e.trigger_type, e.alert_effect]), [
      ['level_increase', 'created'], ['de_escalation', 'none'], ['level_increase', 'suppressed'],
    ]);
    assert.equal(rows[2].alert_id, null);
    assert.equal((await escAlerts())[0].occurrence_count, 1);
    assert.equal((await bridge()).length, 1);
  });

  test('exactly 24 h later is outside the cooldown; cooldownHours 0 turns it off', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    await store(ALICE, 1, 12, { hours: 12 });
    await escalate(ALICE, 1, { now: clockAt(1, 14) });
    await store(ALICE, 2, 30); // exactly 24 h
    assert.equal((await escalate(ALICE, 2)).grouped, 1);

    await store(BOB, 1, 30);
    await escalate(BOB, 1, { policy: { cooldownHours: 0 } });
    await store(BOB, 1, 12, { hours: 1 });
    await escalate(BOB, 1, { policy: { cooldownHours: 0 }, now: clockAt(1, 3) });
    await store(BOB, 1, 30, { hours: 2 });
    assert.equal((await escalate(BOB, 1, { policy: { cooldownHours: 0 }, now: clockAt(1, 4) })).grouped, 1);
  });

  test('cooldown is per trigger: a jump right after a level increase still alerts', async () => {
    await store(ALICE, 1, 10);
    await store(ALICE, 1, 26, { hours: 6 }); // level_increase (+16, no jump)
    await escalate(ALICE, 1, { now: clockAt(1, 7) });
    await store(ALICE, 1, 47, { hours: 12 }); // +21 jump, 6 h later
    const r = await escalate(ALICE, 1, { now: clockAt(1, 13) });
    assert.equal(r.grouped, 1);
    assert.equal(r.suppressed, 0);
  });
});

describe('sustained_critical and stale scores', () => {
  test('critical for 3 days of evidence escalates once per critical period', async () => {
    await store(ALICE, 1, 80); // first: level_increase critical (covered by risk_threshold)
    await escalate(ALICE, 1);
    for (const d of [2, 3]) {
      await store(ALICE, d, 82); // eslint-disable-line no-await-in-loop
      assert.equal((await escalate(ALICE, d)).candidates, 0); // eslint-disable-line no-await-in-loop
    }
    await store(ALICE, 4, 85);
    const r = await escalate(ALICE, 4);
    assert.equal(r.created, 1);
    const e = (await escalations()).find((x) => x.trigger_type === 'sustained_critical');
    assert.equal(e.severity, 'critical');
    assert.equal(new Date(e.level_since).toISOString(), dayIso(1));
    assert.equal(e.escalation_key, `sustained:${dayIso(1).replace('.000Z', '.000000Z')}:${ALICE}`);
    const [a] = await escAlerts();
    assert.equal(a.severity, 'critical');
    assert.equal((await bridge()).at(-1).severity, 'critical');

    await store(ALICE, 5, 90);
    const again = await escalate(ALICE, 5);
    assert.equal(again.duplicate, 1); // same critical period
    assert.equal(again.recorded, 0);
  });

  test('a stale state (no new evidence) never gains sustained days, whatever the wall clock', async () => {
    await store(ALICE, 1, 80);
    await escalate(ALICE, 1);
    await store(ALICE, 2, 80);
    for (const d of [3, 10, 60]) {
      const r = await escalate(ALICE, d); // eslint-disable-line no-await-in-loop
      assert.equal(r.recorded, 0);
    }
    assert.equal(await count('ueba_risk_escalations', "trigger_type = 'sustained_critical'"), 0);
  });
});

describe('de-escalation and the alert lifecycle', () => {
  test('a fall is recorded as history only; the open alert is untouched', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const [before] = await escAlerts();
    await store(ALICE, 2, 10);
    const r = await escalate(ALICE, 2);
    assert.equal(r.none, 1);
    assert.equal(r.notified, 0);
    const e = (await escalations()).at(-1);
    assert.deepEqual([e.trigger_type, e.from_level, e.to_level, e.severity, e.alert_id, e.delta], ['de_escalation', 'medium', 'low', null, null, -20]);
    const [afterRow] = await escAlerts();
    assert.equal(afterRow.status, 'open');
    assert.equal(afterRow.severity, before.severity);
    assert.equal(afterRow.occurrence_count, 1);
    assert.equal((await bridge()).length, 1);
  });

  test('acknowledge then resolve (audited); the next escalation opens a new alert', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const [a] = await escAlerts();
    const ack = await transitionBehavioralAlert(client, a.id, { action: 'acknowledge', actor: actors.admin, now: clockAt(1, 8) });
    assert.equal(ack.ok, true);
    await store(ALICE, 2, 45); // +15: no escalation; still grouped nothing
    const res = await transitionBehavioralAlert(client, a.id, {
      action: 'resolve', resolution: 'benign', note: 'reviewed', actor: actors.super_admin, now: clockAt(2, 8),
    });
    assert.equal(res.ok, true);
    await store(ALICE, 3, 10);
    await store(ALICE, 4, 35);
    const r = await escalate(ALICE, 4);
    assert.equal(r.created, 1);
    const all = await escAlerts();
    assert.equal(all.length, 2);
    assert.equal(all[0].status, 'resolved');
    assert.equal(all[1].status, 'open');
    const audit = await q("select action, actor_id, target_id from public.audit_logs order by created_at");
    assert.deepEqual(audit.map((x) => x.action), ['ueba.alert_acknowledge', 'ueba.alert_resolve']);
    assert.ok(audit.every((x) => x.target_id === a.id));
    assert.equal(audit[0].actor_id, actors.admin.id);
    assert.equal(audit[1].actor_id, actors.super_admin.id);
  });

  test('dismissed then reopened: escalations group into the reopened alert; reopen refused while another is open', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const [a] = await escAlerts();
    assert.equal((await transitionBehavioralAlert(client, a.id, { action: 'dismiss', actor: actors.admin, now: clockAt(1, 8) })).ok, true);
    assert.equal((await transitionBehavioralAlert(client, a.id, { action: 'reopen', actor: actors.admin, now: clockAt(1, 9) })).ok, true);
    await store(ALICE, 2, 16);
    await store(ALICE, 3, 35); // +19: level_increase only
    assert.equal((await escalate(ALICE, 3)).grouped, 1);
    assert.equal((await escAlerts()).length, 1);

    // dismiss, a new escalation opens a second alert, reopening the first is refused
    assert.equal((await transitionBehavioralAlert(client, a.id, { action: 'dismiss', actor: actors.admin, now: clockAt(3, 8) })).ok, true);
    await store(ALICE, 4, 10);
    await store(ALICE, 5, 35);
    assert.equal((await escalate(ALICE, 5)).created, 1);
    const reopen = await transitionBehavioralAlert(client, a.id, { action: 'reopen', actor: actors.admin, now: clockAt(5, 8) });
    assert.deepEqual([reopen.ok, reopen.reason], [false, 'group_already_open']);
    const bad = await transitionBehavioralAlert(client, a.id, { action: 'acknowledge', actor: actors.admin, now: clockAt(5, 8) });
    assert.deepEqual([bad.ok, bad.reason], [false, 'invalid_transition']);
  });

  test('auditor and read_only actors cannot change an escalation alert; nothing is audited', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const [a] = await escAlerts();
    for (const role of ['auditor', 'read_only']) {
      // eslint-disable-next-line no-await-in-loop
      const r = await transitionBehavioralAlert(client, a.id, { action: 'acknowledge', actor: actors[role], now: clockAt(1, 8) });
      assert.deepEqual([r.ok, r.reason], [false, 'actor_not_permitted']);
    }
    assert.equal(await count('audit_logs'), 0);
    assert.equal((await escAlerts())[0].status, 'open');
  });

  test('escalation history is never rewritten by later events', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const firstId = (await escalations())[0].id;
    const first = (await getEscalation(client, firstId)).escalation;
    const [a] = await escAlerts();
    await transitionBehavioralAlert(client, a.id, { action: 'resolve', resolution: 'true_positive', actor: actors.admin, now: clockAt(1, 8) });
    await store(ALICE, 2, 5);
    await store(ALICE, 3, 60);
    await escalate(ALICE, 2);
    await escalate(ALICE, 3);
    const row = (await getEscalation(client, first.id)).escalation;
    assert.deepEqual(row, first);
    assert.equal(await count('ueba_risk_escalations'), 3);
  });
});

describe('database verification and atomicity', () => {
  test('a candidate that does not qualify, or names another user\'s snapshot, is refused', async () => {
    const low = await store(ALICE, 1, 10);
    const policy = resolveEscalationPolicy();
    const base = { user_id: ALICE, trigger_type: 'level_increase', to_score_id: low.id, from_score_id: null, title: 't', summary: 's' };
    assert.equal((await recordEscalation(client, base, { policy })).reason, 'not_qualifying');
    assert.equal((await recordEscalation(client, { ...base, trigger_type: 'de_escalation' }, { policy })).reason, 'not_qualifying');
    assert.equal((await recordEscalation(client, { ...base, trigger_type: 'sustained_critical' }, { policy })).reason, 'not_qualifying');
    const bobs = await store(BOB, 1, 60);
    assert.equal((await recordEscalation(client, { ...base, to_score_id: bobs.id }, { policy })).reason, 'not_qualifying');
    assert.equal(await count('ueba_risk_escalations'), 0);
  });

  test('a snapshot stored between evaluation and recording makes the candidate stale', async () => {
    const from = await store(ALICE, 1, 10);
    const to = await store(ALICE, 3, 60);
    const [cand] = evaluateEscalationCandidates({ userId: ALICE, to, from, policy: {} });
    await storeRiskSnapshot(client, snapshotPayload(ALICE, dayIso(2), 40), { now: clockAt(3, 6) }); // older: history only
    const r = await recordEscalation(client, cand, { policy: {} });
    assert.equal(r.reason, 'not_qualifying');
    assert.equal(await count('ueba_risk_escalations'), 0);
  });

  test('the escalation alert branch cannot be called directly to fabricate an alert', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    const e = (await escalations())[0];
    const { error } = await client.rpc('ueba_alert_upsert', {
      p_candidate: { user_id: ALICE, trigger_type: 'risk_escalation', severity: 'medium', escalation_id: e.id, title: 't', summary: 's' },
      p_now: dayIso(2),
    });
    assert.equal(error.code, 'P0002');
    const { error: e2 } = await client.rpc('ueba_alert_upsert', {
      p_candidate: { user_id: ALICE, trigger_type: 'risk_escalation', severity: 'medium', title: 't', summary: 's' },
      p_now: dayIso(2),
    });
    assert.equal(e2.code, '22023');
    assert.equal(await count('ueba_behavioral_alerts'), 1);
  });

  test('a failure inside the transaction rolls everything back', async () => {
    await store(ALICE, 1, 30);
    // make the bridge insert fail
    await db.exec("alter table public.alerts add constraint test_block_ueba check (type <> 'ueba_behavioral_alert') not valid");
    try {
      const r = await escalate(ALICE, 1);
      assert.equal(r.failed, 1);
      assert.equal(r.failures[0].reason, 'db_error');
    } finally {
      await db.exec('alter table public.alerts drop constraint test_block_ueba');
    }
    assert.equal(await count('ueba_risk_escalations'), 0);
    assert.equal(await count('ueba_behavioral_alerts'), 0);
    assert.equal(await count('ueba_behavioral_alert_occurrences'), 0);
    // and the retry succeeds
    assert.equal((await escalate(ALICE, 1)).created, 1);
  });

  test('a malformed policy reaching the database is refused', async () => {
    const snap = await store(ALICE, 1, 30);
    const { error } = await client.rpc('ueba_escalation_record', {
      p_candidate: {
        user_id: ALICE, trigger_type: 'level_increase', to_score_id: snap.id, title: 't', summary: 's', risk_alert_min_level: 'high',
        policy: { version: 1, hash: 'a'.repeat(64), min_escalation_level: 'medium', jump_points: 0, jump_days: 3, sustained_days: 3, cooldown_hours: 24 },
      },
      p_now: dayIso(1),
    });
    assert.equal(error.code, '22023');
  });
});

describe('scope and orchestration', () => {
  test('a back-fill evaluates a past snapshot with scoreId; sustained only for the current one', async () => {
    await store(ALICE, 1, 10);
    const mid = await store(ALICE, 2, 55);
    await store(ALICE, 3, 10);
    const r = await escalate(ALICE, 3, { scoreId: mid.id, alertConfig: { riskMinLevel: 'critical' } });
    assert.equal(r.to_score_id, mid.id);
    assert.deepEqual((await escalations()).map((e) => e.trigger_type).sort(), ['level_increase', 'score_jump']);
    assert.deepEqual(await escalate(ALICE, 3, { scoreId: '00000000-0000-4000-8000-000000000000' }),
      { ok: true, evaluated: false, reason: 'score_not_found' });
    const bobs = await store(BOB, 1, 60);
    assert.equal((await escalate(ALICE, 3, { scoreId: bobs.id })).reason, 'score_not_found');
  });

  test('a configuration change starts a new history: the first snapshot under it counts as a first score', async () => {
    await store(ALICE, 1, 60);
    await store(ALICE, 2, 60, { over: { config_hash: 'b'.repeat(64) } });
    const r = await escalate(ALICE, 2);
    assert.equal(r.covered, 1);
    const e = (await escalations()).at(-1);
    assert.equal(e.from_score_id, null);
    assert.equal(e.config_hash, 'b'.repeat(64));
  });

  test('no incident is ever created; bridge rows never name anyone', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    await store(ALICE, 4, 90);
    await escalate(ALICE, 4, { alertConfig: { riskMinLevel: 'critical' } });
    assert.equal(await count('incidents'), 0);
    for (const b of await bridge()) {
      assert.ok(!/alice|acme/i.test(b.message), b.message);
      assert.equal(b.incident_id, null);
    }
  });

  test('listEscalations filters and bounds', async () => {
    await store(ALICE, 1, 30);
    await escalate(ALICE, 1);
    await store(BOB, 1, 30);
    await escalate(BOB, 1);
    assert.equal((await listEscalations(client, {})).rows.length, 2);
    assert.equal((await listEscalations(client, { userId: BOB })).rows.length, 1);
    assert.equal((await listEscalations(client, { triggerType: 'score_jump' })).rows.length, 0);
    assert.equal((await listEscalations(client, { from: dayIso(2) })).rows.length, 0);
    await assert.rejects(() => listEscalations(client, { limit: 501 }), /limit/);
    await assert.rejects(() => listEscalations(client, { triggerType: 'x' }), /triggerType/);
  });

  test('programmer errors throw before any database access', async () => {
    const boom = { from() { throw new Error('touched'); }, rpc() { throw new Error('touched'); } };
    await assert.rejects(() => evaluateUserEscalations(boom, ALICE, { policy: { jumpPoints: 0 } }), /jumpPoints/);
    await assert.rejects(() => evaluateUserEscalations(boom, ALICE, { alertConfig: { riskMinLevel: 'low' } }), /riskMinLevel/);
    await assert.rejects(() => evaluateUserEscalations(boom, ALICE, { scoreId: 'x' }), /scoreId/);
    await assert.rejects(() => evaluateUserEscalations(boom, ''), /userId/);
    await assert.rejects(() => recordEscalation(boom, { user_id: ALICE, trigger_type: 'level_increase', to_score_id: 'x', title: 't', summary: 's' }), /to_score_id/);
    await assert.rejects(() => recordEscalation(boom, { user_id: ALICE, trigger_type: 'level_increase', to_score_id: '00000000-0000-4000-8000-000000000001', title: 't', summary: 's', extra: 1 }), /unknown field/);
    await assert.rejects(() => recordEscalation(boom, { user_id: ALICE, trigger_type: 'level_increase', to_score_id: '00000000-0000-4000-8000-000000000001', title: 't', summary: 's' }, { riskAlertMinLevel: 'medium' }), /riskAlertMinLevel/);
  });
});
