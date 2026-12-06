// UEBA behavioural alerts (Phase 3) end to end on PGlite with every real
// migration: real persistence function -> Phase 2 scoreUser -> alert
// evaluation -> ueba_alert_upsert (verification, dedupe, grouping, bridge
// notification) -> ueba_alert_transition (lifecycle + audit). Synthetic users
// and values only.

const { test, describe, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const { createMigratedDb } = require('./helpers/migratedDb');
const { supabaseOverDb } = require('./helpers/uebaPersistenceDb');
const {
  evaluatePersistence,
  resolvePersistenceConfig,
  scoreUser,
  evaluateUserAlerts,
  upsertBehavioralAlert,
  transitionBehavioralAlert,
  getBehavioralAlert,
  listBehavioralAlerts,
  listAlertOccurrences,
} = require('../src/lib/ueba');

const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';
const PERSISTENCE = resolvePersistenceConfig({
  rules: { windowSeconds: 7 * 86400, minAnomalies: 3, periodSeconds: 86400, minDistinctPeriods: 2 },
});

let db;
let client;
const actors = {};
const q = async (sql, params = []) => (await db.query(sql, params)).rows;
const dayEnd = (d) => `2026-10-${String(d).padStart(2, '0')}T00:00:00.000Z`;
const at = (iso, hours = 0) => () => new Date(Date.parse(iso) + hours * 3600000);

before(async () => {
  ({ db } = await createMigratedDb());
  client = supabaseOverDb(db);
  for (const role of ['admin', 'super_admin', 'auditor', 'read_only']) {
    // eslint-disable-next-line no-await-in-loop
    const id = (await q('insert into auth.users (email) values ($1) returning id', [`${role}.triage@example.test`]))[0].id;
    // eslint-disable-next-line no-await-in-loop
    await db.query('update public.profiles set role = $1 where id = $2', [role, id]);
    actors[role] = { id, ip: '203.0.113.7' };
  }
});
after(async () => {
  await db.close();
});
beforeEach(async () => {
  await db.exec(`truncate public.ueba_behavioral_alert_occurrences, public.ueba_behavioral_alerts, public.alerts,
    public.audit_logs, public.ueba_user_risk_state, public.ueba_user_risk_scores,
    public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade`);
});

async function observe(user, activity, occurredAt, level, abs = level === 'ANOMALOUS' ? 3.6 : level === 'SUSPICIOUS' ? 2.4 : 0.4) {
  const classified = ['NORMAL', 'SUSPICIOUS', 'ANOMALOUS'].includes(level);
  return (await q(
    `insert into public.ueba_anomaly_results
       (user_id, activity_type, occurred_at, anomaly_level, primary_score, absolute_score, method,
        threshold_suspicious, threshold_anomalous, threshold_source, sample_count, reason, calculated_at)
     values ($1, $2, $3, $4, $5, $5, $6, $7, $8, $9, 30, $10, $3) returning id`,
    [user, activity, occurredAt, level, classified ? abs : null, classified ? 'zscore' : null,
      classified ? 2 : null, classified ? 3 : null, classified ? 'default' : null, classified ? null : 'no_baseline'],
  ))[0].id;
}

async function anomalousDay(user, activity, d, abs) {
  await observe(user, activity, dayEnd(d), 'ANOMALOUS', abs);
  const r = await evaluatePersistence(client, { userId: user, activityType: activity }, { config: PERSISTENCE, now: at(dayEnd(d), 2) });
  assert.equal(r.evaluated, true);
}

// The production order: score, then evaluate alerts.
async function scoreAndAlert(user, d, options = {}) {
  const s = await scoreUser(client, user, { now: at(dayEnd(d), 3) });
  assert.equal(s.ok, true, JSON.stringify(s));
  return evaluateUserAlerts(client, user, { now: at(dayEnd(d), 4), ...options });
}

const bridgeRows = () => q("select * from public.alerts where type = 'ueba_behavioral_alert' order by created_at, id");
const alertRows = () => q('select * from public.ueba_behavioral_alerts order by trigger_type, activity_type, created_at');
const count = async (table) => (await q(`select count(*)::int n from public.${table}`))[0].n;

describe('no state, no alert', () => {
  test('a user never scored is not evaluated and nothing is written', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    const r = await evaluateUserAlerts(client, ALICE, { now: at(dayEnd(5), 4) });
    assert.deepEqual(r, { ok: true, evaluated: false, reason: 'no_risk_state' });
    assert.equal(await count('ueba_behavioral_alerts'), 0);
    assert.equal(await count('alerts'), 0);
  });

  test('observed and normal: scored 0, no candidates, nothing written', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'NORMAL');
    const r = await scoreAndAlert(ALICE, 5);
    assert.equal(r.candidates, 0);
    assert.equal(await count('ueba_behavioral_alerts'), 0);
  });

  test('a single ordinary anomaly (score low, ratio 1.2) raises nothing', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS');
    const r = await scoreAndAlert(ALICE, 5);
    assert.equal(r.candidates, 0);
  });
});

describe('creation from the Phase 2 score and evidence', () => {
  test('a persistent episode at a high score: one persistent_anomaly and one risk_threshold alert', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    const r = await scoreAndAlert(ALICE, 5);
    assert.equal(r.ok, true);
    assert.equal(r.candidates, 2);
    assert.equal(r.created, 2);
    assert.equal(r.notified, 2);
    assert.equal(r.failed, 0);

    const state = (await q('select * from public.ueba_user_risk_state'))[0];
    assert.equal(state.risk_level, 'high');
    const [persistent, risk] = await alertRows();
    assert.equal(persistent.trigger_type, 'persistent_anomaly');
    assert.equal(persistent.activity_type, 'file_access');
    assert.equal(persistent.severity, 'high');
    assert.equal(persistent.status, 'open');
    const episode = (await q('select id, became_persistent_at from public.ueba_persistent_anomalies'))[0];
    assert.equal(persistent.persistence_id, episode.id);
    assert.equal(persistent.dedupe_key, `persistent:${episode.id}`);
    assert.equal(persistent.first_seen_at.toISOString(), episode.became_persistent_at.toISOString());

    assert.equal(risk.trigger_type, 'risk_threshold');
    assert.equal(risk.activity_type, '');
    assert.equal(risk.severity, 'high');
    assert.match(risk.dedupe_key, /^risk:high:2026-10-\d\dT00:00:00\.000000Z:acme\\alice$/);

    // the risk context at creation is the Phase 2 state, verbatim
    for (const a of [persistent, risk]) {
      assert.equal(a.risk_score_id, state.latest_score_id);
      assert.equal(a.risk_status, 'scored');
      assert.equal(a.risk_score, state.score);
      assert.equal(a.risk_level, state.risk_level);
      assert.equal(a.scoring_version, state.scoring_version);
      assert.equal(a.config_hash, state.config_hash);
      assert.equal(a.risk_as_of.toISOString(), state.as_of.toISOString());
      assert.ok(!a.title.includes('alice') && !a.summary.includes('alice'));
    }

    // evidence: one occurrence each, ids and numbers only
    const occ = (await listAlertOccurrences(client, persistent.id)).rows;
    assert.equal(occ.length, 1);
    assert.equal(occ[0].effect, 'created');
    assert.equal(occ[0].persistence_id, episode.id);
    assert.equal(occ[0].risk_score_id, state.latest_score_id);
    assert.equal(occ[0].details.reason, 'episode_persistent');
  });

  test('the bridge rows in public.alerts identify no one', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    await scoreAndAlert(ALICE, 5);
    const bridge = await bridgeRows();
    assert.equal(bridge.length, 2);
    const linked = new Set((await alertRows()).map((a) => a.notification_alert_id));
    for (const b of bridge) {
      assert.ok(linked.has(b.id));
      assert.equal(b.incident_id, null);
      assert.equal(b.severity, 'critical'); // high -> critical
      assert.match(b.message, /^UEBA: new high-severity behavioral alert -- review it in the UEBA console$/);
      assert.doesNotMatch(JSON.stringify(b), /alice|acme|file_access|\b57\b|\b59\b/);
    }
    assert.equal(await count('incidents'), 0, 'no incident is created for a behavioural alert');
  });

  test('an extreme anomaly: medium severity, warning bridge row, numbers in the explanation', async () => {
    const id = await observe(ALICE, 'clipboard_activity', dayEnd(5), 'ANOMALOUS', 7.5); // 2.5x
    const r = await scoreAndAlert(ALICE, 5);
    assert.equal(r.created, 1);
    const [a] = await alertRows();
    assert.equal(a.trigger_type, 'extreme_anomaly');
    assert.equal(a.severity, 'medium');
    assert.equal(a.dedupe_key, `extreme:${id}`);
    assert.equal(a.risk_level, 'medium', 'the score at creation is recorded even when it is not itself an alert');
    const occ = (await q('select * from public.ueba_behavioral_alert_occurrences'))[0];
    assert.equal(occ.anomaly_result_id, id);
    assert.deepEqual({ ratio: occ.details.ratio, factor: occ.details.extreme_factor }, { ratio: 2.5, factor: 2 });
    assert.equal((await bridgeRows())[0].severity, 'warning');
  });

  test('severity mapping of the bridge: low -> info', async () => {
    await observe(ALICE, 'clipboard_activity', dayEnd(5), 'ANOMALOUS', 7.5);
    await scoreAndAlert(ALICE, 5, { config: { extremeSeverity: 'low' } });
    assert.equal((await bridgeRows())[0].severity, 'info');
  });

  test('an episode Phase 2 no longer counts (own window expired) raises no persistent alert', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    await observe(ALICE, 'clipboard_activity', dayEnd(14), 'NORMAL');
    const r = await scoreAndAlert(ALICE, 14); // day 5 + 7-day window has passed
    assert.equal(r.candidates, 0);
    assert.equal(await count('ueba_behavioral_alerts'), 0);
  });
});

describe('deduplication, idempotency and concurrency', () => {
  test('re-evaluating the same evidence writes nothing new', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    await scoreAndAlert(ALICE, 5);
    const before = { alerts: await alertRows(), bridge: await bridgeRows(), occ: await count('ueba_behavioral_alert_occurrences') };
    for (let i = 0; i < 3; i += 1) {
      // eslint-disable-next-line no-await-in-loop
      const r = await evaluateUserAlerts(client, ALICE, { now: at(dayEnd(5), 5 + i) });
      assert.equal(r.duplicate, 2);
      assert.equal(r.created + r.grouped + r.severity_raised + r.notified, 0);
    }
    assert.deepEqual(await alertRows(), before.alerts);
    assert.deepEqual(await bridgeRows(), before.bridge);
    assert.equal(await count('ueba_behavioral_alert_occurrences'), before.occ);
  });

  test('concurrent evaluations of the same user create each alert once', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    await observe(ALICE, 'clipboard_activity', dayEnd(5), 'ANOMALOUS', 9);
    await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    const runs = await Promise.all([1, 2, 3, 4].map(() => evaluateUserAlerts(client, ALICE, { now: at(dayEnd(5), 4) })));
    const created = runs.reduce((n, r) => n + r.created, 0);
    assert.equal(created, 3);
    assert.equal(runs.reduce((n, r) => n + r.duplicate, 0), 3 * 3);
    assert.equal(await count('ueba_behavioral_alerts'), 3);
    assert.equal((await bridgeRows()).length, 3);
  });

  test('concurrent upserts of one candidate: exactly one created, the rest duplicates', async () => {
    const id = await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    const cand = { user_id: ALICE, trigger_type: 'extreme_anomaly', severity: 'medium', anomaly_result_id: id, title: 't', summary: 's', details: {} };
    const out = await Promise.all(Array.from({ length: 6 }, () => upsertBehavioralAlert(client, cand, { now: at(dayEnd(5), 4) })));
    assert.deepEqual(out.map((o) => o.outcome).sort(), ['created', 'duplicate', 'duplicate', 'duplicate', 'duplicate', 'duplicate']);
    assert.equal(new Set(out.map((o) => o.alertId)).size, 1);
  });

  test('a condition already alerted stays deduplicated after the alert is resolved', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreAndAlert(ALICE, 5);
    const [a] = await alertRows();
    await transitionBehavioralAlert(client, a.id, { action: 'resolve', resolution: 'benign', actor: actors.admin, now: at(dayEnd(5), 6) });
    const r = await evaluateUserAlerts(client, ALICE, { now: at(dayEnd(5), 7) });
    assert.equal(r.duplicate, 1);
    assert.equal(r.created, 0);
    assert.equal(await count('ueba_behavioral_alerts'), 1);
  });
});

describe('grouping while open', () => {
  test('a new extreme anomaly in the same activity is added to the open alert', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreAndAlert(ALICE, 5);
    await observe(ALICE, 'file_access', dayEnd(6), 'ANOMALOUS', 8);
    const r = await scoreAndAlert(ALICE, 6);
    assert.equal(r.grouped, 1);
    assert.equal(r.duplicate, 1);
    assert.equal(r.notified, 0, 'grouping without a severity rise does not notify');
    const [a] = await alertRows();
    assert.equal(a.occurrence_count, 2);
    assert.equal(a.first_seen_at.toISOString(), dayEnd(5));
    assert.equal(a.last_seen_at.toISOString(), dayEnd(6));
    assert.deepEqual((await listAlertOccurrences(client, a.id)).rows.map((o) => o.effect), ['grouped', 'created']);
    assert.equal((await bridgeRows()).length, 1);
  });

  test('another activity or another user is a separate alert', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await observe(ALICE, 'clipboard_activity', dayEnd(5), 'ANOMALOUS', 9);
    await observe(BOB, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreAndAlert(ALICE, 5);
    await scoreAndAlert(BOB, 5);
    const extreme = (await alertRows()).filter((a) => a.trigger_type === 'extreme_anomaly');
    assert.deepEqual(extreme.map((a) => `${a.user_id}|${a.activity_type}`).sort(), [`${ALICE}|clipboard_activity`, `${ALICE}|file_access`, `${BOB}|file_access`]);
    // two extreme anomalies in two behaviours also take Alice's Phase 2 score to high
    assert.deepEqual((await alertRows()).filter((a) => a.trigger_type === 'risk_threshold').map((a) => a.user_id), [ALICE]);
  });

  test('after the alert is closed, a new condition opens a new alert', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreAndAlert(ALICE, 5);
    const [first] = await alertRows();
    await transitionBehavioralAlert(client, first.id, { action: 'dismiss', actor: actors.admin, now: at(dayEnd(5), 6) });
    await observe(ALICE, 'file_access', dayEnd(6), 'ANOMALOUS', 8);
    const r = await scoreAndAlert(ALICE, 6);
    assert.equal(r.created, 1);
    assert.equal(await count('ueba_behavioral_alerts'), 2);
  });

  test('a rise from high to critical raises the open alert and notifies once more; it never lowers', async () => {
    for (const d of [3, 4, 5]) await anomalousDay(ALICE, 'file_access', d); // eslint-disable-line no-await-in-loop
    await scoreAndAlert(ALICE, 5);
    const riskAlert = (await alertRows()).find((a) => a.trigger_type === 'risk_threshold');
    // the user's state enters critical (as a later score would record it)
    await db.query(`update public.ueba_user_risk_state set score = 80, risk_level = 'critical', level_since = $1, as_of = $1`, [dayEnd(6)]);
    const up = await evaluateUserAlerts(client, ALICE, { now: at(dayEnd(6), 4) });
    assert.equal(up.severity_raised, 1);
    assert.equal(up.notified, 1);
    const raised = (await getBehavioralAlert(client, riskAlert.id)).alert;
    assert.equal(raised.severity, 'critical');
    assert.equal(raised.occurrence_count, 2);
    assert.equal(raised.risk_level, 'high', 'creation context is kept, not overwritten');
    const bridge = await bridgeRows();
    assert.equal(bridge.length, 3);
    assert.equal(bridge[2].message, 'UEBA: a behavioral alert was raised to critical severity -- review it in the UEBA console');
    assert.equal(raised.notification_alert_id, bridge[2].id);
    // back to high, entered anew: grouped, severity stays critical, no notification
    await db.query(`update public.ueba_user_risk_state set score = 60, risk_level = 'high', level_since = $1, as_of = $1`, [dayEnd(7)]);
    const down = await evaluateUserAlerts(client, ALICE, { now: at(dayEnd(7), 4) });
    assert.equal(down.grouped, 1);
    assert.equal(down.notified, 0);
    assert.equal((await getBehavioralAlert(client, riskAlert.id)).alert.severity, 'critical');
  });
});

describe('the database verifies every candidate against stored evidence', () => {
  test('evidence of another user, a non-ANOMALOUS row, a level the user is not at', async () => {
    const bobRow = await observe(BOB, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    const normal = await observe(ALICE, 'file_access', dayEnd(5), 'NORMAL');
    await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) }); // low
    const now = at(dayEnd(5), 4);
    const base = { user_id: ALICE, severity: 'high', title: 't', summary: 's' };
    const cases = [
      { ...base, trigger_type: 'extreme_anomaly', anomaly_result_id: bobRow },
      { ...base, trigger_type: 'extreme_anomaly', anomaly_result_id: normal },
      { ...base, trigger_type: 'extreme_anomaly', anomaly_result_id: '00000000-0000-4000-8000-000000000001' },
      { ...base, trigger_type: 'persistent_anomaly', persistence_id: '00000000-0000-4000-8000-000000000002' },
      { ...base, trigger_type: 'risk_threshold', risk_level: 'high' },
    ];
    for (const c of cases) {
      // eslint-disable-next-line no-await-in-loop
      const r = await upsertBehavioralAlert(client, c, { now });
      assert.deepEqual({ ok: r.ok, reason: r.reason }, { ok: false, reason: 'evidence_not_found' }, JSON.stringify(c));
    }
    const bad = await upsertBehavioralAlert(client, { ...base, trigger_type: 'risk_threshold', risk_level: 'medium' }, { now });
    assert.equal(bad.reason, 'invalid_candidate');
    assert.equal(await count('ueba_behavioral_alerts'), 0);
    assert.equal(await count('alerts'), 0);
  });

  test('programmer errors throw before any database access', async () => {
    const counted = supabaseOverDb(db);
    await assert.rejects(() => upsertBehavioralAlert(counted, { user_id: ALICE, trigger_type: 'x', severity: 'high' }), TypeError);
    await assert.rejects(() => upsertBehavioralAlert(counted, { user_id: ALICE, trigger_type: 'extreme_anomaly', severity: 'high', anomaly_result_id: 'no' }), TypeError);
    await assert.rejects(() => upsertBehavioralAlert(counted, { user_id: ALICE, trigger_type: 'risk_threshold', severity: 'high', note: 'x' }), /unknown field/);
    await assert.rejects(() => evaluateUserAlerts(counted, ALICE, { config: { extremeFactor: 0 } }), /extremeFactor/);
    await assert.rejects(() => evaluateUserAlerts(counted, ALICE, { riskConfig: { curveK: 0 } }), /curveK/);
    await assert.rejects(() => transitionBehavioralAlert(counted, 'nope', { action: 'dismiss', actor: actors.admin }), TypeError);
    await assert.rejects(() => transitionBehavioralAlert(counted, '00000000-0000-4000-8000-000000000001', { action: 'close', actor: actors.admin }), TypeError);
    assert.deepEqual(counted.stats, { rpcCalls: 0, upserts: 0, selects: 0 });
  });

  test('a database failure is reported, not thrown', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreUser(client, ALICE, { now: at(dayEnd(5), 3) });
    const failing = supabaseOverDb(db, { onRpc: (name) => (name === 'ueba_alert_upsert' ? { error: { message: 'boom' } } : undefined) });
    const r = await evaluateUserAlerts(failing, ALICE, { now: at(dayEnd(5), 4) });
    assert.equal(r.failed, 1);
    assert.deepEqual(r.failures, [{ trigger_type: 'extreme_anomaly', reason: 'db_error' }]);
    const noState = supabaseOverDb(db, { onSelect: () => ({ error: { message: 'down' } }) });
    assert.deepEqual(await evaluateUserAlerts(noState, ALICE, {}), { ok: false, stage: 'state', reason: 'db_error', error: 'down' });
  });
});

describe('lifecycle and audit', () => {
  async function oneAlert() {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await scoreAndAlert(ALICE, 5);
    return (await alertRows())[0];
  }
  const audits = () => q('select * from public.audit_logs order by created_at, id');
  const tr = (id, action, actor, extra = {}, h = 6) => transitionBehavioralAlert(client, id, { action, actor, now: at(dayEnd(5), h), ...extra });

  test('only admin and super_admin may change an alert; refused actors leave no trace', async () => {
    const a = await oneAlert();
    for (const role of ['auditor', 'read_only']) {
      // eslint-disable-next-line no-await-in-loop
      const r = await tr(a.id, 'acknowledge', actors[role]);
      assert.equal(r.reason, 'actor_not_permitted', role);
    }
    const ghost = await tr(a.id, 'acknowledge', { id: '00000000-0000-4000-8000-0000000000aa' });
    assert.equal(ghost.reason, 'actor_not_permitted');
    assert.equal((await getBehavioralAlert(client, a.id)).alert.status, 'open');
    assert.equal((await audits()).length, 0);
    assert.equal((await tr(a.id, 'acknowledge', actors.super_admin)).changed, true);
  });

  test('open -> acknowledged -> resolved -> reopened, each audited in the same transaction', async () => {
    const a = await oneAlert();
    const ack = await tr(a.id, 'acknowledge', actors.admin, {}, 6);
    assert.equal(ack.ok, true);
    assert.equal(ack.alert.status, 'acknowledged');
    assert.equal(ack.alert.acknowledged_by, actors.admin.id);

    const again = await tr(a.id, 'acknowledge', actors.admin, {}, 7);
    assert.deepEqual({ ok: again.ok, changed: again.changed }, { ok: true, changed: false });

    const res = await tr(a.id, 'resolve', actors.admin, { resolution: 'true_positive', note: 'Confirmed with the data owner.' }, 8);
    assert.equal(res.alert.status, 'resolved');
    assert.equal(res.alert.resolution, 'true_positive');
    assert.equal(res.alert.resolved_by, actors.admin.id);
    assert.ok(res.alert.acknowledged_at, 'acknowledgement is kept on resolve');

    const re = await tr(a.id, 'reopen', actors.super_admin, {}, 9);
    assert.equal(re.alert.status, 'open');
    for (const k of ['acknowledged_at', 'acknowledged_by', 'resolved_at', 'resolved_by', 'resolution', 'resolution_note']) {
      assert.equal(re.alert[k], null, k);
    }

    const log = await audits();
    assert.deepEqual(log.map((l) => l.action), ['ueba.alert_acknowledge', 'ueba.alert_resolve', 'ueba.alert_reopen']);
    assert.deepEqual(log.map((l) => l.actor_email), ['admin.triage@example.test', 'admin.triage@example.test', 'super_admin.triage@example.test']);
    for (const l of log) {
      assert.equal(l.target_type, 'ueba_behavioral_alert');
      assert.equal(l.target_id, a.id);
      assert.equal(l.ip_address, '203.0.113.7');
      assert.doesNotMatch(JSON.stringify([l.old_value, l.new_value]), /alice|acme/);
    }
    assert.deepEqual(log[1].old_value, { status: 'acknowledged', severity: 'medium', resolution: null });
    assert.deepEqual(log[1].new_value, { status: 'resolved', severity: 'medium', resolution: 'true_positive', resolution_note: 'Confirmed with the data owner.' });
    assert.equal(log[1].created_at.toISOString(), new Date(Date.parse(dayEnd(5)) + 8 * 3600000).toISOString());
  });

  test('resolve or dismiss directly from open; invalid moves are refused without a write', async () => {
    const a = await oneAlert();
    const d = await tr(a.id, 'dismiss', actors.admin, { note: 'Expected migration job.' });
    assert.equal(d.alert.status, 'dismissed');
    assert.equal(d.alert.resolution, null);
    for (const [action, extra] of [['acknowledge', {}], ['resolve', { resolution: 'benign' }]]) {
      // eslint-disable-next-line no-await-in-loop
      const r = await tr(a.id, action, actors.admin, extra);
      assert.equal(r.reason, 'invalid_transition', action);
    }
    assert.equal((await audits()).length, 1);
    await tr(a.id, 'reopen', actors.admin);
    const r = await tr(a.id, 'resolve', actors.admin, { resolution: 'false_positive' });
    assert.equal(r.alert.status, 'resolved');
    assert.equal(r.alert.acknowledged_at, null);
  });

  test('request validation: resolution only and always on resolve; note only on resolve/dismiss', async () => {
    const a = await oneAlert();
    assert.equal((await tr(a.id, 'resolve', actors.admin)).reason, 'invalid_request');
    assert.equal((await tr(a.id, 'acknowledge', actors.admin, { resolution: 'benign' })).reason, 'invalid_request');
    assert.equal((await tr(a.id, 'acknowledge', actors.admin, { note: 'x' })).reason, 'invalid_request');
    await assert.rejects(() => tr(a.id, 'resolve', actors.admin, { resolution: 'solved' }), TypeError);
    await assert.rejects(() => tr(a.id, 'dismiss', actors.admin, { note: 'x'.repeat(2001) }), TypeError);
    assert.equal((await tr('00000000-0000-4000-8000-0000000000ee', 'dismiss', actors.admin)).reason, 'not_found');
    assert.equal((await audits()).length, 0);
  });

  test('reopen is refused while another alert of the same group is open', async () => {
    const a = await oneAlert();
    await tr(a.id, 'resolve', actors.admin, { resolution: 'benign' });
    await observe(ALICE, 'file_access', dayEnd(6), 'ANOMALOUS', 8);
    await scoreAndAlert(ALICE, 6);
    const r = await tr(a.id, 'reopen', actors.admin, {}, 30);
    assert.equal(r.reason, 'group_already_open');
    assert.equal((await getBehavioralAlert(client, a.id)).alert.status, 'resolved');
  });

  test('the triage list filters by status, severity and user, newest activity first', async () => {
    await observe(ALICE, 'file_access', dayEnd(5), 'ANOMALOUS', 9);
    await observe(ALICE, 'clipboard_activity', dayEnd(6), 'ANOMALOUS', 9);
    await scoreAndAlert(ALICE, 6);
    const all = (await listBehavioralAlerts(client, { userId: ALICE })).rows;
    // risk_threshold (as_of day 6), clipboard (day 6), file_access (day 5); ties by insertion
    assert.deepEqual(all.map((a) => a.trigger_type).sort(), ['extreme_anomaly', 'extreme_anomaly', 'risk_threshold']);
    assert.ok(all.every((a, i) => i === 0 || all[i - 1].last_seen_at >= a.last_seen_at), 'newest activity first');
    assert.equal(all.at(-1).activity_type, 'file_access');
    await tr(all[0].id, 'dismiss', actors.admin);
    assert.equal((await listBehavioralAlerts(client, { status: ['open', 'acknowledged'] })).rows.length, 2);
    assert.equal((await listBehavioralAlerts(client, { severity: 'medium' })).rows.length, 2);
    assert.equal((await listBehavioralAlerts(client, { severity: 'critical' })).rows.length, 0);
    assert.equal((await listBehavioralAlerts(client, { userId: BOB })).rows.length, 0);
    await assert.rejects(() => listBehavioralAlerts(client, { limit: 501 }), TypeError);
  });
});
