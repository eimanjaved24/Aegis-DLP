// TEST FIXTURES ONLY. Never import this from src/.
//
// Synthetic UEBA evidence for the Phase 5 pipeline tests: anomaly rows and
// real persistence evaluations on a PGlite database with every migration.
// All users and values are invented.

'use strict';

const assert = require('node:assert/strict');
const { evaluatePersistence, resolvePersistenceConfig } = require('../../src/lib/ueba');

const ALICE = 'acme\\alice';
const BOB = 'acme\\bob';
const CAROL = 'acme\\carol';
const PERSISTENCE = resolvePersistenceConfig({
  rules: { windowSeconds: 7 * 86400, minAnomalies: 3, periodSeconds: 86400, minDistinctPeriods: 2 },
});

const dayEnd = (d) => `2026-10-${String(d).padStart(2, '0')}T00:00:00.000Z`;
const at = (iso, hours = 0) => () => new Date(Date.parse(iso) + hours * 3600000);

const TRUNCATE_ALL = `truncate public.ueba_risk_pipeline_progress, public.ueba_job_locks,
  public.ueba_risk_escalations, public.ueba_behavioral_alert_occurrences, public.ueba_behavioral_alerts,
  public.alerts, public.audit_logs, public.ueba_user_risk_state, public.ueba_user_risk_scores,
  public.ueba_persistent_anomaly_members, public.ueba_persistent_anomalies, public.ueba_anomaly_results cascade`;

function fixtures(db, client) {
  const q = async (sql, params = []) => (await db.query(sql, params)).rows;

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

  // One ANOMALOUS observation of `activity` on day d, then the real
  // persistence evaluation, as the daily detection job does it.
  async function anomalousDay(user, activity, d, abs) {
    await observe(user, activity, dayEnd(d), 'ANOMALOUS', abs);
    const r = await evaluatePersistence(client, { userId: user, activityType: activity }, { config: PERSISTENCE, now: at(dayEnd(d), 2) });
    assert.equal(r.evaluated, true);
  }

  async function normalDay(user, activity, d) {
    await observe(user, activity, dayEnd(d), 'NORMAL');
  }

  // A user who escalates over days 3..5: one file_access anomaly a day
  // (persistent from day 5) plus a clipboard anomaly on day 4.
  async function escalatingUser(user, days = [3, 4, 5]) {
    for (const d of days) {
      // eslint-disable-next-line no-await-in-loop
      await anomalousDay(user, 'file_access', d);
      // eslint-disable-next-line no-await-in-loop
      if (d === 4) await anomalousDay(user, 'clipboard_activity', d, 7);
    }
  }

  const count = async (table, where = '') => (await q(`select count(*)::int n from public.${table} ${where}`))[0].n;

  // Everything the pipeline writes, for "nothing was duplicated" checks.
  async function footprint() {
    return {
      scores: await count('ueba_user_risk_scores'),
      escalations: await count('ueba_risk_escalations'),
      alerts: await count('ueba_behavioral_alerts'),
      occurrences: await count('ueba_behavioral_alert_occurrences'),
      notifications: await count('alerts', "where type = 'ueba_behavioral_alert'"),
      incidents: await count('incidents'),
    };
  }

  async function createActor(role) {
    const id = (await q('insert into auth.users (email) values ($1) returning id', [`${role}.${Math.random().toString(36).slice(2)}@example.test`]))[0].id;
    await db.query('update public.profiles set role = $1 where id = $2', [role, id]);
    return id;
  }

  return { q, observe, anomalousDay, normalDay, escalatingUser, count, footprint, createActor };
}

module.exports = { ALICE, BOB, CAROL, PERSISTENCE, dayEnd, at, TRUNCATE_ALL, fixtures };
