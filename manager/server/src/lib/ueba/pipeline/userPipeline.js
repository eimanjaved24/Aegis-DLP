// UEBA risk pipeline -- one user, all three engines (UEBA completion, Phase 5).
// See docs/ueba-risk-pipeline.md.
//
//   runUserRiskPipeline(client, userId, { riskConfig, alertConfig, policy, now, asOf, recover })
//
// Order (fixed; each stage only runs when the previous one succeeded):
//   0. recover (default on, not with asOf): if the user's current snapshot was
//      never carried through every stage (progress row missing or pointing at
//      another snapshot / revision), evaluate alerts and escalation for THAT
//      snapshot first, so an interrupted run never loses its transition
//      before a newer snapshot replaces it. Reported as `recovered` and
//      `recovery` (its own counts). Without a progress row (a direct call,
//      outside the job) this re-evaluation always runs; it is idempotent.
//   1. score      Phase 2 scoreUser (asOf: the given instant, else the latest
//                 observation). Stores the snapshot; idempotent.
//   2. alerts     Phase 3 evaluateUserAlerts -- only when the snapshot just
//                 stored IS the user's current state. Phase 3 evaluates the
//                 current state by design, so an older (back-filled) snapshot
//                 cannot be alert-evaluated; it is reported, not forced.
//   3. escalation Phase 4 evaluateUserEscalations with scoreId = the stored
//                 snapshot (exactly the snapshot scored, even if another
//                 writer has moved the state since).
//
// Alerts run before escalation so that an escalation Phase 3 already covers
// can link to the risk_threshold alert (Phase 4 `covered`).
//
// Every stage is idempotent and serialised per user in the database (advisory
// locks in 0052-0054), so a retry after any partial failure repeats nothing.
// In this process, runs for the same user are additionally queued one after
// another (the job and the back-fill share this module).
//
// Never throws for data or database conditions:
//   { ok: true, outcome: 'completed' | 'no_evidence', ... }
//   { ok: false, stage: 'recover' | 'score' | 'alerts' | 'escalation', reason }
// Bad arguments throw TypeError before any database access. No logging and
// no user ids in results beyond what the caller passed in.

'use strict';

const { scoreUser, getRiskState, resolveRiskConfig, SCORES_TABLE } = require('../risk');
const { evaluateUserAlerts, resolveAlertConfig } = require('../alerts');
const { evaluateUserEscalations, resolveEscalationPolicy } = require('../escalation');
const { getProgress } = require('./progress');
const { isValidId, isPlainObject, normalizeTime } = require('../contract');

// ---------------------------------------------------------------------
// Per-user queue (in process). Different users never wait for each other.
// ---------------------------------------------------------------------
const queues = new Map();

function withUserQueue(userId, fn) {
  const previous = queues.get(userId) || Promise.resolve();
  const run = previous.then(fn, fn);
  const tail = run.then(() => undefined, () => undefined);
  queues.set(userId, tail);
  tail.then(() => { if (queues.get(userId) === tail) queues.delete(userId); });
  return run;
}

function alertCounts(r) {
  return {
    candidates: r.candidates, created: r.created, grouped: r.grouped,
    severity_raised: r.severity_raised, duplicate: r.duplicate, notified: r.notified,
  };
}

function escalationCounts(r) {
  return {
    candidates: r.candidates, recorded: r.recorded, duplicate: r.duplicate, created: r.created,
    grouped: r.grouped, severity_raised: r.severity_raised, covered: r.covered,
    suppressed: r.suppressed, none: r.none, notified: r.notified,
  };
}

// Failures reported by the engines carry codes only (trigger type + reason).
function stageFailure(stage, r) {
  if (!r.ok) return { ok: false, stage, reason: r.reason || 'failed', error: r.error };
  return { ok: false, stage, reason: 'candidate_failed', failures: r.failures.map((f) => ({ trigger_type: f.trigger_type, reason: f.reason })) };
}

async function alertsThenEscalation(client, userId, scoreId, cfg, now) {
  const alerts = await evaluateUserAlerts(client, userId, { config: cfg.alertConfig, riskConfig: cfg.riskConfig, now });
  if (!alerts.ok || alerts.failed > 0) return { failed: stageFailure('alerts', alerts) };
  const escalation = await evaluateUserEscalations(client, userId, {
    policy: cfg.policy, alertConfig: cfg.alertConfig, scoreId, now,
  });
  if (!escalation.ok || escalation.failed > 0) return { failed: stageFailure('escalation', escalation) };
  return { alerts, escalation };
}

async function snapshotRevision(client, scoreId) {
  const { data, error } = await client.from(SCORES_TABLE).select('id,revision').eq('id', scoreId).limit(1);
  if (error) return { ok: false, error: error.message };
  return { ok: true, revision: Array.isArray(data) && data.length > 0 ? data[0].revision : null };
}

// Stage 0: finish a snapshot an earlier run stored but did not carry through.
async function recoverUnfinished(client, userId, cfg, now) {
  const [stateResult, progressResult] = await Promise.all([getRiskState(client, userId), getProgress(client, userId)]);
  if (!stateResult.ok) return { failed: { ok: false, stage: 'recover', reason: stateResult.reason, error: stateResult.error } };
  if (!progressResult.ok) return { failed: { ok: false, stage: 'recover', reason: progressResult.reason, error: progressResult.error } };
  const state = stateResult.state;
  if (!state) return { recovered: false };
  const progress = progressResult.progress;
  if (progress && progress.score_id === state.latest_score_id) {
    const rev = await snapshotRevision(client, state.latest_score_id);
    if (!rev.ok) return { failed: { ok: false, stage: 'recover', reason: 'db_error', error: rev.error } };
    if (rev.revision === progress.score_revision) return { recovered: false };
  }
  const r = await alertsThenEscalation(client, userId, state.latest_score_id, cfg, now);
  if (r.failed) return { failed: { ...r.failed, stage: 'recover', failed_stage: r.failed.stage } };
  return {
    recovered: true,
    recovery: {
      score_id: state.latest_score_id,
      alerts: alertCounts(r.alerts),
      escalation: r.escalation.evaluated ? escalationCounts(r.escalation) : { skipped: r.escalation.reason },
    },
  };
}

async function runPipeline(client, userId, cfg, options) {
  let recovered = false;
  let recovery = null;
  if (options.recover) {
    const rec = await recoverUnfinished(client, userId, cfg, options.now);
    if (rec.failed) return rec.failed;
    recovered = rec.recovered;
    recovery = rec.recovery || null;
  }

  // 1. score
  const scoreOptions = { config: cfg.riskConfig };
  if (options.now !== undefined) scoreOptions.now = options.now;
  if (options.asOf !== undefined) scoreOptions.asOf = options.asOf;
  const scored = await scoreUser(client, userId, scoreOptions);
  if (!scored.ok) return { ok: false, stage: 'score', reason: scored.reason, error: scored.error, score_stage: scored.stage };
  if (!scored.scored) return { ok: true, outcome: 'no_evidence', recovered, recovery };

  const snapshot = scored.snapshot;
  const isCurrent = Boolean(scored.current && scored.current.latest_score_id === snapshot.id);

  // 2. alerts (current snapshot only), 3. escalation
  let alerts = null;
  if (isCurrent) {
    alerts = await evaluateUserAlerts(client, userId, { config: cfg.alertConfig, riskConfig: cfg.riskConfig, now: options.now });
    if (!alerts.ok || alerts.failed > 0) return { ...stageFailure('alerts', alerts), score_id: snapshot.id };
  }
  const escalation = await evaluateUserEscalations(client, userId, {
    policy: cfg.policy, alertConfig: cfg.alertConfig, scoreId: snapshot.id, now: options.now,
  });
  if (!escalation.ok || escalation.failed > 0) return { ...stageFailure('escalation', escalation), score_id: snapshot.id };

  return {
    ok: true,
    outcome: 'completed',
    recovered,
    recovery,
    score_id: snapshot.id,
    score_revision: snapshot.revision,
    as_of: snapshot.as_of,
    status: snapshot.status,
    snapshot_changed: scored.snapshotChanged,
    state_changed: scored.stateChanged,
    current: isCurrent,
    alerts: alerts ? alertCounts(alerts) : { skipped: 'historical_snapshot' },
    escalation: escalation.evaluated ? escalationCounts(escalation) : { skipped: escalation.reason },
  };
}

// cfg: { riskConfig, alertConfig, policy } -- each resolved here (partial
// objects completed with defaults; invalid throws TypeError).
function resolvePipelineConfig(options = {}) {
  return {
    riskConfig: resolveRiskConfig(options.riskConfig),
    alertConfig: resolveAlertConfig(options.alertConfig),
    policy: resolveEscalationPolicy(options.policy),
  };
}

async function runUserRiskPipeline(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  const cfg = resolvePipelineConfig(options);
  if (options.asOf !== undefined && normalizeTime(options.asOf) === null) {
    throw new TypeError('options.asOf must be a valid Date or ISO 8601 time with an offset');
  }
  if (options.now !== undefined && typeof options.now !== 'function') throw new TypeError('options.now must be a function returning a Date');
  const recover = options.recover === undefined ? options.asOf === undefined : options.recover === true;
  return withUserQueue(userId, () => runPipeline(client, userId, cfg, { now: options.now, asOf: options.asOf, recover }));
}

module.exports = { runUserRiskPipeline, resolvePipelineConfig };
