// UEBA completion, Phase 5: the scheduled risk pipeline job.
// See docs/ueba-risk-pipeline.md and master plan section 15.
//
// Runs, per user that needs it, the three existing engines in a fixed order:
//   Phase 2 scoreUser -> Phase 3 evaluateUserAlerts -> Phase 4 evaluateUserEscalations
// (lib/ueba/pipeline/userPipeline.js). Same conventions as the daily
// detection job (detection/scheduler.js): opt-in *_ENABLED variable,
// setTimeout/unref, database lease (migration 0051, job 'ueba_risk_scoring'),
// bounded batches, JSON log lines with codes and counts only, graceful stop.
//
// Environment (all optional):
//   UEBA_RISK_JOB_ENABLED             true|false, default false
//   UEBA_RISK_INTERVAL_SECONDS        default 3600 (master plan section 15), 60..86400
//   UEBA_RISK_INITIAL_DELAY_SECONDS   default 45, 0..3600 (as the detection job)
//   UEBA_RISK_USER_BATCH              users per batch, default 25 (1..500)
//   UEBA_RISK_MAX_BATCHES             batches per run, default 4 (1..100)
//   UEBA_RISK_LOCK_TTL_SECONDS        lease length, default 900 (60..86400)
//   UEBA_RISK_STOP_TIMEOUT_SECONDS    wait for a run on shutdown, default 30
// plus the engines' own variables (UEBA_RISK_* scoring settings,
// UEBA_ALERT_*, UEBA_RISK_ESCALATION_POLICY). Invalid settings never crash
// the manager: the job is not started and why is logged.
//
// What one run does
//   1. takes the lease; a held lease is a normal, logged skip;
//   2. asks the database which users need a run (ueba_risk_pipeline_candidates:
//      new or changed evidence since the user's watermark, a snapshot not yet
//      carried through every stage, or a state scored under another
//      configuration than the active one), in bounded batches;
//   3. runs the pipeline per user; a user's failure is counted and that user
//      is retried next run (its progress is not advanced), the others go on;
//   4. records progress for each completed user, renews the lease between
//      batches, releases it at the end.
//
// No decay pass: an inactive user is not re-scored (Phase 2 behaviour, see
// "Inactive users" in docs/ueba-risk-scoring.md). Recovery: nothing is kept
// in this process; restarts and failures are recovered by the next run.

'use strict';

const crypto = require('node:crypto');
const { acquireLock, renewLock, releaseLock } = require('../detection/lock');
const { loadRiskConfigFromEnv, resolveRiskConfig, configHash } = require('./riskConfig');
const { getActiveSettings } = require('./riskSettings');
const { missingTable } = require('./deviceContext');
const { loadAlertConfigFromEnv } = require('../alerts/alertConfig');
const { loadEscalationPolicyFromEnv } = require('../escalation/escalationPolicy');
const { runUserRiskPipeline } = require('../pipeline/userPipeline');
const { listCandidates, markProgress } = require('../pipeline/progress');

const JOB = 'ueba_risk_scoring';
// Rows created by a transaction that began before a candidate scan but
// committed after it carry an earlier created_at; the watermark is lowered by
// this margin so they are not missed. Re-processing is idempotent.
const WATERMARK_OVERLAP_SECONDS = 300;
// Users examined per candidate call (most are not candidates).
const MAX_SCAN = 2000;

function intSetting(env, name, fallback, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw new TypeError(`${name} must be an integer between ${min} and ${max}`);
  }
  return n;
}

function flag(env, name) {
  return ['true', '1'].includes(String(env[name] || '').trim().toLowerCase());
}

function readRiskJobSettings(env = process.env) {
  return {
    enabled: flag(env, 'UEBA_RISK_JOB_ENABLED'),
    intervalSeconds: intSetting(env, 'UEBA_RISK_INTERVAL_SECONDS', 3600, 60, 86400),
    initialDelaySeconds: intSetting(env, 'UEBA_RISK_INITIAL_DELAY_SECONDS', 45, 0, 3600),
    userBatch: intSetting(env, 'UEBA_RISK_USER_BATCH', 25, 1, 500),
    maxBatches: intSetting(env, 'UEBA_RISK_MAX_BATCHES', 4, 1, 100),
    lockTtlSeconds: intSetting(env, 'UEBA_RISK_LOCK_TTL_SECONDS', 900, 60, 86400),
    stopTimeoutSeconds: intSetting(env, 'UEBA_RISK_STOP_TIMEOUT_SECONDS', 30, 1, 600),
  };
}

// Engine configuration from the environment; throws on any invalid value.
function loadPipelineConfigFromEnv(env = process.env) {
  return {
    riskConfig: loadRiskConfigFromEnv(env),
    alertConfig: loadAlertConfigFromEnv(env),
    policy: loadEscalationPolicyFromEnv(env),
  };
}

// The same, with the behaviour thresholds an administrator saved (if any).
// Unreadable settings are an error: falling back would silently move thresholds.
async function loadPipelineConfig(client, env = process.env) {
  const config = loadPipelineConfigFromEnv(env);
  let active;
  try {
    active = await getActiveSettings(client);
  } catch (err) {
    if (missingTable(err)) return config; // 0064 not applied: environment only, as before
    throw err;
  }
  if (!active.settings.behaviour) return config;
  return { ...config, riskConfig: resolveRiskConfig({ ...config.riskConfig, levels: active.resolved.behaviour }) };
}

function jsonLogger(sink = console) {
  return (level, event, fields = {}) => {
    const line = `[ueba-risk-job] ${JSON.stringify({ event, ...fields })}`;
    if (level === 'error') sink.error(line); else sink.log(line);
  };
}

// deps (optional, for tests): now() -> Date, owner, log, timers, pipeline, overlapSeconds
function createRiskJob(client, settings, config, deps = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  const clock = deps.now || (() => new Date());
  const owner = deps.owner || `${process.pid}-${crypto.randomUUID()}`;
  const log = deps.log || jsonLogger();
  const timers = deps.timers || { setTimeout, clearTimeout };
  const pipeline = deps.pipeline || runUserRiskPipeline;
  const overlapSeconds = deps.overlapSeconds === undefined ? WATERMARK_OVERLAP_SECONDS : deps.overlapSeconds;
  // re-read every cycle when deps.loadConfig is given, so saved thresholds apply without a restart
  let current = config;

  const state = { running: false, stopping: false, runs: 0, consecutiveFailures: 0, lastResult: null };
  let timer = null;
  let inFlight = null;
  let started = false;

  async function processUser(userId, checkpoint, summary) {
    let r;
    try {
      r = await pipeline(client, userId, { ...current, now: clock });
    } catch (err) {
      r = { ok: false, stage: 'unexpected', reason: 'unexpected_failure' };
    }
    if (!r.ok) {
      summary.users_failed += 1;
      const key = `${r.stage}:${r.reason}`;
      summary.failure_codes[key] = (summary.failure_codes[key] || 0) + 1;
      return;
    }
    const marked = await markProgress(client, userId, {
      outcome: r.outcome,
      scoreId: r.outcome === 'completed' ? r.score_id : null,
      checkedAt: checkpoint,
      now: clock(),
    });
    if (!marked.ok) {
      // The work is done and idempotent; the user is simply processed again next run.
      summary.progress_failed += 1;
    }
    summary.users_completed += 1;
    if (r.outcome === 'no_evidence') summary.no_evidence += 1;
    if (r.recovered) summary.recovered += 1;
    if (r.snapshot_changed) summary.snapshots_changed += 1;
    for (const part of [r, r.recovery]) {
      if (!part) continue;
      if (part.alerts && Number.isInteger(part.alerts.created)) summary.alerts_created += part.alerts.created;
      if (part.escalation && Number.isInteger(part.escalation.recorded)) summary.escalations_recorded += part.escalation.recorded;
    }
  }

  async function cycle() {
    const startedAt = clock();
    if (deps.loadConfig) {
      try {
        current = await deps.loadConfig();
      } catch (err) {
        log('error', 'settings_unavailable', { reason: 'configuration_unreadable' });
        return { status: 'failed', reason: 'settings_unavailable', cycle_failed: true };
      }
    }
    const activeConfigHash = configHash(current.riskConfig);
    const lock = await acquireLock(client, JOB, owner, settings.lockTtlSeconds);
    if (lock.error) {
      log('error', 'lock_unavailable', { reason: 'database_error' });
      return { status: 'failed', reason: 'lock_unavailable', cycle_failed: true };
    }
    if (!lock.acquired) {
      log('log', 'run_skipped', { reason: 'lock_held' });
      return { status: 'skipped', reason: 'lock_held' };
    }

    const summary = {
      status: 'completed', batches: 0, candidates: 0, users_completed: 0, users_failed: 0,
      no_evidence: 0, recovered: 0, snapshots_changed: 0, alerts_created: 0, escalations_recorded: 0,
      progress_failed: 0, failure_codes: {}, drained: false, lease_lost: false,
    };
    let cycleFailed = false;
    try {
      let after = null;
      for (let b = 0; b < settings.maxBatches; b += 1) {
        if (state.stopping) { summary.status = 'interrupted'; break; }
        // eslint-disable-next-line no-await-in-loop
        const page = await listCandidates(client, {
          after, limit: settings.userBatch, maxScan: MAX_SCAN, overlapSeconds, configHash: activeConfigHash,
        });
        summary.batches += 1;
        if (!page.ok) {
          cycleFailed = true;
          summary.status = 'failed';
          summary.reason = 'candidates_unavailable';
          break;
        }
        summary.candidates += page.users.length;
        for (const userId of page.users) {
          if (state.stopping) { summary.status = 'interrupted'; break; }
          // eslint-disable-next-line no-await-in-loop
          await processUser(userId, page.checkpoint, summary);
        }
        if (summary.status === 'interrupted') break;
        if (!page.more) { summary.drained = true; break; }
        after = page.nextAfter;
        // eslint-disable-next-line no-await-in-loop
        const renewed = await renewLock(client, JOB, owner, settings.lockTtlSeconds);
        if (!renewed.renewed) {
          summary.lease_lost = true;
          summary.status = 'lease_lost';
          cycleFailed = Boolean(renewed.error);
          break;
        }
      }
    } catch (err) {
      cycleFailed = true;
      summary.status = 'failed';
      summary.reason = 'unexpected_failure';
      log('error', 'run_failed', { reason: 'unexpected_failure' });
    } finally {
      const released = await releaseLock(client, JOB, owner);
      if (released.error) log('error', 'lock_release_failed', { reason: 'database_error' });
    }
    summary.duration_ms = clock().getTime() - startedAt.getTime();
    summary.cycle_failed = cycleFailed;
    log(summary.users_failed > 0 || cycleFailed ? 'error' : 'log', 'run_done', {
      status: summary.status, batches: summary.batches, candidates: summary.candidates,
      completed: summary.users_completed, failed: summary.users_failed, failure_codes: summary.failure_codes,
      no_evidence: summary.no_evidence, recovered: summary.recovered, snapshots_changed: summary.snapshots_changed,
      alerts_created: summary.alerts_created, escalations_recorded: summary.escalations_recorded,
      progress_failed: summary.progress_failed, drained: summary.drained, duration_ms: summary.duration_ms,
    });
    return summary;
  }

  // One run. Never throws. Overlap (same process or another worker) is a skip.
  async function runOnce() {
    if (state.stopping) return { status: 'skipped', reason: 'stopping' };
    if (inFlight) return { status: 'skipped', reason: 'already_running' };
    state.running = true;
    state.runs += 1;
    inFlight = cycle().catch(() => ({ status: 'failed', reason: 'unexpected_failure', cycle_failed: true }));
    try {
      const result = await inFlight;
      if (result.status !== 'skipped') state.consecutiveFailures = result.cycle_failed ? state.consecutiveFailures + 1 : 0;
      state.lastResult = result;
      return result;
    } finally {
      inFlight = null;
      state.running = false;
    }
  }

  function nextDelayMs() {
    return settings.intervalSeconds * 1000 * Math.min(2 ** state.consecutiveFailures, 8);
  }

  function schedule(delayMs) {
    if (state.stopping) return;
    timer = timers.setTimeout(async () => {
      timer = null;
      await runOnce();
      schedule(nextDelayMs());
    }, delayMs);
    if (timer && timer.unref) timer.unref();
  }

  function start() {
    if (started) return;
    started = true;
    schedule(settings.initialDelaySeconds * 1000);
  }

  async function stop(timeoutMs = settings.stopTimeoutSeconds * 1000) {
    state.stopping = true;
    if (timer) { timers.clearTimeout(timer); timer = null; }
    if (!inFlight) return { stopped: true, forced: false };
    let waiting;
    const timedOut = new Promise((resolve) => { waiting = setTimeout(() => resolve('timeout'), timeoutMs); });
    const outcome = await Promise.race([inFlight.then(() => 'done'), timedOut]);
    clearTimeout(waiting);
    if (outcome === 'timeout') {
      log('error', 'stop_timeout', { waited_ms: timeoutMs });
      return { stopped: true, forced: true };
    }
    return { stopped: true, forced: false };
  }

  return { runOnce, start, stop, state, owner };
}

// Returns a job handle, or null when not enabled or not safely startable.
// Never throws.   deps: { env, log, now, timers, pipeline }
function startUebaRiskJob(supabase, deps = {}) {
  const env = deps.env || process.env;
  const log = deps.log || jsonLogger();
  let settings;
  try {
    settings = readRiskJobSettings(env);
  } catch (err) {
    log('error', 'not_started', { reason: 'invalid_setting', detail: err.message });
    return null;
  }
  if (!settings.enabled) {
    log('log', 'disabled', { hint: 'set UEBA_RISK_JOB_ENABLED=true after applying migrations 0052-0055' });
    return null;
  }
  let config;
  try {
    config = loadPipelineConfigFromEnv(env);
  } catch (err) {
    log('error', 'not_started', { reason: 'invalid_ueba_configuration', detail: err.message });
    return null;
  }
  // Operational dependencies (master plan section 15, R5). Warnings, not refusals.
  if (!flag(env, 'UEBA_DETECTION_JOB_ENABLED')) {
    log('error', 'warning', { code: 'detection_job_disabled', message: 'UEBA_DETECTION_JOB_ENABLED is off: no new anomaly results are produced, so scores do not change' });
  }
  if (!flag(env, 'UEBA_PERSISTENCE_SWEEPER_ENABLED')) {
    log('error', 'warning', { code: 'persistence_sweeper_disabled', message: 'UEBA_PERSISTENCE_SWEEPER_ENABLED is off: scores are unaffected (episode expiry is applied at as_of), but episode status (RECOVERED/EXPIRED) is only updated when the activity is observed again' });
  }
  const job = createRiskJob(supabase, settings, config, {
    now: deps.now, log, timers: deps.timers, pipeline: deps.pipeline, owner: deps.owner,
    loadConfig: () => loadPipelineConfig(supabase, env),
  });
  job.start();
  log('log', 'started', {
    interval_seconds: settings.intervalSeconds, user_batch: settings.userBatch, max_batches: settings.maxBatches,
    config_hash: configHash(config.riskConfig),
  });
  return job;
}

module.exports = {
  JOB,
  WATERMARK_OVERLAP_SECONDS,
  readRiskJobSettings,
  loadPipelineConfigFromEnv,
  loadPipelineConfig,
  createRiskJob,
  startUebaRiskJob,
};
