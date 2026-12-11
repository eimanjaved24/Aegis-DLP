// Network-aware UEBA (migration 0057). See docs/network-monitoring.md,
// "Network behaviour analytics".
//
//   runNetworkUebaDay(client, day, options)   roll up, baseline, score, store,
//                                             forward, raise incidents
//   classifyNetworkObservation(...)           pure: one subject / metric / day
//   startNetworkUebaJob(client, env)          opt-in scheduler (NETWORK_UEBA_JOB_ENABLED)
//
// What it reuses, unchanged:
//   * analyzeBehavior() -> detectAnomaly() (UEBA rounds 1-2): the same
//     statistics, thresholds (z 2 / 3, robust z when configured) and the same
//     minimum of 10 baseline days;
//   * processAnomaly() (round 3): a PERSON's counted network anomaly is
//     recorded in ueba_anomaly_results with activity_type 'network:<metric>'.
//     The risk score (0052) groups activity types by the text before ':' into
//     families, so network evidence forms ONE family ('network'), capped like
//     every other -- the risk formula is not changed;
//   * the UEBA job lease (0051) and identity rule (identity.js).
//
// What it decides, and why:
//   * Network events are NOT copied into ueba_events: their volume would
//     swamp the existing per-user baselines. They are summarised per UTC day
//     (network_rollup_day) per device and per person instead.
//   * Baselines use OBSERVED days only. A day without events is missing, not
//     zero; a day whose traffic was not measured (no flow counters) has no
//     byte value. Fewer than 10 observed days: insufficient, nothing scored.
//   * Only an INCREASE counts (fewer connections is not a threat), except
//     outbound_share, where a change either way is a change of behaviour.
//     Each metric has a floor: a jump from 2 to 9 connections is not reported.
//   * Bytes received are shown, never forwarded to UEBA (a large download is
//     not risky by itself); distinct_processes and alerts are shown only
//     (alerts already raise incidents -- counting them again would double).
//   * Device anomalies at ANOMALOUS raise one incident per device, metric and
//     day (heuristic indicator, never an automatic action).
//
// No URLs, payloads or packet data exist to use; nothing here blocks anything.
'use strict';

const crypto = require('node:crypto');
const { analyzeBehavior } = require('../ueba/analyzeBehavior');
const { detectAnomaly } = require('../ueba/anomalyDetector');
const { processAnomaly } = require('../ueba/persistentAnomaly');
const { acquireLock, renewLock, releaseLock } = require('../ueba/detection/lock');

const JOB = 'network_ueba';
const MIB = 1024 * 1024;

// metric -> how it is judged. floor: the smallest observed value that can
// count; twoSided: a decrease counts too; forward: sent to UEBA for a person.
const NETWORK_METRICS = Object.freeze({
  bytes_sent: { floor: 50 * MIB, twoSided: false, forward: true, unit: 'bytes', label: 'data sent to public addresses' },
  bytes_received: { floor: 500 * MIB, twoSided: false, forward: false, unit: 'bytes', label: 'data received from public addresses' },
  outbound_share: { floor: 0, twoSided: true, forward: true, unit: 'share', label: 'share of public traffic sent out' },
  connections: { floor: 50, twoSided: false, forward: true, unit: 'count', label: 'new outbound connections' },
  distinct_destinations: { floor: 10, twoSided: false, forward: true, unit: 'count', label: 'distinct public destinations' },
  new_destinations: { floor: 5, twoSided: false, forward: true, unit: 'count', label: 'destinations never contacted before' },
  distinct_processes: { floor: 5, twoSided: false, forward: false, unit: 'count', label: 'processes using the network' },
  failed_connections: { floor: 20, twoSided: false, forward: true, unit: 'count', label: 'outbound connections that never established' },
  alerts: { floor: 1, twoSided: false, forward: false, unit: 'count', label: 'network alerts' },
});

const FLAGGED = ['SUSPICIOUS', 'ANOMALOUS'];

function fmt(value, unit) {
  if (value === null || value === undefined || !Number.isFinite(value)) return 'n/a';
  if (unit === 'bytes') {
    if (value >= 1024 * MIB) return `${(value / (1024 * MIB)).toFixed(2)} GiB`;
    if (value >= MIB) return `${(value / MIB).toFixed(1)} MiB`;
    return `${Math.round(value)} bytes`;
  }
  if (unit === 'share') return `${(value * 100).toFixed(0)}%`;
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

function dayWindow(day) {
  const start = new Date(`${day}T00:00:00.000Z`);
  const end = new Date(start.getTime() + 86400000);
  return { start: start.toISOString(), end: end.toISOString() };
}

function isoDay(date) {
  return date.toISOString().slice(0, 10);
}

function addDays(day, n) {
  return isoDay(new Date(Date.parse(`${day}T00:00:00.000Z`) + n * 86400000));
}

// One baseline-input row (network_baseline_inputs) -> the scored result.
// Pure. -> { baseline, anomaly, row | null, forward: boolean }
function classifyNetworkObservation(input, { day, now = new Date(), statisticalConfig, anomalyConfig } = {}) {
  const spec = NETWORK_METRICS[input.metric];
  if (!spec) return { baseline: null, anomaly: null, row: null, forward: false };
  const ready = input.sample_count >= 10 && input.stddev !== null && input.stddev !== undefined;
  const baseline = {
    subject_type: input.subject_type,
    subject_key: input.subject_key,
    metric: input.metric,
    status: ready ? 'ready' : 'insufficient',
    mean: ready ? input.mean : null,
    stddev: ready ? input.stddev : null,
    sample_count: input.sample_count,
    window_start: input.window_start || addDays(day, -1),
    window_end: input.window_end || addDays(day, -1),
  };
  if (!ready) return { baseline, anomaly: null, row: null, forward: false };

  const activityType = `network:${input.metric}`;
  const window = dayWindow(day);
  const baselineWindow = { start: `${input.window_start}T00:00:00.000Z`, end: dayWindow(input.window_end).end };
  const clock = () => now;
  const statistical = analyzeBehavior(
    { user_id: input.subject_key, activity_type: activityType, observed_value: input.observed, window },
    {
      user_id: input.subject_key,
      activity_type: activityType,
      baseline_mean: input.mean,
      baseline_standard_deviation: input.stddev,
      sample_count: input.sample_count,
      baseline_window: baselineWindow,
    },
    { config: statisticalConfig, now: clock },
  );
  const anomaly = detectAnomaly(statistical, { config: anomalyConfig, now: clock });
  const level = anomaly.anomaly_level;
  const direction = anomaly.deviation_direction;
  const flagged = FLAGGED.includes(level) || (level === 'ZERO_VARIANCE' && direction !== 'equal');
  let reason = null;
  if (!flagged) reason = 'not_anomalous';
  else if (!spec.twoSided && direction !== 'above') reason = 'decrease';
  else if (input.observed < spec.floor) reason = 'below_floor';
  const counted = reason === null;

  // A person's day goes to UEBA when it counts, and also when it is NORMAL (so
  // a persistence episode can recover). Not-counted flags (a decrease, a value
  // under the floor) and unclassified levels are kept here only.
  const forward = input.subject_type === 'user' && spec.forward
    && ((counted && FLAGGED.includes(level)) || level === 'NORMAL');

  if (!flagged) return { baseline, anomaly, row: null, forward };
  const score = anomaly.primary_score;
  const usual = `usual ${fmt(input.mean, spec.unit)} ± ${fmt(input.stddev, spec.unit)} over ${input.sample_count} observed days`;
  const explanation = level === 'ZERO_VARIANCE'
    ? `${spec.label}: ${fmt(input.observed, spec.unit)} on ${day}, against a constant ${fmt(input.mean, spec.unit)} on ${input.sample_count} observed days (no variance to score).`
    : `${spec.label}: ${fmt(input.observed, spec.unit)} on ${day} (${usual}; ${anomaly.method || 'z'} ${Number.isFinite(score) ? score.toFixed(1) : 'n/a'}, ${level}).`;
  const row = {
    subject_type: input.subject_type,
    subject_key: input.subject_key,
    endpoint_id: input.endpoint_id || null,
    metric: input.metric,
    observed_value: input.observed,
    baseline_mean: input.mean,
    baseline_stddev: input.stddev,
    sample_count: input.sample_count,
    z_score: anomaly.z_score,
    primary_score: Number.isFinite(score) ? score : null,
    method: anomaly.method,
    anomaly_level: level,
    direction,
    counted,
    not_counted_reason: reason,
    explanation: explanation.slice(0, 600),
  };
  return { baseline, anomaly, row, forward };
}

async function rpc(client, name, args) {
  const { data, error } = await client.rpc(name, args);
  if (error) throw new Error(`${name}: ${error.message}`);
  return data;
}

// Processes one completed UTC day. Idempotent: the roll-up is replaced, an
// anomaly is stored once, UEBA stores a result once per (user, activity, day
// end), and an incident is raised once per device anomaly.
// -> { day, metrics, baselines: { ready, insufficient }, anomalies, counted, forwarded, forwardFailures, incidents }
async function runNetworkUebaDay(client, day, options = {}) {
  const now = options.now || new Date();
  const log = options.log || (() => {});
  const metrics = await rpc(client, 'network_rollup_day', { p_day: day });
  const inputs = (await rpc(client, 'network_baseline_inputs', { p_day: day })) || [];
  const baselines = [];
  const rows = [];
  const forwards = new Map(); // `${subject}|${metric}` -> anomaly result
  for (const input of inputs) {
    const r = classifyNetworkObservation(input, { day, now, statisticalConfig: options.statisticalConfig, anomalyConfig: options.anomalyConfig });
    if (r.baseline) baselines.push(r.baseline);
    if (r.row) rows.push(r.row);
    if (r.forward) forwards.set(`${input.subject_key}|${input.metric}`, r.anomaly);
  }
  // Evidence for flagged days (top processes / destinations).
  for (const row of rows) {
    if (!row.counted) continue;
    row.evidence = await rpc(client, 'network_day_evidence', { p_subject_type: row.subject_type, p_subject_key: row.subject_key, p_day: day });
  }
  const stored = (await rpc(client, 'network_save_results', { p_day: day, p_baselines: baselines, p_anomalies: rows })) || [];

  let forwarded = 0;
  let forwardFailures = 0;
  for (const [key, anomaly] of forwards) {
    const result = await processAnomaly(client, anomaly, {
      config: options.persistenceConfig, now: () => now, sourceEventId: undefined,
    });
    if (!result.processed) {
      forwardFailures++;
      log('network_ueba_forward_failed', { reason: result.reason, stage: result.stage || null });
      continue;
    }
    forwarded++;
    const [subjectKey, metric] = [key.slice(0, key.lastIndexOf('|')), key.slice(key.lastIndexOf('|') + 1)];
    const rec = stored.find((s) => s.subject_type === 'user' && s.subject_key === subjectKey && s.metric === metric);
    if (rec) await rpc(client, 'network_mark_forwarded', { p_anomaly_id: rec.id, p_activity_type: `network:${metric}` });
  }

  let incidents = 0;
  for (const s of stored) {
    if (s.subject_type === 'device' && s.anomaly_level === 'ANOMALOUS' && s.counted && !s.incident_id) {
      const id = await rpc(client, 'network_raise_anomaly_incident', { p_anomaly_id: s.id });
      if (id) incidents++;
    }
  }
  return {
    day,
    metrics,
    baselines: {
      ready: baselines.filter((b) => b.status === 'ready').length,
      insufficient: baselines.filter((b) => b.status === 'insufficient').length,
    },
    anomalies: rows.length,
    counted: rows.filter((r) => r.counted).length,
    forwarded,
    forwardFailures,
    incidents,
  };
}

// ---------------------------------------------------------------------------
// Scheduler (opt-in)
// ---------------------------------------------------------------------------
//   NETWORK_UEBA_JOB_ENABLED            true|false, default false
//   NETWORK_UEBA_INTERVAL_SECONDS       default 3600, 300..86400
//   NETWORK_UEBA_INITIAL_DELAY_SECONDS  default 90, 0..3600
//   NETWORK_UEBA_CATCHUP_DAYS           completed days re-processed per run, default 2, 1..14
//                                       (keep it below the network retention days: a day
//                                       whose raw events were pruned would roll up smaller)
//   NETWORK_UEBA_LOCK_TTL_SECONDS       default 900, 60..86400
function intSetting(env, name, fallback, min, max) {
  const raw = env[name];
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min || n > max) throw new TypeError(`${name} must be an integer between ${min} and ${max}`);
  return n;
}

function readNetworkUebaSettings(env = process.env) {
  return {
    enabled: ['true', '1'].includes(String(env.NETWORK_UEBA_JOB_ENABLED || '').trim().toLowerCase()),
    intervalSeconds: intSetting(env, 'NETWORK_UEBA_INTERVAL_SECONDS', 3600, 300, 86400),
    initialDelaySeconds: intSetting(env, 'NETWORK_UEBA_INITIAL_DELAY_SECONDS', 90, 0, 3600),
    catchupDays: intSetting(env, 'NETWORK_UEBA_CATCHUP_DAYS', 2, 1, 14),
    lockTtlSeconds: intSetting(env, 'NETWORK_UEBA_LOCK_TTL_SECONDS', 900, 60, 86400),
  };
}

function jsonLog(event, fields) {
  console.log(JSON.stringify({ component: 'network_ueba', event, ...fields }));
}

// One run: the last `catchupDays` completed UTC days, oldest first, under the lease.
async function runNetworkUebaOnce(client, settings, { now = new Date(), owner = crypto.randomUUID(), log = jsonLog } = {}) {
  const lock = await acquireLock(client, JOB, owner, settings.lockTtlSeconds, now);
  if (!lock.acquired) {
    log(lock.error ? 'network_ueba_lock_error' : 'network_ueba_lock_held', lock.error ? { error: lock.error } : {});
    return { ran: false };
  }
  const days = [];
  try {
    const today = isoDay(now);
    for (let i = settings.catchupDays; i >= 1; i--) {
      const day = addDays(today, -i);
      try {
        const r = await runNetworkUebaDay(client, day, { now, log });
        days.push(r);
        log('network_ueba_day', r);
      } catch (err) {
        days.push({ day, error: true });
        log('network_ueba_day_failed', { day, error: err.message });
      }
      await renewLock(client, JOB, owner, settings.lockTtlSeconds, now);
    }
  } finally {
    await releaseLock(client, JOB, owner);
  }
  return { ran: true, days };
}

function startNetworkUebaJob(client, env = process.env) {
  let settings;
  try {
    settings = readNetworkUebaSettings(env);
  } catch (err) {
    jsonLog('network_ueba_not_started', { error: err.message });
    return null;
  }
  if (!settings.enabled) return null;
  let timer = null;
  let running = null;
  let stopped = false;
  const schedule = (seconds) => {
    if (stopped) return;
    timer = setTimeout(async () => {
      running = runNetworkUebaOnce(client, settings).catch((err) => jsonLog('network_ueba_run_failed', { error: err.message }));
      await running;
      running = null;
      schedule(settings.intervalSeconds);
    }, seconds * 1000);
    timer.unref();
  };
  schedule(settings.initialDelaySeconds);
  jsonLog('network_ueba_started', { interval_seconds: settings.intervalSeconds, catchup_days: settings.catchupDays });
  return {
    async stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      if (running) await running;
    },
  };
}

module.exports = {
  JOB,
  NETWORK_METRICS,
  classifyNetworkObservation,
  runNetworkUebaDay,
  runNetworkUebaOnce,
  readNetworkUebaSettings,
  startNetworkUebaJob,
};
