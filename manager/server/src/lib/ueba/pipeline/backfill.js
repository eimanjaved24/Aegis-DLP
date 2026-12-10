// UEBA risk pipeline -- historical back-fill (UEBA completion, Phase 5).
// See docs/ueba-risk-pipeline.md.
//
//   backfillUserRisk(client, userId, { from, to, riskConfig, alertConfig, policy, now, pageSize })
//
// Re-creates the snapshots a daily run would have stored for one user, one
// evidence instant (the end of each scored local day) at a time, OLDEST
// FIRST, and carries each through the pipeline before the next:
//   score(as_of = instant) -> alerts (if that snapshot became current)
//                          -> escalation(scoreId = that snapshot)
// so every escalation compares against the snapshot before it, and Phase 3
// alerts exist before the Phase 4 escalation of the same instant looks for
// them. Processing all scores first and all escalations afterwards would
// break both.
//
// Instants older than the user's current state are history: Phase 2 never
// moves the state back, and Phase 3 evaluates only the current state, so
// those snapshots get a score and an escalation evaluation but no alert
// evaluation (reported as alerts.skipped = 'historical_snapshot').
//
// Stops at the first failing instant (a later escalation must not be decided
// against the wrong predecessor). Everything is idempotent, so running the
// same back-fill again resumes where it stopped and repeats nothing.
//
// Never throws for data or database conditions. Bad arguments throw TypeError.

'use strict';

const { runUserRiskPipeline, resolvePipelineConfig } = require('./userPipeline');
const { listBackfillInstants } = require('./progress');
const { isValidId, isPlainObject, normalizeTime } = require('../contract');

const DEFAULT_PAGE_SIZE = 100;

async function backfillUserRisk(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  const cfg = resolvePipelineConfig(options);
  const from = normalizeTime(options.from);
  const clock = options.now === undefined ? () => new Date() : options.now;
  if (typeof clock !== 'function') throw new TypeError('options.now must be a function returning a Date');
  const nowIso = clock().toISOString();
  const to = options.to === undefined ? nowIso : normalizeTime(options.to);
  if (from === null) throw new TypeError('from must be an ISO 8601 time with an offset');
  if (to === null) throw new TypeError('to must be an ISO 8601 time with an offset');
  if (Date.parse(to) <= Date.parse(from)) throw new TypeError('to must be after from');
  if (Date.parse(to) - Date.parse(from) > 366 * 86400000) throw new TypeError('the back-fill range may not exceed 366 days');
  const pageSize = options.pageSize === undefined ? DEFAULT_PAGE_SIZE : options.pageSize;
  if (!Number.isInteger(pageSize) || pageSize < 1 || pageSize > 400) throw new TypeError('pageSize must be an integer from 1 to 400');
  // scoreUser refuses an as_of in the future; never ask for one.
  const upTo = Date.parse(to) > Date.parse(nowIso) ? nowIso : to;

  const summary = {
    ok: true,
    instants: 0,
    processed: 0,
    current: 0,
    historical: 0,
    snapshots_changed: 0,
    escalations_recorded: 0,
    alerts_created: 0,
    stopped_at: null,
    failure: null,
  };
  // Pages of instants, oldest first, until the range is exhausted.
  let pageFrom = from;
  for (;;) {
    // eslint-disable-next-line no-await-in-loop
    const listed = await listBackfillInstants(client, userId, { from: pageFrom, to: upTo, limit: pageSize });
    if (!listed.ok) {
      return { ...summary, ok: false, stage: 'instants', reason: listed.reason, error: listed.error, failure: { stage: 'instants', reason: listed.reason } };
    }
    summary.instants += listed.instants.length;
    for (const instant of listed.instants) {
      // eslint-disable-next-line no-await-in-loop
      const r = await runUserRiskPipeline(client, userId, { ...cfg, asOf: instant, now: options.now, recover: false });
      if (!r.ok) {
        summary.ok = false;
        summary.stopped_at = instant;
        summary.failure = { stage: r.stage, reason: r.reason };
        return summary;
      }
      summary.processed += 1;
      if (r.outcome !== 'completed') continue;
      if (r.current) summary.current += 1; else summary.historical += 1;
      if (r.snapshot_changed) summary.snapshots_changed += 1;
      if (r.escalation && Number.isInteger(r.escalation.recorded)) summary.escalations_recorded += r.escalation.recorded;
      if (r.alerts && Number.isInteger(r.alerts.created)) summary.alerts_created += r.alerts.created;
    }
    if (!listed.more || listed.instants.length === 0) break;
    pageFrom = new Date(Date.parse(listed.instants[listed.instants.length - 1]) + 1).toISOString();
  }
  return summary;
}

module.exports = { backfillUserRisk, DEFAULT_PAGE_SIZE };
