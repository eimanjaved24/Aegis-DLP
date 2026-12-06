// UEBA user risk score (UEBA completion, Phase 2). See docs/ueba-risk-scoring.md.
//
//   scoreUser(client, userId, { asOf, now, config })
//     1. as_of: the given instant, else the user's newest stored observation
//        not later than now (the end of the latest scored local day)
//     2. evidence: loadRiskInputs (ueba_risk_inputs, migration 0052)
//     3. score:    computeUserRisk (pure)
//     4. store:    storeRiskSnapshot (ueba_risk_store, idempotent)
//
// A user with no stored observation at all is not scored and nothing is
// written ({ scored: false, reason: 'no_evidence' }): no record of risk is
// invented for someone the pipeline has never observed.
//
// Never throws for data or database conditions: failures come back as
// { ok: false, stage, reason } so a caller (the Phase 5 job) can log codes and
// retry; retrying is always safe. Bad arguments throw TypeError, including an
// invalid options.config (resolved with resolveRiskConfig before any read; a
// partial config is completed with the defaults).
// No logging here; callers log codes and counts, never user ids or values.

'use strict';

const riskConfig = require('./riskConfig');
const { computeUserRisk, familyOf } = require('./riskScore');
const { resolveLatestAsOf, loadRiskInputs } = require('./riskInputs');
const riskStore = require('./riskStore');
const { isValidId, normalizeTime, isPlainObject } = require('../contract');

function resolveNow(now) {
  const clock = now === undefined ? () => new Date() : now;
  if (typeof clock !== 'function') throw new TypeError('options.now must be a function returning a Date');
  const value = clock();
  if (!(value instanceof Date) || Number.isNaN(value.getTime())) throw new TypeError('options.now must return a valid Date');
  return { clock, nowIso: value.toISOString() };
}

async function scoreUser(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  // Normalised before any database read: a partial config is completed with
  // the defaults, an invalid one throws TypeError here (never a NaN score or
  // a misreported 'invalid_evidence'), and the stored config_hash describes
  // exactly the configuration applied.
  const config = riskConfig.resolveRiskConfig(options.config);
  const { clock, nowIso } = resolveNow(options.now);

  let asOf;
  if (options.asOf !== undefined) {
    asOf = normalizeTime(options.asOf);
    if (asOf === null) throw new TypeError('options.asOf must be a valid Date or ISO 8601 time with an offset');
    if (Date.parse(asOf) > Date.parse(nowIso)) throw new TypeError('options.asOf cannot be in the future');
  } else {
    const latest = await resolveLatestAsOf(client, userId, { notAfter: nowIso });
    if (!latest.ok) return { ok: false, stage: 'as_of', reason: latest.reason, error: latest.error };
    if (latest.asOf === null) return { ok: true, scored: false, reason: 'no_evidence' };
    asOf = latest.asOf;
  }

  const loaded = await loadRiskInputs(client, userId, { asOf, config });
  if (!loaded.ok) return { ok: false, stage: 'inputs', reason: loaded.reason, error: loaded.error };

  let snapshot;
  try {
    snapshot = computeUserRisk(loaded.inputs, config, { now: clock });
  } catch (err) {
    // The evidence came from our own function; a shape problem is reported, not thrown.
    return { ok: false, stage: 'score', reason: 'invalid_evidence', error: err.message };
  }

  const stored = await riskStore.storeRiskSnapshot(client, snapshot, { now: clock });
  if (!stored.ok) return { ok: false, stage: 'store', reason: stored.reason, error: stored.error };
  return {
    ok: true,
    scored: true,
    snapshot: stored.snapshot,
    snapshotChanged: stored.snapshotChanged,
    stateChanged: stored.stateChanged,
    previous: stored.previous,
    current: stored.current,
  };
}

module.exports = {
  ...riskConfig,
  computeUserRisk,
  familyOf,
  resolveLatestAsOf,
  loadRiskInputs,
  ...riskStore,
  scoreUser,
};
