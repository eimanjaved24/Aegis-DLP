// UEBA behavioural alerts (UEBA completion, Phase 3).
// See docs/ueba-behavioral-alerts.md.
//
//   evaluateUserAlerts(client, userId, { now, config, riskConfig })
//     1. state:      the user's current risk state (Phase 2, 0052)
//     2. evidence:   ueba_risk_inputs at state.as_of (the same evidence the
//                    score was computed from)
//     3. candidates: evaluateAlertCandidates (pure)
//     4. store:      ueba_alert_upsert per candidate (verified, deduplicated,
//                    grouped, notified -- one transaction each)
//
// A user with no risk state yet is not evaluated (nothing is written).
// Nothing schedules this in Phase 3; the Phase 5 job calls it after scoreUser.
// Never throws for data or database conditions: { ok: false, stage, reason }
// or per-candidate failures counted in the summary. Retrying is always safe.
// Bad arguments throw TypeError. No logging here; callers log codes and
// counts, never user ids.

'use strict';

const alertConfig = require('./alertConfig');
const { evaluateAlertCandidates } = require('./alertRules');
const alertStore = require('./alertStore');
const { getRiskState, loadRiskInputs, resolveRiskConfig } = require('../risk');
const { isValidId, isPlainObject } = require('../contract');

async function evaluateUserAlerts(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  // resolved first: an invalid config throws before any database access
  const config = alertConfig.resolveAlertConfig(options.config);
  const riskConfig = resolveRiskConfig(options.riskConfig);
  const now = options.now;

  const stateResult = await getRiskState(client, userId);
  if (!stateResult.ok) return { ok: false, stage: 'state', reason: stateResult.reason, error: stateResult.error };
  const state = stateResult.state;
  if (!state) return { ok: true, evaluated: false, reason: 'no_risk_state' };

  const loaded = await loadRiskInputs(client, userId, { asOf: state.as_of, config: riskConfig });
  if (!loaded.ok) return { ok: false, stage: 'inputs', reason: loaded.reason, error: loaded.error };

  const candidates = evaluateAlertCandidates({ userId, state, inputs: loaded.inputs, config });
  const summary = {
    ok: true,
    evaluated: true,
    as_of: state.as_of,
    candidates: candidates.length,
    created: 0,
    grouped: 0,
    severity_raised: 0,
    duplicate: 0,
    notified: 0,
    failed: 0,
    failures: [],
    alert_ids: [],
  };
  for (const candidate of candidates) {
    // eslint-disable-next-line no-await-in-loop
    const r = await alertStore.upsertBehavioralAlert(client, candidate, { now });
    if (!r.ok) {
      summary.failed += 1;
      summary.failures.push({ trigger_type: candidate.trigger_type, reason: r.reason });
      continue;
    }
    summary[r.outcome] = (summary[r.outcome] || 0) + 1;
    if (r.notificationAlertId) summary.notified += 1;
    if (!summary.alert_ids.includes(r.alertId)) summary.alert_ids.push(r.alertId);
  }
  return summary;
}

module.exports = {
  ...alertConfig,
  evaluateAlertCandidates,
  ...alertStore,
  evaluateUserAlerts,
};
