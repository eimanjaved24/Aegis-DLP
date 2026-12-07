// UEBA behavioural risk escalation (UEBA completion, Phase 4).
// See docs/ueba-risk-escalation.md.
//
//   evaluateUserEscalations(client, userId, { now, policy, alertConfig, scoreId })
//     1. to:         the snapshot named by scoreId, else the user's current
//                    snapshot (ueba_user_risk_state.latest_score_id)
//     2. from:       the user's latest snapshot under the same config_hash
//                    with an earlier as_of (none for a first score)
//     3. candidates: evaluateEscalationCandidates (pure)
//     4. record:     ueba_escalation_record per candidate (verified,
//                    append-only, deduplicated, cooldown, risk_escalation
//                    alert -- one transaction each)
//
// Nothing schedules this in Phase 4; the Phase 5 job calls it after
// scoreUser and evaluateUserAlerts (alerts first, so an escalation that
// Phase 3's risk_threshold alert covers can link to it). A back-fill calls it
// once per stored snapshot with scoreId.
// Never throws for data or database conditions: { ok: false, stage, reason }
// or per-candidate failures counted in the summary. Retrying is always safe.
// Bad arguments throw TypeError. No logging here; callers log codes and
// counts, never user ids.

'use strict';

const escalationPolicy = require('./escalationPolicy');
const { evaluateEscalationCandidates } = require('./escalationRules');
const escalationStore = require('./escalationStore');
const { resolveAlertConfig } = require('../alerts/alertConfig');
const { getRiskState, SCORES_TABLE, SCORE_COLUMNS } = require('../risk');
const { isValidId, isPlainObject } = require('../contract');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const COLUMNS = SCORE_COLUMNS.filter((c) => c !== 'components').join(',');

async function loadSnapshot(client, userId, scoreId) {
  const { data, error } = await client.from(SCORES_TABLE).select(COLUMNS).eq('id', scoreId).eq('user_id', userId).limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, snapshot: Array.isArray(data) && data.length > 0 ? data[0] : null };
}

async function loadPredecessor(client, to) {
  const { data, error } = await client
    .from(SCORES_TABLE)
    .select(COLUMNS)
    .eq('user_id', to.user_id)
    .eq('config_hash', to.config_hash)
    .lt('as_of', to.as_of)
    .order('as_of', { ascending: false })
    .limit(1);
  if (error) return { ok: false, reason: 'db_error', error: error.message };
  return { ok: true, snapshot: Array.isArray(data) && data.length > 0 ? data[0] : null };
}

async function evaluateUserEscalations(client, userId, options = {}) {
  if (!client) throw new TypeError('a supabase client is required');
  if (!isValidId(userId)) throw new TypeError('userId is required (1-128 characters)');
  if (!isPlainObject(options)) throw new TypeError('options must be an object');
  // resolved first: an invalid policy or config throws before any database access
  const policy = escalationPolicy.resolveEscalationPolicy(options.policy);
  const alertConfig = resolveAlertConfig(options.alertConfig);
  if (options.scoreId !== undefined && (typeof options.scoreId !== 'string' || !UUID_RE.test(options.scoreId))) {
    throw new TypeError('options.scoreId must be a uuid');
  }

  const stateResult = await getRiskState(client, userId);
  if (!stateResult.ok) return { ok: false, stage: 'state', reason: stateResult.reason, error: stateResult.error };
  const state = stateResult.state;
  const scoreId = options.scoreId === undefined ? (state ? state.latest_score_id : null) : options.scoreId;
  if (!scoreId) return { ok: true, evaluated: false, reason: 'no_risk_state' };

  const toResult = await loadSnapshot(client, userId, scoreId);
  if (!toResult.ok) return { ok: false, stage: 'snapshot', reason: toResult.reason, error: toResult.error };
  const to = toResult.snapshot;
  if (!to) return { ok: true, evaluated: false, reason: 'score_not_found' };
  const fromResult = await loadPredecessor(client, to);
  if (!fromResult.ok) return { ok: false, stage: 'snapshot', reason: fromResult.reason, error: fromResult.error };

  const candidates = evaluateEscalationCandidates({ userId, to, from: fromResult.snapshot, state, policy });
  const summary = {
    ok: true,
    evaluated: true,
    to_score_id: to.id,
    as_of: to.as_of,
    candidates: candidates.length,
    recorded: 0,
    duplicate: 0,
    created: 0,
    grouped: 0,
    severity_raised: 0,
    covered: 0,
    suppressed: 0,
    none: 0,
    notified: 0,
    failed: 0,
    failures: [],
    escalation_ids: [],
    alert_ids: [],
  };
  for (const candidate of candidates) {
    // eslint-disable-next-line no-await-in-loop
    const r = await escalationStore.recordEscalation(client, candidate, {
      policy,
      riskAlertMinLevel: alertConfig.riskMinLevel,
      now: options.now,
    });
    if (!r.ok) {
      summary.failed += 1;
      summary.failures.push({ trigger_type: candidate.trigger_type, reason: r.reason });
      continue;
    }
    if (r.outcome === 'duplicate') {
      summary.duplicate += 1;
    } else {
      summary.recorded += 1;
      summary[r.alertEffect] = (summary[r.alertEffect] || 0) + 1;
    }
    if (r.notificationAlertId) summary.notified += 1;
    if (!summary.escalation_ids.includes(r.escalationId)) summary.escalation_ids.push(r.escalationId);
    if (r.alertId && !summary.alert_ids.includes(r.alertId)) summary.alert_ids.push(r.alertId);
  }
  return summary;
}

module.exports = {
  ...escalationPolicy,
  evaluateEscalationCandidates,
  ...escalationStore,
  evaluateUserEscalations,
};
