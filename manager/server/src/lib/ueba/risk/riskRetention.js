// Retention of stored event risk scores. Event scores and score history are pruned: settings
// versions and escalation history are audit records and are kept.
'use strict';

const MIN_DAYS = 30;

async function pruneRiskScores(client, days, now = new Date()) {
  if (!Number.isInteger(days) || days < MIN_DAYS) throw new RangeError(`retention must be a whole number of days, at least ${MIN_DAYS}`);
  const cutoff = new Date(now.getTime() - days * 86400000).toISOString();
  const { error, count } = await client.from('event_risk_scores').delete({ count: 'exact' }).lt('occurred_at', cutoff);
  if (error) throw new Error(`event_risk_scores: ${error.message}`);
  // history is pruned with the same age; a missing table (0066 not applied) is not an error
  const history = await client.from('risk_score_history').delete().lt('recorded_at', cutoff);
  if (history.error) console.error('[risk-retention] history not pruned:', history.error.message);
  return { deleted: count ?? 0, cutoff };
}

// RISK_SCORE_RETENTION_DAYS unset means keep everything.
function retentionDays(env = process.env) {
  if (env.RISK_SCORE_RETENTION_DAYS === undefined || env.RISK_SCORE_RETENTION_DAYS === '') return null;
  const n = Number(env.RISK_SCORE_RETENTION_DAYS);
  if (!Number.isInteger(n) || n < MIN_DAYS) throw new RangeError(`RISK_SCORE_RETENTION_DAYS must be a whole number, at least ${MIN_DAYS}`);
  return n;
}
module.exports = { pruneRiskScores, retentionDays };
