// Scheduled evaluation of user and device risk escalations. Off unless
// RISK_ESCALATION_JOB_ENABLED=true. One run at a time; a failed run is logged
// and the next one tries again. It never throws.
'use strict';
const { evaluateEscalations } = require('./escalationService');
const { pruneRiskScores, retentionDays } = require('./riskRetention');

function startRiskEscalationJob(supabase, env = process.env, evaluate = evaluateEscalations, prune = pruneRiskScores) {
  if (env.RISK_ESCALATION_JOB_ENABLED !== 'true') return null;
  const keepDays = retentionDays(env); // a bad value stops startup instead of deleting by surprise
  let lastPrune = 0;
  const seconds = Math.max(60, Number(env.RISK_ESCALATION_INTERVAL_SECONDS) || 900);
  let running = false;
  const runOnce = async () => {
    if (running) return { skipped: true };
    running = true;
    const started = Date.now();
    try {
      const result = await evaluate(supabase);
      console.log('[risk-escalation-job]', JSON.stringify({ event: 'run_done', ...result, duration_ms: Date.now() - started }));
      // old scores are pruned at most once a day, after a successful evaluation
      if (keepDays && Date.now() - lastPrune >= 86400000) {
        lastPrune = Date.now();
        const pruned = await prune(supabase, keepDays);
        console.log('[risk-escalation-job]', JSON.stringify({ event: 'retention', ...pruned }));
      }
      return result;
    } catch (err) {
      console.error('[risk-escalation-job] run failed:', err.message);
      return { failed: true };
    } finally {
      running = false;
    }
  };
  const first = setTimeout(runOnce, 60000);
  const timer = setInterval(runOnce, seconds * 1000);
  first.unref?.();
  timer.unref?.();
  console.log('[risk-escalation-job]', JSON.stringify({ event: 'started', interval_seconds: seconds }));
  return { runOnce, stop: () => { clearTimeout(first); clearInterval(timer); } };
}
module.exports = { startRiskEscalationJob };
