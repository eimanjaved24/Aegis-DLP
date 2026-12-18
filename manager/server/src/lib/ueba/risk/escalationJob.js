// Scheduled evaluation of user and device risk escalations. Off unless
// RISK_ESCALATION_JOB_ENABLED=true. One run at a time; a failed run is logged
// and the next one tries again. It never throws.
'use strict';
const { evaluateEscalations } = require('./escalationService');

function startRiskEscalationJob(supabase, env = process.env, evaluate = evaluateEscalations) {
  if (env.RISK_ESCALATION_JOB_ENABLED !== 'true') return null;
  const seconds = Math.max(60, Number(env.RISK_ESCALATION_INTERVAL_SECONDS) || 900);
  let running = false;
  const runOnce = async () => {
    if (running) return { skipped: true };
    running = true;
    const started = Date.now();
    try {
      const result = await evaluate(supabase);
      console.log('[risk-escalation-job]', JSON.stringify({ event: 'run_done', ...result, duration_ms: Date.now() - started }));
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
