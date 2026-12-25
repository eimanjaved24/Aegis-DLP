// Explainability API. Reads only.
//
//   GET  /api/explanations/incidents/:id      plain-language explanation, from stored records
//   POST /api/explanations/incidents/:id/ai   the same facts retold by the AI layer (opt-in, lib/explain/ai.js)
//
// Access follows the page the incident is shown on: the Incidents page is for
// admin and super_admin; correlated incidents (Security Intelligence) can be
// read by an auditor too.
const express = require('express');
const { ipKeyGenerator } = require('express-rate-limit');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { createLimiter } = require('../middleware/rateLimit');
const { createExplainer } = require('../lib/explain');
const { createDirectory } = require('../lib/explain/directory');
const { createAi, AiError } = require('../lib/explain/ai');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AI_STATUS = { not_enabled: 409, busy: 503 };

function createExplanationsRouter({ db = supabase, directory = createDirectory(), ai = createAi(), aiPerTenMinutes = 20 } = {}) {
  const router = express.Router();
  const explainer = createExplainer({ db, directory });
  const guard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];
  // Each AI request costs money, so it is limited per signed-in user.
  const aiLimiter = createLimiter({
    windowMs: 10 * 60 * 1000, max: aiPerTenMinutes,
    keyGenerator: (req) => req.user?.id || ipKeyGenerator(req.ip),
    message: { error: 'too many AI explanations, try again in a few minutes' },
  });

  const withIncident = (handler) => async (req, res) => {
    if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid incident id' });
    try {
      const incident = await explainer.getIncident(req.params.id);
      // Same answer for "not there" and "not yours to read".
      if (!incident || (req.user.role === 'auditor' && incident.source !== 'correlation')) return res.status(404).json({ error: 'incident not found' });
      return await handler(req, res, await explainer.explain(incident));
    } catch (err) {
      if (err instanceof AiError) return res.status(AI_STATUS[err.code] || 502).json({ error: err.message, code: err.code });
      console.error('[explain] failed:', err.message);
      return res.status(500).json({ error: 'internal error' });
    }
  };

  router.get('/explanations/incidents/:id', ...guard, withIncident(async (req, res, { view }) => res.json({ ...view, ai_available: ai.enabled })));

  router.post('/explanations/incidents/:id/ai', ...guard, aiLimiter, withIncident(async (req, res, { facts, view }) => {
    const answer = await ai.explain(facts);
    console.log(`[explain-ai] incident ${view.incident_id} explained for user ${req.user.id}`);
    return res.json({ ...view, ai_available: ai.enabled, ai: answer });
  }));
  return router;
}

module.exports = createExplanationsRouter();
module.exports.createExplanationsRouter = createExplanationsRouter;
