// Alert Triage Assistant API. Reads only; no route here changes a record.
//
//   GET  /api/triage/queue            open incidents, most urgent first, with reasons
//   GET  /api/triage/incidents/:id    one incident, to open it from an answer
//   POST /api/triage/ask              { question, conversation_id?, incident_id?, use_ai? } -> an answer
//
// For admin and super_admin, like the Incidents page the answers come from.
const express = require('express');
const { ipKeyGenerator } = require('express-rate-limit');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { createLimiter } = require('../middleware/rateLimit');
const { createDirectory } = require('../lib/explain/directory');
const { createAssistant, Busy } = require('../lib/triage');
const { createTriageAi } = require('../lib/triage/ai');
const { NotFound } = require('../lib/triage/records');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_QUESTION = 1000;

function createTriageRouter({ db = supabase, directory = createDirectory(), ai = createTriageAi(), logger = console, questionsPerTenMinutes = 40 } = {}) {
  const router = express.Router();
  const assistant = createAssistant({ db, directory, ai, logger });
  const guard = [requireAuth, requireRole(['admin', 'super_admin'])];
  const limiter = createLimiter({
    windowMs: 10 * 60 * 1000, max: questionsPerTenMinutes,
    keyGenerator: (req) => req.user?.id || ipKeyGenerator(req.ip),
    message: { error: 'too many questions, try again in a few minutes' },
  });
  const handle = (fn) => async (req, res) => {
    try { return await fn(req, res); } catch (err) {
      if (err instanceof Busy) return res.status(409).json({ error: err.message });
      if (err instanceof NotFound) return res.status(404).json({ error: err.message });
      logger.error('[triage] failed:', err.message);
      return res.status(500).json({ error: 'The records could not be read. The database may be busy; try again in a minute.' });
    }
  };

  router.get('/triage/queue', ...guard, handle(async (req, res) => res.json({ ...(await assistant.queue(5)), ai_available: ai.enabled })));

  router.get('/triage/incidents/:id', ...guard, handle(async (req, res) => {
    if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'invalid incident id' });
    const incident = await assistant.incident(req.params.id);
    return incident ? res.json(incident) : res.status(404).json({ error: 'incident not found' });
  }));

  router.post('/triage/ask', ...guard, limiter, handle(async (req, res) => {
    const { question, conversation_id: conversationId, incident_id: incidentId, use_ai: useAi } = req.body || {};
    if (typeof question !== 'string' || !question.trim()) return res.status(400).json({ error: 'question is required' });
    if (question.length > MAX_QUESTION) return res.status(400).json({ error: `a question can have at most ${MAX_QUESTION} characters` });
    for (const [name, v] of [['conversation_id', conversationId], ['incident_id', incidentId]]) {
      if (v !== undefined && v !== null && (typeof v !== 'string' || !UUID_RE.test(v))) return res.status(400).json({ error: `${name} is not valid` });
    }
    if (useAi !== undefined && typeof useAi !== 'boolean') return res.status(400).json({ error: 'use_ai must be true or false' });
    const answer = await assistant.ask({ userId: req.user.id, conversationId, incidentId, question: question.trim(), useAi: useAi !== false });
    if (answer.mode === 'ai') logger.log(`[triage-ai] question answered for user ${req.user.id}`);
    return res.json(answer);
  }));
  return router;
}

module.exports = createTriageRouter();
module.exports.createTriageRouter = createTriageRouter;
