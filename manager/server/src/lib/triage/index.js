// The triage assistant: keeps conversations and answers questions, with the AI
// layer if it is on, otherwise (or if it fails) with the built-in answers.
//
// Conversations live in this process only and are never written to the
// database. They end after 60 minutes without a question, or on a restart.

const crypto = require('node:crypto');
const { createExplainer } = require('../explain');
const { createAliases } = require('./aliases');
const { createRecords, NotFound } = require('./records');
const { choose, HELP, SUGGEST } = require('./builtIn');
const { AiError } = require('./ai');

const IDLE_MS = 60 * 60_000;
const MAX_CONVERSATIONS = 200;
const MAX_PER_USER = 5;
const MAX_AI_TURNS = 30;

class Busy extends Error {}

function createAssistant({ db, directory, ai, logger = console, clock = Date.now }) {
  const explainer = createExplainer({ db, directory, logger });
  const records = createRecords({ db, explainer, logger, clock });
  const conversations = new Map(); // oldest use first

  function open(userId, id) {
    for (const [k, c] of conversations) if (clock() - c.touched > IDLE_MS && !c.busy) conversations.delete(k);
    let c = conversations.get(id);
    if (!c || c.userId !== userId) {
      const mine = [...conversations.values()].filter((x) => x.userId === userId && !x.busy);
      if (mine.length >= MAX_PER_USER) conversations.delete(mine[0].id);
      if (conversations.size >= MAX_CONVERSATIONS) conversations.delete(conversations.keys().next().value);
      const aliases = createAliases();
      c = { id: crypto.randomUUID(), userId, aliases, lookups: records.forConversation(aliases), history: [], unseen: [], aiTurns: 0, last: null, busy: false };
    }
    c.touched = clock();
    conversations.delete(c.id); conversations.set(c.id, c);
    return c;
  }

  const cards = (c, tokens) => tokens.map((t) => {
    const { row } = c.aliases.get(t);
    return { label: t, id: row.id, source: row.source, status: row.status, summary: row.summary, created_at: row.created_at };
  });

  async function builtIn(c, masked, mentions) {
    const choice = choose(masked, mentions, c.last);
    if (!choice) return { title: HELP.title, lines: [], looked_at: [], notes: [], incidents: [], suggestions: HELP.lines, masked: HELP.title };
    const [name, input] = choice;
    let r;
    try { r = await c.lookups[name](Object.fromEntries(Object.entries(input).filter(([, v]) => v !== undefined))); } catch (err) {
      if (!(err instanceof NotFound)) throw err;
      return { title: err.message, lines: [], looked_at: [], notes: [], incidents: [], suggestions: SUGGEST.default, masked: err.message };
    }
    if (r.incidents.length) [c.last] = r.incidents;
    const suggestions = name === 'triage_queue' && r.incidents.length ? [`Explain ${r.incidents[0]}`, SUGGEST.triage_queue[1]] : (SUGGEST[name] && r.incidents.length ? SUGGEST[name] : SUGGEST.default);
    return { title: r.title, lines: r.lines.filter((l) => !l.more).map((l) => l.text), more: r.lines.filter((l) => l.more).map((l) => l.text), looked_at: [r.looked_at], notes: r.notes, incidents: cards(c, r.incidents), suggestions,
      masked: [r.masked_title || r.title, ...r.lines.map((l) => l.masked).filter(Boolean)].join('\n') };
  }

  async function ask({ userId, conversationId, question, incidentId, useAi }) {
    const c = open(userId, conversationId);
    if (c.busy) throw new Busy('Wait for the answer to your last question.');
    c.busy = true;
    try {
      const { text, mentions } = c.aliases.mask(question, await records.known());
      let masked = text;
      if (incidentId) {
        const incident = await explainer.getIncident(incidentId);
        if (!incident) throw new NotFound('This incident no longer exists.');
        masked = `${masked} (${c.aliases.incident(incident)})`;
      }
      const base = { conversation_id: c.id, restarted: Boolean(conversationId) && c.id !== conversationId };
      let aiProblem = null;
      if (useAi && ai.enabled) {
        try {
          if (c.aiTurns >= MAX_AI_TURNS) throw new AiError('too_long', 'This conversation is too long for the AI. Start a new one.');
          // Built-in answers given in between, so that a follow-up makes sense to the AI too.
          const before = c.unseen.length ? `Shown to me since your last answer:\n${c.unseen.join('\n\n')}\n\nMy question: ` : '';
          const a = await ai.answer({ history: c.history, question: before + masked, lookups: c.lookups, aliases: c.aliases });
          c.history = a.messages; c.unseen = []; c.aiTurns += 1;
          const tokens = c.aliases.incidentsIn(a.text);
          if (tokens.length) [c.last] = tokens;
          return { ...base, mode: 'ai', text: c.aliases.unmask(a.text), looked_at: a.looked_at, notes: [], incidents: cards(c, tokens), suggestions: [], model: a.model };
        } catch (err) {
          if (!(err instanceof AiError)) throw err;
          aiProblem = err.message;
        }
      }
      const { masked: seen, ...answer } = await builtIn(c, masked, mentions);
      if (ai.enabled) c.unseen = [...c.unseen, `Question: ${masked}\n${seen}`].slice(-3);
      return { ...base, mode: 'built_in', ...answer, ...(aiProblem && { ai_problem: aiProblem }) };
    } finally {
      c.busy = false; c.touched = clock();
    }
  }
  return { ask, queue: records.queueForConsole, incident: records.incidentForConsole };
}

module.exports = { createAssistant, Busy };
