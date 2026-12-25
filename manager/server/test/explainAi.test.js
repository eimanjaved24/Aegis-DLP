// AI layer (lib/explain/ai.js). The real Anthropic SDK talks to a local HTTP
// server that plays the API, so the request body and every failure are real.
// Nothing is sent to Anthropic; the quality of real answers is not tested here.
const { describe, test, before, after, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const { default: Anthropic } = require('@anthropic-ai/sdk');
const { createAi, checkGrounding } = require('../src/lib/explain/ai');

const FACTS = [
  { id: 'F1', section: 'what', text: '"payroll.xlsx" was uploaded', ai: 'A file was chosen for upload in a browser.' },
  { id: 'F2', section: 'why', text: 'score 35', ai: 'The module scored this event 35 out of 100 (medium).' },
  { id: 'F3', section: 'why', text: 'The rule that matched: "secret rule".', ai: null },
];
const GOOD = { summary: 'A file was picked for upload. It scored 35 out of 100.', reasons: [{ text: 'The score is medium.', facts: ['F2'] }], questions: ['Is this site approved?'] };

let server; let requests; let reply; let logs;
const message = (content, o = {}) => ({ id: 'msg_1', type: 'message', role: 'assistant', model: 'claude-opus-5-6', content, stop_reason: 'end_turn', stop_sequence: null, usage: { input_tokens: 1, output_tokens: 1 }, ...o });
const json = (v, o) => ({ status: 200, body: message([{ type: 'text', text: typeof v === 'string' ? v : JSON.stringify(v) }], o) });
const ai = (o = {}) => createAi({
  env: { EXPLAIN_AI_ENABLED: 'true', ...o }, logger: { error: (m) => logs.push(m) },
  client: new Anthropic({ apiKey: 'sk-test', baseURL: `http://127.0.0.1:${server.address().port}`, maxRetries: 0, timeout: 1500 }),
});
const code = (c) => (err) => err.code === c;

before(async () => {
  server = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => { raw += d; });
    req.on('end', () => {
      requests.push({ headers: req.headers, url: req.url, body: JSON.parse(raw) });
      if (!reply) return; // never answers
      res.writeHead(reply.status, { 'content-type': 'application/json' }); res.end(JSON.stringify(reply.body));
    });
  });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
});
after(() => { server.closeAllConnections(); server.close(); });
beforeEach(() => { requests = []; logs = []; reply = json(GOOD); });

describe('AI explanation', () => {
  test('sends only the masked facts and returns the checked answer', async () => {
    const r = await ai().explain(FACTS);
    assert.equal(r.summary, GOOD.summary); assert.equal(r.model, 'claude-opus-5-6');
    const { body, headers } = requests[0];
    assert.equal(body.model, 'claude-opus-5-6');
    assert.equal(body.fallbacks, 'default');
    assert.match(headers['anthropic-beta'], /server-side-fallback-2026-07-01/);
    assert.equal(body.output_config.format.type, 'json_schema');
    assert.equal(body.tools, undefined);
    assert.doesNotMatch(JSON.stringify(body), /payroll\.xlsx|secret rule|F3/);
  });
  test('off by default: nothing is sent', async () => {
    const off = createAi({ env: {} });
    assert.equal(off.enabled, false);
    await assert.rejects(off.explain(FACTS), code('not_enabled'));
    assert.equal(requests.length, 0);
  });
  test('the same facts are asked once, also for two clicks at once', async () => {
    const a = ai();
    await Promise.all([a.explain(FACTS), a.explain(FACTS)]); await a.explain(FACTS);
    assert.equal(requests.length, 1);
    await a.explain([...FACTS, { id: 'F4', section: 'who', text: 'x', ai: 'Role in the directory: Nurse.' }]);
    assert.equal(requests.length, 2);
  });
  test('an answer that leaves the evidence is discarded', async () => {
    const bad = [
      { ...GOOD, reasons: [{ text: 'x', facts: ['F9'] }] }, { ...GOOD, reasons: [{ text: 'x', facts: ['F3'] }] },
      { ...GOOD, reasons: [{ text: 'x', facts: [] }] }, { ...GOOD, reasons: [] }, { ...GOOD, summary: 'It was sent 12 times.' },
      { ...GOOD, questions: ['Why 4,000 files?'] }, { ...GOOD, summary: ' ' },
    ];
    for (const b of bad) { reply = json(b); await assert.rejects(ai().explain(FACTS), code('ungrounded'), JSON.stringify(b)); } // eslint-disable-line no-await-in-loop
    checkGrounding(GOOD, FACTS);
  });
  test('refusal, cut-off and malformed answers are reported as no answer', async () => {
    for (const r of [json('', { stop_reason: 'refusal', content: [] }), json('{"summary":"a', { stop_reason: 'max_tokens' }),
      json('not json'), json({ summary: 'x' }), json('{"su', { stop_reason: 'schema_enforcement_failed' })]) {
      reply = r; await assert.rejects(ai().explain(FACTS), code('no_answer'), JSON.stringify(r.body.stop_reason)); // eslint-disable-line no-await-in-loop
    }
  });
  test('bad key, rate limit, server error and timeout each get their own message; a failure can be retried', async () => {
    const err = (status, type) => ({ status, body: { type: 'error', error: { type, message: 'internal detail' } } });
    const a = ai();
    for (const [r, c] of [[err(401, 'authentication_error'), 'not_authorised'], [err(429, 'rate_limit_error'), 'busy'], [err(500, 'api_error'), 'unavailable'], [null, 'unavailable']]) {
      reply = r; await assert.rejects(a.explain(FACTS), (e) => e.code === c && !/internal detail|sk-test/.test(e.message)); // eslint-disable-line no-await-in-loop
    }
    assert.doesNotMatch(logs.join(), /sk-test|internal detail/);
    reply = json(GOOD);
    assert.equal((await a.explain(FACTS)).summary, GOOD.summary);
  });
});
