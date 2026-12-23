// Gmail pre-send check: the worker's side with a FAKE native port (no
// browser), and the protocol validators. gmail.js itself needs a real Gmail
// page and is exercised by hand (docs/EMAIL_DLP.md).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Broker, EMAIL_TIMEOUT_MS, MAX_EMAIL_FRAME_BYTES, fitEmailFrame } from '../src/lib/broker.js';
import { parseHostMessage, validateContentMessage, validateMail } from '../src/lib/protocol.js';

const ID = '11111111-2222-4333-8444-555555555555';
const config = { policy_active: false, enforcement: 'off', fallback_mode: 'fail_open', decision_timeout_ms: 1000, warn_mode: 'confirm', policy_version: 'v1' };
const mail = (o = {}) => ({ id: ID, recipients: ['bob@mail.test'], subject: 'Figures', body: 'card 4111 1111 1111 1111\nthanks',
  attachment_count: 0, observed_at: '2026-12-23T10:00:00.000Z', ...o });
const verdict = (o = {}) => ({ v: 1, type: 'email_verdict', id: ID, decision: 'block',
  message: 'Aegis-DLP blocked this email: it contains card numbers and is addressed to mail.test.', types: ['card_number'], ...o });

function fakePort() {
  const port = { sent: [], msgL: [], discL: [] };
  port.postMessage = (m) => port.sent.push(m);
  port.onMessage = { addListener: (f) => port.msgL.push(f) };
  port.onDisconnect = { addListener: (f) => port.discL.push(f) };
  port.receive = (m) => Promise.all(port.msgL.map((f) => f(m)));
  return port;
}

async function setup({ connected = true } = {}) {
  const local = {};
  const timers = [];
  let port;
  const broker = new Broker({
    connectNative: () => (port = fakePort()),
    storage: { local: { get: async (k) => ({ [k]: local[k] }), set: async (o) => Object.assign(local, o) }, managed: { get: async () => ({}) } },
    browser: 'chrome', browserVersion: '131', extensionVersion: '1.1.0',
    setTimer: (fn, ms) => { const t = { fn, ms, done: false }; timers.push(t); return t; },
    clearTimer: (t) => { if (t) t.done = true; },
  });
  await broker.init();
  if (connected) await port.receive({ v: 1, type: 'hello_ack', protocol_version: 1, host_version: '1.0.0', agent: 'connected', config });
  const fire = () => { for (const t of timers.filter((x) => !x.done)) { t.done = true; t.fn(); } };
  return { broker, port, timers, fire };
}

test('a block verdict holds the message, whatever the upload policy says', async () => {
  const { broker, port } = await setup();
  const pending = broker.checkEmail(mail(), 'https://mail.google.com');
  const sent = port.sent.at(-1);
  assert.equal(sent.type, 'email_check');
  assert.equal(sent.origin, 'https://mail.google.com');
  assert.deepEqual(sent.recipients, ['bob@mail.test']);
  assert.equal(sent.attachment_count, 0);
  await port.receive(verdict());
  const r = await pending;
  assert.equal(r.action, 'block');
  assert.equal(r.source, 'agent');
  assert.deepEqual(r.types, ['card_number']);
  assert.match(r.message, /mail\.test/);
});

test('an allow verdict sends', async () => {
  const { broker, port } = await setup();
  const pending = broker.checkEmail(mail(), 'https://mail.google.com');
  await port.receive(verdict({ decision: 'allow', message: '', types: [] }));
  assert.equal((await pending).action, 'send');
});

test('no agent, an agent error or a timeout sends the message (only sensitive data is stopped)', async () => {
  const off = await setup({ connected: false });
  assert.deepEqual(await off.broker.checkEmail(mail(), 'https://mail.google.com'), { action: 'send', source: 'agent_unavailable', message: '', types: [] });

  const err = await setup();
  const p1 = err.broker.checkEmail(mail(), 'https://mail.google.com');
  await err.port.receive({ v: 1, type: 'error', id: ID, code: 'rate_limited', message: 'too many checks' });
  assert.equal((await p1).action, 'send');

  const slow = await setup();
  const p2 = slow.broker.checkEmail(mail(), 'https://mail.google.com');
  assert.equal(slow.timers.filter((t) => !t.done).at(-1).ms, EMAIL_TIMEOUT_MS);
  slow.fire();
  assert.deepEqual(await p2, { action: 'send', source: 'decision_timeout', message: '', types: [] });
});

test('an invalid verdict from the host is ignored, never acted on', async () => {
  const { broker, port, fire } = await setup();
  const pending = broker.checkEmail(mail(), 'https://mail.google.com');
  await port.receive(verdict({ decision: 'maybe' }));
  await port.receive({ ...verdict(), extra: 1 });
  fire();
  assert.equal((await pending).source, 'decision_timeout');
});

test('a long non-ASCII body is cut to fit one host frame', () => {
  const m = fitEmailFrame({ v: 1, type: 'email_check', id: ID, origin: 'https://mail.google.com', recipients: ['a@b.test'],
    subject: 's', body: 'ü€'.repeat(20000), attachment_count: 0, observed_at: '2026-12-23T10:00:00.000Z' });
  assert.ok(new TextEncoder().encode(JSON.stringify(m)).length <= MAX_EMAIL_FRAME_BYTES);
  assert.ok(m.body.length > 10000);
  const small = { v: 1, body: 'short' };
  assert.equal(fitEmailFrame(small), small);
});

test('validators: content email_check and host email_verdict', () => {
  assert.equal(validateContentMessage({ kind: 'email_check', mail: mail() }), null);
  assert.equal(validateContentMessage({ kind: 'email_check', mail: mail(), extra: 1 }), 'fields');
  assert.equal(validateMail(mail({ id: 'x' })), 'id');
  assert.equal(validateMail(mail({ recipients: ['a\n@b.test'] })), 'recipients');
  assert.equal(validateMail(mail({ recipients: Array(101).fill('a@b.test') })), 'recipients');
  assert.equal(validateMail(mail({ subject: 'a\tb' })), 'subject');
  assert.equal(validateMail(mail({ body: 'tab\there\r\nok' })), null);
  assert.equal(validateMail(mail({ body: 'bell\u0007' })), 'body');
  assert.equal(validateMail(mail({ body: 'x'.repeat(40001) })), 'body');
  assert.equal(validateMail(mail({ attachment_count: -1 })), 'attachment_count');
  assert.equal(validateMail({ ...mail(), from: 'me@x.test' }), 'mail');
  assert.ok(parseHostMessage(verdict()));
  assert.equal(parseHostMessage(verdict({ types: Array(9).fill('card_number') })), null);
  assert.equal(parseHostMessage(verdict({ message: 'x'.repeat(301) })), null);
});
