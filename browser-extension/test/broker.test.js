// Unit tests for the extension's service-worker logic with a FAKE native
// port and storage (no browser). Real-browser enforcement is tested
// separately by test/e2e/run-e2e.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Broker, attemptFromContent } from '../src/lib/broker.js';
import { parseHostMessage, validateContentMessage, normalizeOrigin } from '../src/lib/protocol.js';

const ID = '11111111-2222-4333-8444-555555555555';
const TOKEN = 'Abcdefghijklmnopqrstuvwxyz0123456789_-ABCDE';
const config = (o = {}) => ({ policy_active: true, enforcement: 'extension', fallback_mode: 'fail_open', decision_timeout_ms: 1000, warn_mode: 'confirm', policy_version: 'v1', ...o });

function fakeStorage(managed = {}) {
  const local = {};
  return {
    data: local,
    local: { get: async (k) => ({ [k]: local[k] }), set: async (o) => Object.assign(local, o) },
    managed: { get: async () => managed },
  };
}

function fakePort() {
  const port = { sent: [], msgL: [], discL: [] };
  port.postMessage = (m) => port.sent.push(m);
  port.onMessage = { addListener: (f) => port.msgL.push(f) };
  port.onDisconnect = { addListener: (f) => port.discL.push(f) };
  port.receive = (m) => Promise.all(port.msgL.map((f) => f(m)));
  port.disconnect = () => port.discL.forEach((f) => f());
  return port;
}

function fakeTimers() {
  const timers = [];
  return {
    set: (fn, ms) => { const t = { fn, ms, done: false }; timers.push(t); return t; },
    clear: (t) => { if (t) t.done = true; },
    fire: () => { for (const t of timers.filter((x) => !x.done)) { t.done = true; t.fn(); } },
    timers,
  };
}

async function setup({ cfg = config(), managed = {}, connectFails = false } = {}) {
  const storage = fakeStorage(managed);
  const timers = fakeTimers();
  const ports = [];
  const broker = new Broker({
    connectNative: () => { if (connectFails) throw new Error('Specified native messaging host not found.'); ports.push(fakePort()); return ports.at(-1); },
    storage, browser: 'edge', browserVersion: '155', extensionVersion: '1.0.0', setTimer: timers.set, clearTimer: timers.clear,
  });
  await broker.init();
  // Always the current connection's port (a reconnect opens a new one).
  const port = new Proxy({}, { get: (_, k) => ports.at(-1)[k] });
  if (!connectFails && cfg) await port.receive({ v: 1, type: 'hello_ack', protocol_version: 1, host_version: '1.0.0', agent: 'connected', config: cfg });
  return { broker, port, storage, timers };
}

const attempt = (o = {}) => ({
  id: ID, mechanism: 'file_input', frame: 'top', origin: 'https://upload.example', top_origin: null,
  files: [{ name: 'a.csv', size: 10, last_modified: 1700000000000 }], observed_at: '2026-10-12T09:00:00.000Z', ...o,
});
const decision = (o = {}) => ({
  v: 1, type: 'decision', id: ID, decision: 'block', effective_action: 'block', reasons: ['sensitive_content'],
  message: 'Aegis-DLP blocked this upload: "a.csv" contains national id x2.', risk_score: 40, policy_version: 'v1',
  decided_at: new Date().toISOString(), expires_at: new Date(Date.now() + 60000).toISOString(), token: TOKEN, files: [], ...o,
});

test('hello is sent first; the agent config is cached and published for content scripts', async () => {
  const { port, storage } = await setup();
  assert.equal(port.sent[0].type, 'hello');
  assert.equal(port.sent[0].browser, 'edge');
  assert.equal(storage.data.aegisConfig.config.enforcement, 'extension');
  assert.deepEqual({ ...storage.data.aegisGate, agent: undefined }, { enforce: true, fallback_mode: 'fail_open', timeout_ms: 1000, warn_mode: 'confirm', agent: undefined, configured: true });
});

test('block decision -> withhold; the token stays in the worker and goes back with the outcome', async () => {
  const { broker, port } = await setup();
  const pending = broker.decide(attempt());
  assert.equal(port.sent.at(-1).type, 'evaluate');
  assert.equal(port.sent.at(-1).origin, 'https://upload.example');
  await port.receive(decision());
  const r = await pending;
  assert.equal(r.action, 'withhold');
  assert.equal(r.source, 'agent');
  assert.equal(r.token, undefined);
  assert.match(r.message, /blocked this upload/);
  assert.equal(await broker.reportOutcome(ID, 'withheld', 'files kept from the page'), 'sent');
  assert.deepEqual({ type: port.sent.at(-1).type, token: port.sent.at(-1).token, outcome: port.sent.at(-1).outcome }, { type: 'outcome', token: TOKEN, outcome: 'withheld' });
  assert.equal(await broker.reportOutcome(ID, 'withheld'), 'unknown_attempt'); // once only
});

test('allow -> release; warn -> confirm, or release with a notice in notify mode; monitor -> release', async () => {
  for (const [eff, warnMode, action] of [['allow', 'confirm', 'release'], ['warn', 'confirm', 'confirm'], ['warn', 'notify', 'release'], ['monitor', 'confirm', 'release']]) {
    const { broker, port } = await setup({ cfg: config({ warn_mode: warnMode }) });
    const p = broker.decide(attempt());
    await port.receive(decision({ decision: eff === 'monitor' ? 'warn' : eff, effective_action: eff, message: eff === 'allow' || eff === 'monitor' ? '' : 'Aegis-DLP warning: x.' }));
    const r = await p;
    assert.equal(r.action, action, `${eff}/${warnMode}`);
    if (eff === 'warn' && warnMode === 'notify') assert.equal(r.notice, true);
  }
});

test('timeouts and unavailability follow the configured fallback, and are reported as fallbacks', async () => {
  for (const mode of ['fail_open', 'fail_closed']) {
    const { broker, port, timers } = await setup({ cfg: config({ fallback_mode: mode }) });
    const p = broker.decide(attempt());
    timers.fire(); // the decision timeout
    const r = await p;
    assert.equal(r.source, 'fallback');
    assert.equal(r.reason, 'decision_timeout');
    assert.equal(r.action, mode === 'fail_closed' ? 'withhold' : 'release');
    if (mode === 'fail_closed') assert.match(r.message, /could not check this file/);
    await broker.reportOutcome(ID, r.action === 'withhold' ? 'withheld' : 'released');
    const report = port.sent.at(-1);
    assert.equal(report.type, 'fallback_report');
    assert.equal(report.outcome, mode === 'fail_closed' ? 'withheld' : 'released');
    // A late decision after the timeout changes nothing.
    await port.receive(decision());
  }
});

test('agent errors and host loss fall back; pending decisions fail over at once, not at the timeout', async () => {
  const { broker, port } = await setup({ cfg: config({ fallback_mode: 'fail_closed' }) });
  const p = broker.decide(attempt());
  await port.receive({ v: 1, type: 'error', id: ID, code: 'busy', message: 'too many upload checks in progress' });
  assert.deepEqual([(await p).action, (await p).reason], ['withhold', 'agent_unavailable']);

  const p2 = broker.decide(attempt({ id: '21111111-2222-4333-8444-555555555555' }));
  port.disconnect();
  const r2 = await p2;
  assert.deepEqual([r2.action, r2.reason], ['withhold', 'host_unavailable']);
  const r3 = await broker.decide(attempt({ id: '31111111-2222-4333-8444-555555555555' }));
  assert.equal(r3.reason, 'host_unavailable');
});

test('reports made while the host is down are queued (bounded) and sent after reconnecting', async () => {
  const { broker, port, storage, timers } = await setup({ cfg: config({ fallback_mode: 'fail_open' }) });
  port.disconnect();
  const r = await broker.decide(attempt());
  assert.equal(r.reason, 'host_unavailable');
  assert.equal(await broker.reportOutcome(ID, 'released'), 'queued');
  assert.equal(storage.data.aegisPendingReports.length, 1);
  timers.fire(); // reconnect
  await port.receive({ v: 1, type: 'hello_ack', protocol_version: 1, host_version: '1.0.0', agent: 'connected', config: config() });
  assert.equal(port.sent.filter((m) => m.type === 'fallback_report').length, 1);
  assert.equal(storage.data.aegisPendingReports.length, 0);
});

test('before the agent ever answered: the managed default decides whether to enforce', async () => {
  const open = await setup({ connectFails: true, cfg: null });
  assert.equal(open.broker.gate().enforce, false);
  assert.equal((await open.broker.decide(attempt())).source, 'not_enforced');
  const closed = await setup({ connectFails: true, cfg: null, managed: { fallback_mode: 'fail_closed' } });
  assert.equal(closed.broker.gate().enforce, true);
  const r = await closed.broker.decide(attempt());
  assert.deepEqual([r.action, r.source, r.reason], ['withhold', 'fallback', 'host_unavailable']);
});

test('policy without extension enforcement: nothing is withheld and nothing is reported', async () => {
  const { broker, port } = await setup({ cfg: config({ enforcement: 'off' }) });
  const r = await broker.decide(attempt());
  assert.equal(r.source, 'not_enforced');
  assert.equal(port.sent.filter((m) => m.type === 'evaluate').length, 0);
  assert.equal(await broker.reportOutcome(ID, 'released'), 'not_enforced');
});

test('invalid or spoofed host messages are ignored', async () => {
  const { broker, port } = await setup();
  const p = broker.decide(attempt());
  for (const bad of [
    decision({ effective_action: 'allow_everything' }),
    decision({ token: 'short' }),
    decision({ extra: 1 }),
    { ...decision(), v: 2 },
    { v: 1, type: 'decision' },
    { v: 1, type: 'run', command: 'calc.exe' },
    'not an object',
  ]) {
    await port.receive(bad);
    assert.equal(parseHostMessage(bad), null);
  }
  await port.receive(decision({ effective_action: 'block' }));
  assert.equal((await p).action, 'withhold');
});

test('an expired decision is not applied', async () => {
  const { broker, port } = await setup({ cfg: config({ fallback_mode: 'fail_closed' }) });
  const p = broker.decide(attempt());
  await port.receive(decision({ decision: 'allow', effective_action: 'allow', expires_at: new Date(Date.now() - 1000).toISOString() }));
  assert.deepEqual([(await p).action, (await p).reason], ['withhold', 'decision_timeout']);
});

test('content messages are validated; the frame origin comes from the browser, not the page', () => {
  const msg = { kind: 'evaluate', attempt: { id: ID, mechanism: 'drag_drop', top_origin: 'https://top.example', files: [{ name: 'x.pdf', size: 1, last_modified: 1, mime: 'application/pdf', sha256: null }], observed_at: new Date().toISOString() } };
  assert.equal(validateContentMessage(msg), null);
  const a = attemptFromContent(msg, { id: 'ext', frameId: 3, origin: 'https://Files.Example:8443' });
  assert.deepEqual([a.origin, a.frame, a.top_origin], ['https://files.example:8443', 'subframe', 'https://top.example']);
  assert.equal(attemptFromContent(msg, { frameId: 0, origin: 'null' }).origin, null); // opaque origin -> destination unknown
  assert.equal(attemptFromContent(msg, { frameId: 0, origin: 'https://a.example' }).top_origin, null);
  for (const bad of [
    { ...msg, attempt: { ...msg.attempt, id: 'x' } },
    { ...msg, attempt: { ...msg.attempt, mechanism: 'fetch' } },
    { ...msg, attempt: { ...msg.attempt, files: [] } },
    { ...msg, attempt: { ...msg.attempt, files: [{ name: '..\\secret', size: 1, last_modified: 1 }] } },
    { ...msg, attempt: { ...msg.attempt, origin: 'https://forged.example' } },
    { kind: 'outcome', id: ID, outcome: 'uploaded' },
    { kind: 'fallback_report', attempt: msg.attempt, reason: 'decision_timeout', fallback_mode: 'fail_closed', outcome: 'released' },
    { kind: 'decide_for_me' },
  ]) assert.ok(validateContentMessage(bad), JSON.stringify(bad).slice(0, 80));
  assert.equal(normalizeOrigin('file:///C:/x'), null);
  assert.equal(normalizeOrigin('https://a.example/path?token=1'), 'https://a.example');
});
