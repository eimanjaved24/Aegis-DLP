// Native-messaging host tests WITHOUT a browser: the real host executable
// (a copy of the agent build) is started the way Chrome starts it, and this
// script speaks the native-messaging framing on its stdin/stdout, against
// the real broker (tools/BrowserBrokerHarness).
//
//   node test/e2e/run-host-protocol.mjs
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { setupEnvironment, Harness, policyResponse } from './run-e2e.mjs';

const EXT_ORIGIN = 'chrome-extension://bhkdnhmbcfdkgnibeekknmpkfhkdjgbn/';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class HostProcess {
  constructor(exe, origin) {
    this.proc = spawn(exe, [origin, '--parent-window=0'], { stdio: ['pipe', 'pipe', 'ignore'] });
    this.buf = Buffer.alloc(0);
    this.messages = [];
    this.waiters = [];
    this.exited = new Promise((r) => this.proc.once('exit', (code) => r(code)));
    // The host closes its end when it refuses a stream (e.g. an oversized
    // frame); writing after that is EPIPE, which is expected here.
    this.proc.stdin.on('error', () => {});
    this.proc.stdout.on('data', (d) => {
      this.buf = Buffer.concat([this.buf, d]);
      while (this.buf.length >= 4) {
        const n = this.buf.readUInt32LE(0);
        if (this.buf.length < 4 + n) break;
        const m = JSON.parse(this.buf.subarray(4, 4 + n).toString('utf8'));
        this.buf = this.buf.subarray(4 + n);
        const w = this.waiters.findIndex((x) => x.match(m));
        if (w >= 0) this.waiters.splice(w, 1)[0].resolve(m); else this.messages.push(m);
      }
    });
  }
  send(obj) { this.sendRaw(Buffer.from(JSON.stringify(obj), 'utf8')); }
  sendRaw(body) {
    const h = Buffer.alloc(4);
    h.writeUInt32LE(body.length, 0);
    this.proc.stdin.write(Buffer.concat([h, body]));
  }
  next(match = () => true, timeoutMs = 10000) {
    const i = this.messages.findIndex(match);
    if (i >= 0) return Promise.resolve(this.messages.splice(i, 1)[0]);
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('no message from host')), timeoutMs);
      this.waiters.push({ match, resolve: (m) => { clearTimeout(t); resolve(m); } });
    });
  }
  kill() { try { this.proc.kill(); } catch { /* gone */ } }
}

const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok: !!ok });
  console.log(`${ok ? 'PASS' : 'FAIL'} [host] ${name}${detail ? ` -- ${detail}` : ''}`);
};

const env = await setupEnvironment('chromium');
let harness;
try {
  env.writeHarnessConfig(policyResponse({ enforcement: 'extension', action: 'block', blocked_destinations: ['blocked.example'] }, '2026-10-12T10:00:00.000Z'));
  harness = new Harness(env.harnessConfig);
  await harness.next();

  // Identity: an origin that isn't allowlisted gets nothing.
  const stranger = new HostProcess(env.hostExe, 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/');
  check('host refuses an extension id that is not allowlisted (exits, says nothing)', (await stranger.exited) === 2);

  const host = new HostProcess(env.hostExe, EXT_ORIGIN);
  host.send({ v: 1, type: 'ping' });
  const early = await host.next();
  check('messages before hello are refused', early.type === 'error' && early.code === 'invalid_message');

  host.send({ v: 1, type: 'hello', browser: 'edge', browser_version: '155.0', extension_version: '1.0.0' });
  const ack = await host.next((m) => m.type === 'hello_ack');
  check('hello -> hello_ack from the agent with the policy config', ack.agent === 'connected' && ack.config.enforcement === 'extension', JSON.stringify(ack.config));

  host.send({ v: 2, type: 'ping' });
  check('unsupported protocol version is refused', (await host.next()).code === 'unsupported_version');
  for (const bad of [
    { v: 1, type: 'run', cmd: 'calc.exe' },
    { v: 1, type: 'evaluate', id: crypto.randomUUID(), mechanism: 'file_input', frame: 'top', origin: 'https://a.example', files: [], observed_at: new Date().toISOString() },
    { v: 1, type: 'evaluate', id: crypto.randomUUID(), mechanism: 'file_input', frame: 'top', origin: 'https://a.example', observed_at: new Date().toISOString(),
      files: [{ name: 'x.txt', size: 1, last_modified: 1 }], candidates: [['C:\\Windows\\System32\\config\\SAM']] },
    { v: 1, type: 'evaluate', id: crypto.randomUUID(), mechanism: 'file_input', frame: 'top', origin: 'https://a.example/path?token=1', observed_at: new Date().toISOString(),
      files: [{ name: 'x.txt', size: 1, last_modified: 1 }] },
    { v: 1, type: 'outcome', id: crypto.randomUUID(), token: 'Abcdefghijklmnopqrstuvwxyz012345', outcome: 'uploaded', at: new Date().toISOString() },
  ]) {
    host.send(bad);
    const r = await host.next();
    check(`invalid message refused: ${JSON.stringify(bad).slice(0, 70)}`, r.type === 'error' && r.code === 'invalid_message');
  }
  host.sendRaw(Buffer.from('{not json', 'utf8'));
  check('malformed JSON refused', (await host.next()).code === 'invalid_message');

  // A decision for a blocked destination, then a verified outcome.
  const id = crypto.randomUUID();
  host.send({ v: 1, type: 'evaluate', id, mechanism: 'file_input', frame: 'top', origin: 'https://upload.blocked.example', observed_at: new Date().toISOString(),
    files: [{ name: 'report.txt', size: 5, last_modified: Date.now() }] });
  const decision = await host.next((m) => m.id === id);
  check('evaluate -> decision block (blocked destination), with a token', decision.type === 'decision' && decision.effective_action === 'block'
    && decision.reasons.includes('blocked_destination') && /^[A-Za-z0-9_-]{16,}$/.test(decision.token), JSON.stringify(decision).slice(0, 160));
  host.send({ v: 1, type: 'evaluate', id, mechanism: 'file_input', frame: 'top', origin: 'https://upload.blocked.example', observed_at: new Date().toISOString(),
    files: [{ name: 'report.txt', size: 5, last_modified: Date.now() }] });
  check('a replayed attempt id is refused', (await host.next((m) => m.id === id)).type === 'error');
  host.send({ v: 1, type: 'outcome', id, token: 'Zbcdefghijklmnopqrstuvwxyz0123456789_-ABCDE', outcome: 'withheld', at: new Date().toISOString() });
  const forgedAck = await host.next((m) => m.id === id);
  check('an outcome with a forged token is recorded, but not as verified', forgedAck.type === 'ack');
  let ev = ((await harness.cmd('events')).events || []).find((e) => e.attempt_id === id);
  check('forged-token "withheld" is recorded as outcome_unverified, never as blocked',
    ev?.enforcement_status === 'outcome_unverified' && ev?.outcome_verified === false && ev?.upload_status === 'unknown', ev?.enforcement_status);

  const id2 = crypto.randomUUID();
  host.send({ v: 1, type: 'evaluate', id: id2, mechanism: 'paste', frame: 'top', origin: 'https://blocked.example', observed_at: new Date().toISOString(),
    files: [{ name: 'p.txt', size: 9, last_modified: Date.now() }] });
  const d2 = await host.next((m) => m.id === id2);
  host.send({ v: 1, type: 'outcome', id: id2, token: d2.token, outcome: 'released', at: new Date().toISOString() });
  await host.next((m) => m.id === id2);
  ev = ((await harness.cmd('events')).events || []).find((e) => e.attempt_id === id2);
  check('"released" after a block decision is recorded as enforcement_failed', ev?.enforcement_status === 'enforcement_failed' && ev?.upload_state === 'enforcement_failed');

  host.send({ v: 1, type: 'outcome', id: crypto.randomUUID(), token: d2.token, outcome: 'withheld', at: new Date().toISOString() });
  check('an outcome for an attempt the agent never decided is refused', (await host.next((m) => m.type === 'error')).code === 'unknown_attempt');

  // Oversized frame (over the host's 64 KB limit): the host refuses it.
  // The browser itself caps messages to the host; this checks the host.
  host.sendRaw(Buffer.alloc(70 * 1024, 0x20));
  const answer = await Promise.race([
    host.exited.then(() => 'host exited'),
    host.next(() => true, 10000).then((m) => `answered ${m.code}`, () => 'no answer'),
  ]);
  check('an oversized message is refused (the host drops the stream)', answer === 'host exited', answer);
  host.kill();

  // Agent unavailable: the host answers for it at once.
  await harness.stop();
  harness = null;
  const lonely = new HostProcess(env.hostExe, EXT_ORIGIN);
  lonely.send({ v: 1, type: 'hello', browser: 'chrome', browser_version: '151', extension_version: '1.0.0' });
  const ack2 = await lonely.next((m) => m.type === 'hello_ack');
  check('agent down: hello_ack says unavailable, without config', ack2.agent === 'unavailable' && ack2.config === undefined);
  const id3 = crypto.randomUUID();
  lonely.send({ v: 1, type: 'evaluate', id: id3, mechanism: 'file_input', frame: 'top', origin: 'https://a.example', observed_at: new Date().toISOString(),
    files: [{ name: 'a.txt', size: 1, last_modified: 1 }] });
  const t0 = Date.now();
  const e3 = await lonely.next((m) => m.id === id3);
  check('agent down: evaluate is answered agent_unavailable immediately (no hang)', e3.code === 'agent_unavailable' && Date.now() - t0 < 2000, `${Date.now() - t0} ms`);
  lonely.kill();
} catch (err) {
  check('run completed without an unexpected error', false, err.stack.split('\n').slice(0, 3).join(' | '));
} finally {
  if (harness) await harness.stop();
  await env.cleanup();
}
const failed = results.filter((r) => !r.ok).length;
console.log(`\n[host] ${results.length - failed}/${results.length} checks passed`);
fs.writeFileSync(path.join(env.tmp, 'host-results.json'), JSON.stringify(results, null, 2));
process.exitCode = failed ? 1 : 0;
