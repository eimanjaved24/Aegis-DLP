// Real-browser tests for browser upload security Phase 2.
//
// What runs for real: the browser (Edge, or Playwright's Chromium build), the
// unpacked extension from browser-extension/src, the native-messaging host
// (EndpointDlp.Agent.exe launched BY THE BROWSER), and the agent's
// BrowserExtensionBroker with its real decision engine, pipe and event queue
// (tools/BrowserBrokerHarness, running as the current user instead of as
// the Windows service). Uploads go to a local test server on 127.0.0.1.
//
// What is set up and removed again:
//   * a throwaway browser profile (temp dir);
//   * a copy of the agent build as the native host, with a test pipe name
//     and BrowserBrokerRequireService=false (the broker here is not a
//     Session 0 service);
//   * a per-user native-messaging registration
//     (HKCU\Software\<Chromium|Microsoft\Edge>\NativeMessagingHosts\com.aegisdlp.browser_host),
//     deleted in `finally`. No browser policy or setting is changed.
//
// Files are selected with Playwright's setInputFiles (the browser's own file
// selection path, trusted events) -- there is NO native file dialog, so the
// host has no dialog path and the agent can't read the file: these tests
// exercise destination, fallback and enforcement decisions, with content
// reported as not analyzed. Content-based decisions with a real dialog are
// covered by run-dialog-e2e.mjs.
//
//   node test/e2e/run-e2e.mjs [--browser chromium|edge] [--manager manager.json]
import { spawn, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { startUploadServer } from './upload-server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(HERE, '../../..');
const EXT = path.join(ROOT, 'browser-extension/src');
const HOST_NAME = 'com.aegisdlp.browser_host';
const EXT_ID = 'bhkdnhmbcfdkgnibeekknmpkfhkdjgbn';
const AGENT_OUT = path.join(ROOT, 'agent/bin/Debug/net8.0-windows');
const HARNESS = path.join(ROOT, 'tools/BrowserBrokerHarness/bin/Debug/net8.0-windows/BrowserBrokerHarness.exe');

const argv = process.argv.slice(2);
const opt = (name, dflt) => { const i = argv.indexOf(`--${name}`); return i >= 0 ? argv[i + 1] : dflt; };

export const BROWSERS = {
  chromium: {
    regKey: `HKCU\\Software\\Chromium\\NativeMessagingHosts\\${HOST_NAME}`,
    launch: { executablePath: path.join(process.env.LOCALAPPDATA, 'ms-playwright/chromium-1234/chrome-win64/chrome.exe') },
  },
  edge: {
    regKey: `HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts\\${HOST_NAME}`,
    launch: { channel: 'msedge' },
  },
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function policyResponse(config, version) {
  return {
    policies: [{ id: '0f6c7d1e-0000-4000-8000-000000000041', type: 'monitor_browser_uploads', enabled: true, updated_at: version, browser_upload_config: config }],
    resolved_hash: `e2e-${version}`,
    poll_interval_seconds: 60,
  };
}

export class Harness {
  constructor(configPath) {
    this.proc = spawn(HARNESS, [configPath], { stdio: ['pipe', 'pipe', 'inherit'] });
    this.lines = [];
    this.waiters = [];
    readline.createInterface({ input: this.proc.stdout }).on('line', (line) => {
      if (!line.startsWith('{')) { if (process.env.AEGIS_E2E_VERBOSE) console.error(`  harness: ${line}`); return; }
      const msg = JSON.parse(line);
      const w = this.waiters.shift();
      if (w) w(msg); else this.lines.push(msg);
    });
  }
  next(timeoutMs = 20000) {
    if (this.lines.length) return Promise.resolve(this.lines.shift());
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('harness did not answer')), timeoutMs);
      this.waiters.push((m) => { clearTimeout(t); resolve(m); });
    });
  }
  async cmd(line) { this.proc.stdin.write(`${line}\n`); return this.next(); }
  async stop() {
    try { this.proc.stdin.write('quit\n'); } catch { /* gone */ }
    await Promise.race([new Promise((r) => this.proc.once('exit', r)), sleep(5000)]);
    try { this.proc.kill(); } catch { /* gone */ }
  }
}

export async function setupEnvironment(browserName, { manager } = {}) {
  const b = BROWSERS[browserName];
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), `aegis-e2e-${browserName}-`));
  const pipeName = `AegisDlp.BrowserBroker.E2E.${process.pid}.${browserName}`;

  // Native host: a copy of the agent build with test-only trust settings.
  const hostDir = path.join(tmp, 'host');
  fs.cpSync(AGENT_OUT, hostDir, { recursive: true });
  const settingsPath = path.join(hostDir, 'appsettings.json');
  const settings = JSON.parse(fs.readFileSync(settingsPath, 'utf8'));
  settings.Agent = { ...settings.Agent, BrowserBrokerPipeName: pipeName, BrowserBrokerRequireService: false, BrowserExtensionAllowedIds: [EXT_ID] };
  fs.writeFileSync(settingsPath, JSON.stringify(settings, null, 2));
  const hostExe = path.join(hostDir, 'EndpointDlp.Agent.exe');
  const manifestPath = path.join(tmp, `${HOST_NAME}.json`);
  fs.writeFileSync(manifestPath, JSON.stringify({
    name: HOST_NAME, description: 'Aegis-DLP browser upload protection (E2E test copy)', path: hostExe, type: 'stdio',
    allowed_origins: [`chrome-extension://${EXT_ID}/`],
  }, null, 2));
  execFileSync('reg', ['add', b.regKey, '/ve', '/t', 'REG_SZ', '/d', manifestPath, '/f'], { stdio: 'ignore' });

  const filesDir = path.join(tmp, 'files');
  fs.mkdirSync(filesDir);
  const file = (name, text) => { const p = path.join(filesDir, name); fs.writeFileSync(p, text); return p; };

  const harnessConfig = path.join(tmp, 'harness.json');
  const writeHarnessConfig = (policy) => fs.writeFileSync(harnessConfig, JSON.stringify({
    dataDir: path.join(tmp, 'agent-data'), pipeName, hostExe, managerBaseUrl: manager?.url ?? null, apiToken: manager?.token ?? null, policy,
  }));

  return {
    tmp, b, pipeName, hostExe, file, writeHarnessConfig, harnessConfig,
    async cleanup() {
      try { execFileSync('reg', ['delete', b.regKey, '/f'], { stdio: 'ignore' }); } catch { /* already gone */ }
    },
  };
}

export async function launchBrowser(env, browserName) {
  const profile = path.join(env.tmp, 'profile');
  const context = await chromium.launchPersistentContext(profile, {
    ...BROWSERS[browserName].launch,
    headless: false,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, '--headless=new', '--no-first-run'],
  });
  let sw = context.serviceWorkers().find((w) => w.url().includes(EXT_ID));
  if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
  if (!sw.url().includes(EXT_ID)) throw new Error(`unexpected extension id: ${sw.url()}`);
  return { context, sw };
}

// Clicks a button inside the extension's CLOSED shadow root the way a user
// would: finds it through DevTools' piercing DOM, then clicks its centre.
export async function clickExtensionButton(context, page, label, timeoutMs = 15000) {
  const cdp = await context.newCDPSession(page);
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true });
    const find = (n) => {
      if (n.nodeName === 'BUTTON' && (n.children || []).some((c) => c.nodeValue === label)) return n;
      for (const c of [...(n.children || []), ...(n.shadowRoots || [])]) { const f = find(c); if (f) return f; }
      return null;
    };
    const button = find(root);
    if (button) {
      const { model } = await cdp.send('DOM.getBoxModel', { backendNodeId: button.backendNodeId });
      const [x1, y1, , , x3, y3] = model.content;
      await page.mouse.click((x1 + x3) / 2, (y1 + y3) / 2);
      await cdp.detach();
      return true;
    }
    await sleep(250);
  }
  await cdp.detach();
  throw new Error(`button "${label}" not shown`);
}

export async function extensionButtonShown(context, page, label) {
  try {
    const cdp = await context.newCDPSession(page);
    const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true });
    await cdp.detach();
    const find = (n) => (n.nodeName === 'BUTTON' && (n.children || []).some((c) => c.nodeValue === label))
      || [...(n.children || []), ...(n.shadowRoots || [])].some(find);
    return find(root);
  } catch {
    return false;
  }
}

export async function waitForGate(sw, predicate, timeoutMs = 20000) {
  const end = Date.now() + timeoutMs;
  let last;
  while (Date.now() < end) {
    // The extension APIs bind to the worker shortly after it starts.
    last = await sw.evaluate(() => (globalThis.chrome && chrome.storage ? chrome.storage.local.get(['aegisGate', 'aegisConfig']) : null)).catch(() => null);
    if (!last) { await sleep(250); continue; }
    if (predicate(last)) return last;
    await sleep(250);
  }
  throw new Error(`extension state not reached: ${JSON.stringify(last)}`);
}

// ---------------------------------------------------------------- tests

async function run() {
  const browserName = opt('browser', 'chromium');
  const manager = opt('manager') ? JSON.parse(fs.readFileSync(opt('manager'), 'utf8')) : null;
  const results = [];
  const check = (name, ok, detail = '') => {
    results.push({ name, ok: !!ok, detail });
    console.log(`${ok ? 'PASS' : 'FAIL'} [${browserName}] ${name}${detail ? ` -- ${detail}` : ''}`);
  };

  const env = await setupEnvironment(browserName, { manager });
  const upload = await startUploadServer();
  const base = `http://127.0.0.1:${upload.port}/`;
  let harness;
  let context;
  let version = 0;
  const nextVersion = () => new Date(Date.UTC(2026, 9, 12, 10, 0, ++version)).toISOString();
  const basePolicy = { enforcement: 'extension', incomplete_scan_action: 'allow', unknown_destination_action: 'allow' };

  async function applyPolicy(config) {
    const v = nextVersion();
    const r = await harness.cmd(`policy ${JSON.stringify(policyResponse(config, v))}`);
    if (r.ok !== 'policy') throw new Error(JSON.stringify(r));
    await waitForGate(sw, (s) => s.aegisConfig?.config?.policy_version === v, 15000);
    return v;
  }
  async function eventsFor(name, minCount = 1, timeoutMs = 15000) {
    const end = Date.now() + timeoutMs;
    let evs = [];
    while (Date.now() < end) {
      const r = await harness.cmd('events');
      evs = (r.events || []).filter((e) => e.selected_file_name === name);
      if (evs.length >= minCount) return evs;
      await sleep(500);
    }
    return evs;
  }
  const received = async () => (await (await fetch(`${base}received`)).json());
  const resetReceived = () => fetch(`${base}reset`, { method: 'POST' });
  let sw;

  try {
    env.writeHarnessConfig(policyResponse(basePolicy, nextVersion()));
    harness = new Harness(env.harnessConfig);
    const ready = await harness.next();
    check('broker harness started on a test pipe', ready.ready === true);

    ({ context, sw } = await launchBrowser(env, browserName));
    const gate = await waitForGate(sw, (s) => s.aegisGate?.agent === 'connected' && s.aegisGate?.configured);
    check('extension -> native host -> broker connected; config received', gate.aegisGate.enforce === true,
      `fallback ${gate.aegisGate.fallback_mode}, timeout ${gate.aegisGate.timeout_ms} ms`);

    const page = await context.newPage();
    if (process.env.AEGIS_E2E_VERBOSE) page.on('console', (m) => console.error(`  page: ${m.text()}`));
    await page.goto(base);

    // 1. Allowed: a native form post reaches the server.
    const allowedFile = env.file('allowed-report.txt', 'quarterly numbers, nothing sensitive');
    await page.setInputFiles('#nativeFile', allowedFile);
    await page.waitForFunction(() => document.getElementById('nativeFile').files.length === 1, null, { timeout: 15000 });
    await Promise.all([page.waitForNavigation(), page.click('#nativeSubmit')]);
    let got = await received();
    const allowedSha = crypto.createHash('sha256').update(fs.readFileSync(allowedFile)).digest('hex');
    check('allowed upload (native form) reaches the test server', got.some((r) => r.name === 'allowed-report.txt' && r.sha256 === allowedSha));
    let evs = await eventsFor('allowed-report.txt');
    check('allowed attempt recorded: allowed, outcome verified, upload outcome unknown',
      evs[0]?.enforcement_status === 'allowed' && evs[0]?.outcome === 'released' && evs[0]?.outcome_verified === true
        && evs[0]?.upload_state === 'upload_outcome_unknown' && evs[0]?.upload_status === 'unknown',
      evs[0] && `${evs[0].enforcement_status}/${evs[0].upload_state}`);

    // 2. Blocked destination, JS fetch upload: nothing is sent.
    const blockVersion = await applyPolicy({ ...basePolicy, action: 'block', blocked_destinations: ['127.0.0.1'] });
    await page.goto(base);
    await resetReceived();
    const blockedFile = env.file('blocked-report.txt', 'this file must not leave');
    await page.setInputFiles('#jsFile', blockedFile);
    await page.waitForSelector('aegis-dlp-notice', { state: 'attached', timeout: 15000 });
    await sleep(1500);
    got = await received();
    const pageState = await page.evaluate(() => ({ files: document.getElementById('jsFile').files.length, uploads: window.__uploads.length, sawSelection: window.__lastJsSelection ?? null }));
    check('policy block: the page never received the file and nothing reached the server',
      got.length === 0 && pageState.files === 0 && pageState.uploads === 0 && pageState.sawSelection === null, JSON.stringify(pageState));
    evs = await eventsFor('blocked-report.txt');
    const be = evs[0];
    check('blocked attempt recorded: blocked, upload_blocked, prevented, verified token, same policy version',
      be?.enforcement_status === 'blocked' && be?.upload_state === 'upload_blocked' && be?.upload_status === 'prevented'
        && be?.outcome_verified === true && be?.policy_version === blockVersion && be?.decision_reason === 'blocked_destination',
      be && `${be.enforcement_status}/${be.upload_state}/${be.policy_version}`);
    check('state history: selected -> observed -> requested -> returned -> blocked',
      JSON.stringify(be?.state_history?.map((s) => s.state)) === JSON.stringify(['file_selected', 'upload_attempt_observed', 'decision_requested', 'decision_returned', 'upload_blocked']));

    // 3. Multiple files, one form: all withheld together.
    await page.goto(base);
    await page.setInputFiles('#jsFile', [env.file('multi-a.txt', 'a'), env.file('multi-b.txt', 'b')]);
    await sleep(2500);
    got = await received();
    evs = [...await eventsFor('multi-a.txt'), ...await eventsFor('multi-b.txt')];
    check('two files in one attempt: both withheld, one attempt id, file indexes 0 and 1',
      got.length === 0 && evs.length === 2 && evs[0].attempt_id === evs[1].attempt_id
        && evs.map((e) => e.attempt_file_index).sort().join() === '0,1' && evs.every((e) => e.attempt_file_count === 2));

    // 4. Warn (confirm): cancel keeps the file; continue uploads it.
    await applyPolicy({ ...basePolicy, action: 'warn', blocked_destinations: ['127.0.0.1'] });
    await page.goto(base);
    await page.setInputFiles('#jsFile', env.file('warn-cancel.txt', 'cancel me'));
    await clickExtensionButton(context, page, 'Cancel upload');
    await sleep(1500);
    got = await received();
    evs = await eventsFor('warn-cancel.txt');
    check('warn + cancel: nothing sent; recorded warned_cancelled / upload_blocked',
      got.length === 0 && evs[0]?.enforcement_status === 'warned_cancelled' && evs[0]?.upload_state === 'upload_blocked', evs[0]?.enforcement_status);
    await page.goto(base);
    await page.setInputFiles('#jsFile', env.file('warn-proceed.txt', 'proceed'));
    await clickExtensionButton(context, page, 'Upload anyway');
    await sleep(1500);
    got = await received();
    evs = await eventsFor('warn-proceed.txt');
    check('warn + continue: the file reaches the server; recorded warned_proceeded',
      got.some((r) => r.name === 'warn-proceed.txt') && evs[0]?.enforcement_status === 'warned_proceeded', evs[0]?.enforcement_status);
    await resetReceived();

    // 5. Decision timeout, fail_closed then fail_open (the agent is slow).
    await harness.cmd('delay 4000');
    await applyPolicy({ ...basePolicy, decision_timeout_ms: 1000, fallback_mode: 'fail_closed' });
    await page.goto(base);
    await page.setInputFiles('#jsFile', env.file('timeout-closed.txt', 'slow agent'));
    await sleep(3000);
    got = await received();
    evs = await eventsFor('timeout-closed.txt', 1, 20000);
    const tc = evs[0];
    check('timeout + fail_closed: withheld; recorded fallback_blocked after decision_timeout',
      got.length === 0 && tc?.enforcement_status === 'fallback_blocked' && tc?.decision_source === 'fallback'
        && tc?.state_history?.some((s) => s.state === 'decision_timeout') && tc?.upload_state === 'upload_blocked',
      tc && `${tc.enforcement_status}/${tc.state_history?.map((s) => s.state).join('>')}`);
    check('fail_closed shows a message with a bounded retry', await extensionButtonShown(context, page, 'Try again'));
    await applyPolicy({ ...basePolicy, decision_timeout_ms: 1000, fallback_mode: 'fail_open' });
    await page.goto(base);
    await page.setInputFiles('#jsFile', env.file('timeout-open.txt', 'slow agent, open'));
    await sleep(3000);
    got = await received();
    evs = await eventsFor('timeout-open.txt', 1, 20000);
    check('timeout + fail_open: the file is sent; recorded fallback_allowed, outcome unknown',
      got.some((r) => r.name === 'timeout-open.txt') && evs[0]?.enforcement_status === 'fallback_allowed' && evs[0]?.upload_state === 'upload_outcome_unknown',
      evs[0]?.enforcement_status);
    await harness.cmd('delay 0');
    await resetReceived();

    // 6. Drag and drop (trusted drop via the browser's input pipeline).
    await applyPolicy({ ...basePolicy, action: 'block', blocked_destinations: ['127.0.0.1'] });
    await page.goto(base);
    const dropFile = env.file('dropped.txt', 'dropped content');
    const cdp = await context.newCDPSession(page);
    const box = await page.locator('#dropZone').boundingBox();
    const at = { x: box.x + 20, y: box.y + 20 };
    const data = { items: [], files: [dropFile], dragOperationsMask: 1 };
    for (const type of ['dragEnter', 'dragOver', 'drop']) await cdp.send('Input.dispatchDragEvent', { type, ...at, data });
    await sleep(2500);
    got = await received();
    evs = await eventsFor('dropped.txt');
    check('drag and drop onto a page handler: blocked, nothing sent', got.length === 0 && evs[0]?.mechanism === 'drag_drop'
      && evs[0]?.enforcement_status === 'blocked', evs[0] && `${evs[0].mechanism}/${evs[0].enforcement_status}`);
    await applyPolicy(basePolicy);
    await page.goto(base);
    const cdp2 = await context.newCDPSession(page);
    const box2 = await page.locator('#dropZone').boundingBox();
    for (const type of ['dragEnter', 'dragOver', 'drop']) await cdp2.send('Input.dispatchDragEvent', { type, x: box2.x + 20, y: box2.y + 20, data: { items: [], files: [env.file('dropped-ok.txt', 'ok')], dragOperationsMask: 1 } });
    await sleep(2500);
    got = await received();
    check('drag and drop when allowed: re-dispatched drop reaches the page and uploads', got.some((r) => r.name === 'dropped-ok.txt' && r.via === 'drop'));
    await resetReceived();

    // 7. Known gap: an input inside a CLOSED shadow root is not intercepted.
    await applyPolicy({ ...basePolicy, action: 'block', blocked_destinations: ['127.0.0.1'] });
    await page.goto(base);
    const shadowInput = await page.evaluateHandle(() => window.__shadowInput);
    await shadowInput.asElement().setInputFiles(env.file('shadow.txt', 'through a closed shadow root'));
    await sleep(2000);
    got = await received();
    evs = await eventsFor('shadow.txt', 1, 3000);
    check('KNOWN GAP reproduced: closed-shadow-root input is not intercepted (uploaded, no attempt recorded)',
      got.some((r) => r.name === 'shadow.txt') && evs.length === 0);
    await resetReceived();

    // 8. Agent unavailable (broker stopped) with fail_closed: withheld; the
    //    fallback is queued by the extension and reported after reconnecting.
    await applyPolicy({ ...basePolicy, fallback_mode: 'fail_closed' });
    await harness.stop();
    await waitForGate(sw, (s) => s.aegisGate?.agent !== 'connected', 20000);
    await page.goto(base);
    await page.setInputFiles('#jsFile', env.file('agent-down.txt', 'agent is down'));
    await sleep(2500);
    got = await received();
    check('agent unavailable + fail_closed: withheld, nothing sent', got.length === 0);
    const pending = await sw.evaluate(() => chrome.storage.local.get('aegisPendingReports'));
    check('the fallback report is queued in the extension while the agent is down', (pending.aegisPendingReports || []).length >= 1);
    env.writeHarnessConfig(policyResponse({ ...basePolicy, fallback_mode: 'fail_closed' }, nextVersion()));
    harness = new Harness(env.harnessConfig);
    await harness.next();
    await waitForGate(sw, (s) => s.aegisGate?.agent === 'connected', 90000);
    evs = await eventsFor('agent-down.txt', 1, 20000);
    check('after the agent returns, the fallback is recorded: fallback_blocked via enforcement_unavailable',
      evs[0]?.enforcement_status === 'fallback_blocked' && evs[0]?.state_history?.some((s) => s.state === 'enforcement_unavailable'),
      evs[0] && evs[0].state_history?.map((s) => s.state).join('>'));

    // 9. Duplicate / replayed reports don't create duplicate events.
    const all = (await harness.cmd('events')).events || [];
    const ids = all.map((e) => e.event_id);
    check('no duplicate event ids', new Set(ids).size === ids.length, `${ids.length} events`);
    check('every event says the upload itself was not confirmed (prevented or unknown)', all.every((e) => ['prevented', 'unknown'].includes(e.upload_status)));
  } catch (err) {
    check('run completed without an unexpected error', false, err.stack.split('\n').slice(0, 3).join(' | '));
  } finally {
    if (context) await context.close().catch(() => {});
    if (harness) await harness.stop();
    upload.server.close();
    await env.cleanup();
  }
  const failed = results.filter((r) => !r.ok);
  console.log(`\n[${browserName}] ${results.length - failed.length}/${results.length} checks passed`);
  fs.writeFileSync(path.join(env.tmp, 'results.json'), JSON.stringify(results, null, 2));
  process.exitCode = failed.length ? 1 : 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  run();
}
