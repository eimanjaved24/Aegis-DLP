// Real-browser test with the NATIVE file dialog: the browser is headed, a
// click on the page's <input type=file> opens the real Windows dialog, and
// choose-in-dialog.ps1 picks a file in it through UI Automation. The native
// host (launched by the browser, in this session) observes the dialog and
// hands the path to the agent as a hint, so the agent can verify the file
// (name, size, time, SHA-256 against the browser's) and scan its content.
//
// Covers: content-based block (PII found by the agent's own scan), a clean
// file allowed by content, and a file changed after it was selected
// (hash mismatch -> stale -> never decided on stale content).
//
//   node test/e2e/run-dialog-e2e.mjs [--browser chromium|edge]
//
// Opens visible browser windows briefly; uses only temp files and 127.0.0.1.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { setupEnvironment, Harness, policyResponse, waitForGate, BROWSERS } from './run-e2e.mjs';
import { startUploadServer } from './upload-server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(HERE, '../../src');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const run = promisify(execFile);
const argv = process.argv.slice(2);
const browserName = argv.includes('--browser') ? argv[argv.indexOf('--browser') + 1] : 'chromium';

const results = [];
const check = (name, ok, detail = '') => {
  results.push({ name, ok: !!ok });
  console.log(`${ok ? 'PASS' : 'FAIL'} [${browserName}/dialog] ${name}${detail ? ` -- ${detail}` : ''}`);
};

async function chooseInDialog(page, selector, filePath) {
  const chooser = run('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', path.join(HERE, 'choose-in-dialog.ps1'), '-Path', filePath], { timeout: 30000 });
  await page.click(selector); // opens the real dialog (no Playwright file-chooser interception)
  const { stdout } = await chooser;
  if (!stdout.includes('chosen')) throw new Error('dialog helper failed');
}

const env = await setupEnvironment(browserName);
const upload = await startUploadServer();
const base = `http://127.0.0.1:${upload.port}/`;
let harness;
let context;
let version = 0;
const nextVersion = () => new Date(Date.UTC(2026, 9, 12, 11, 0, ++version)).toISOString();
const received = async () => (await (await fetch(`${base}received`)).json());

try {
  env.writeHarnessConfig(policyResponse({ enforcement: 'extension', action: 'block', incomplete_scan_action: 'allow' }, nextVersion()));
  harness = new Harness(env.harnessConfig);
  await harness.next();
  context = await chromium.launchPersistentContext(path.join(env.tmp, 'profile'), {
    ...BROWSERS[browserName].launch, headless: false,
    args: [`--disable-extensions-except=${EXT}`, `--load-extension=${EXT}`, '--no-first-run'],
  });
  let sw = context.serviceWorkers().find((w) => w.url().includes('bhkdnhmbcfdkgnibeekknmpkfhkdjgbn'));
  if (!sw) sw = await context.waitForEvent('serviceworker', { timeout: 15000 });
  await waitForGate(sw, (s) => s.aegisGate?.agent === 'connected' && s.aegisGate?.configured);
  const page = await context.newPage();
  const events = async (name) => {
    for (let i = 0; i < 30; i++) {
      const evs = ((await harness.cmd('events')).events || []).filter((e) => e.selected_file_name === name);
      if (evs.length) return evs;
      await sleep(500);
    }
    return [];
  };

  // 1. Content-based block: the agent scans the file the dialog picked.
  const sensitive = env.file('customer-list.csv', 'name,cnic\nAyesha Khan,35202-1234567-1\nBilal Ahmed,42101-7654321-3\n');
  await page.goto(base);
  await chooseInDialog(page, '#jsFile', sensitive);
  await sleep(3000);
  let ev = (await events('customer-list.csv'))[0];
  check('content-based block: the agent found the path via the dialog and verified the bytes (SHA-256)',
    ev?.file_identity === 'verified_hash' && ev?.evidence?.includes('file_dialog_path'), ev && `${ev.file_identity}/${ev.evidence}`);
  check('the agent\'s own scan found PII (categories and counts only) and the policy blocked it',
    ev?.classification === 'confidential' && ev?.pii_findings?.some((f) => f.type === 'national_id' && f.count === 2)
      && ev?.decision_reason === 'sensitive_content' && ev?.enforcement_status === 'blocked', ev && `${ev.classification}/${ev.decision_reason}/${ev.enforcement_status}`);
  check('nothing reached the server; the page never had the file',
    (await received()).length === 0 && (await page.evaluate(() => window.__uploads.length)) === 0);
  check('no raw PII in the event', !JSON.stringify(ev || {}).includes('35202-1234567-1'));

  // 2. A clean file is allowed by content and uploaded.
  const clean = env.file('lunch-menu.txt', 'rice, daal, salad');
  await page.goto(base);
  await chooseInDialog(page, '#jsFile', clean);
  await sleep(3000);
  ev = (await events('lunch-menu.txt'))[0];
  check('clean file: scanned completely, nothing found (internal), allowed, uploaded',
    ev?.classification === 'internal' && ev?.content_scan_status === 'completed' && ev?.enforcement_status === 'allowed'
      && (await received()).some((r) => r.name === 'lunch-menu.txt'), ev && `${ev.classification}/${ev.enforcement_status}`);

  // 3. The file changes after the browser read it, before the agent scans it.
  await harness.cmd(`policy ${JSON.stringify(policyResponse({ enforcement: 'extension', action: 'block', incomplete_scan_action: 'block' }, nextVersion()))}`);
  await waitForGate(sw, (s) => s.aegisConfig?.config?.policy_version === new Date(Date.UTC(2026, 9, 12, 11, 0, version)).toISOString(), 15000);
  await harness.cmd('delay 4000');
  const changing = env.file('changing.txt', 'version A of the text');
  const mtime = fs.statSync(changing).mtime;
  await page.goto(base);
  await chooseInDialog(page, '#jsFile', changing);
  await sleep(1000);
  fs.writeFileSync(changing, 'version B of the text'); // same length, different bytes
  fs.utimesSync(changing, mtime, mtime);              // and the same timestamp
  await sleep(5000);
  ev = (await events('changing.txt'))[0];
  check('changed after selection: hash mismatch detected, scan marked stale, never decided on stale content',
    ev?.file_identity === 'mismatch' && ev?.content_scan_status === 'stale' && ev?.decision_reason === 'incomplete_scan'
      && ev?.enforcement_status === 'blocked', ev && `${ev.file_identity}/${ev.content_scan_status}/${ev.enforcement_status}`);
  check('the changed file did not reach the server', !(await received()).some((r) => r.name === 'changing.txt'));
} catch (err) {
  check('run completed without an unexpected error', false, err.stack.split('\n').slice(0, 3).join(' | '));
} finally {
  if (context) await context.close().catch(() => {});
  if (harness) await harness.stop();
  upload.server.close();
  await env.cleanup();
}
const failed = results.filter((r) => !r.ok).length;
console.log(`\n[${browserName}/dialog] ${results.length - failed}/${results.length} checks passed`);
process.exitCode = failed ? 1 : 0;
