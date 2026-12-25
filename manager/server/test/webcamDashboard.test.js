// Webcam security, end to end on the server side and in a real browser:
//
//   synthetic agent events -> POST /api/agents/webcam-events -> migrated
//   schema (PGlite) -> incident / alert / risk -> console API -> the built
//   dashboard, signed in, in headless Edge
//
// Nothing here is a real camera detection. The browser talks only to this
// process: every other address is refused, so the hosted project named in
// manager/frontend/.env is never contacted.
//
// Skipped (and reported as skipped) without Edge, the dashboard's
// node_modules or browser-extension's playwright-core.
process.env.SUPABASE_URL ||= 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY ||= 'dummy-service-role-key';

const { test, describe, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createMigratedDb } = require('./helpers/migratedDb');
const { makeRpcClient } = require('./helpers/uebaDb');
const { postgrestOverDb } = require('./helpers/postgrestOverDb');
const { supabase } = require('../src/lib/supabaseClient');

const ROOT = path.join(__dirname, '../../..');
const FRONTEND = path.join(ROOT, 'manager/frontend');
const VITE = path.join(FRONTEND, 'node_modules/vite/dist/node/index.js');
const PLAYWRIGHT = path.join(ROOT, 'browser-extension/node_modules/playwright-core');
const EDGE = [process.env['ProgramFiles(x86)'], process.env.ProgramFiles].filter(Boolean)
  .map((d) => path.join(d, 'Microsoft/Edge/Application/msedge.exe')).find((p) => fs.existsSync(p));
const missing = [[EDGE, 'Edge'], [fs.existsSync(VITE), 'manager/frontend/node_modules'], [fs.existsSync(PLAYWRIGHT), 'browser-extension/node_modules']]
  .filter(([ok]) => !ok).map(([, what]) => what);

const uuid = () => crypto.randomUUID();
const NOW = Date.now();
const at = (minutesAgo) => new Date(NOW - minutesAgo * 60_000).toISOString();
const MODEL = { model_name: 'webcam-detector-pretrained', model_version: 'pretrained-6ac2849833dc' };
const phone = (minutesAgo, confidence, over = {}) => ({
  event_id: uuid(), schema_version: 1, event_type: 'phone_detected', occurred_at: at(minutesAgo), windows_session_id: 2, user_name: 'CORP\\alice',
  user_sid: null, user_attribution: 'console_session', webcam_device_id: 'camera-0', detection_class: 'phone', confidence, ...MODEL,
  supported_classes: null, detection_source: 'webcam_model', status_reason: null, recurrence_count: 3, first_seen_at: at(minutesAgo),
  last_seen_at: at(minutesAgo), mode: 'log_only', ...over,
});
const started = (minutesAgo) => phone(minutesAgo, null, {
  event_type: 'webcam_monitoring_started', detection_class: null, recurrence_count: null, first_seen_at: null, last_seen_at: null,
  detection_source: 'agent', supported_classes: ['phone'],
});

describe('webcam security in the dashboard', { skip: missing.length ? `not installed: ${missing.join(', ')}` : false, timeout: 180_000 }, () => {
  let db; let server; let base; let browser; let dist; let endpointId; let agentToken;
  let failWebcamApi = false;
  const ids = {};
  const refused = new Set(); // addresses outside this process
  const original = { from: supabase.from, rpc: supabase.rpc, getUser: supabase.auth.getUser };
  const q = async (sql, p) => (await db.query(sql, p)).rows;
  const post = async (route, body, bearer) => {
    const r = await fetch(`${base}${route}`, { method: 'POST', headers: { 'content-type': 'application/json', ...(bearer ? { authorization: `Bearer ${bearer}` } : {}) }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  const send = async (events) => { const r = await post('/api/agents/webcam-events', { events }, agentToken); assert.equal(r.status, 200, JSON.stringify(r.body)); };
  const token = (role, aal) => jwt.sign({ sub: ids[role], aal, role: 'authenticated' }, 'test', { expiresIn: '1h' });

  before(async () => {
    ({ db } = await createMigratedDb());
    for (const role of ['admin', 'auditor', 'read_only']) {
      [{ id: ids[role] }] = await q('insert into auth.users (email) values ($1) returning id', [`${role}@example.test`]);
      await q('insert into public.profiles (id, email, role) values ($1, $2, $3) on conflict (id) do update set role = $3', [ids[role], `${role}@example.test`, role]);
    }
    supabase.from = postgrestOverDb(db).from;
    supabase.rpc = makeRpcClient(db).rpc;
    supabase.auth.getUser = async (t) => ({ data: { user: { id: jwt.decode(t).sub, email: 'x@example.test' } }, error: null });

    const app = express();
    app.use(express.json({ limit: '2mb' }));
    app.use('/api/agents', require('../src/routes/agents').router);
    app.use('/api', (req, res, next) => (failWebcamApi && req.path.startsWith('/webcam') ? res.status(500).json({ error: 'internal error' }) : next()));
    for (const r of ['policies', 'incidents', 'alerts', 'webcamEvents']) app.use('/api', require(`../src/routes/${r}`)); // eslint-disable-line global-require
    // The few tables the dashboard reads from Supabase directly.
    app.all('/rest/v1/:table', async (req, res) => {
      if (!['GET', 'HEAD'].includes(req.method)) return res.status(405).json({ message: 'read only' });
      let rows = [];
      if (req.params.table === 'profiles') rows = await q('select id, role from public.profiles where id = $1', [String(req.query.id).replace('eq.', '')]);
      if (req.params.table === 'endpoints') rows = await q('select * from public.endpoints order by hostname');
      if (req.params.table === 'incidents') {
        rows = await q(`select i.*, json_build_object('id', e.id, 'hostname', e.hostname, 'display_name', e.display_name) as endpoints
          from public.incidents i join public.endpoints e on e.id = i.endpoint_id order by i.created_at desc`);
        const after_ = /^gt\.(.+)$/.exec(req.query.created_at || '')?.[1];
        if (after_) rows = rows.filter((r) => Date.parse(r.created_at) > Date.parse(after_));
      }
      return res.set('content-range', `0-${Math.max(0, rows.length - 1)}/${rows.length}`).json(rows);
    });
    dist = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-webcam-dashboard-'));
    app.use(express.static(dist));
    server = app.listen(0, '127.0.0.1');
    await new Promise((r) => { server.once('listening', r); });
    base = `http://127.0.0.1:${server.address().port}`;

    // The process environment wins over manager/frontend/.env in Vite.
    Object.assign(process.env, { VITE_API_URL: base, VITE_SUPABASE_URL: base, VITE_SUPABASE_ANON_KEY: 'test-anon-key' });
    const { build } = await import(pathToFileURL(VITE).href);
    await build({ root: FRONTEND, configFile: path.join(FRONTEND, 'vite.config.js'), logLevel: 'error', build: { outDir: dist, emptyOutDir: true, minify: false } });

    await q("insert into public.enrollment_codes (code) values ('A')");
    ({ body: { endpoint_id: endpointId, token: agentToken } } = await post('/api/agents/register',
      { hostname: 'WS-042', os_version: 'Windows 10', agent_version: '1.0.0', device_guid: uuid(), enrollment_code: 'A' }));
    assert.ok(endpointId);

    const { chromium } = require(PLAYWRIGHT); // eslint-disable-line global-require
    browser = await chromium.launch({ executablePath: EDGE, headless: true });
  });
  after(async () => {
    await browser?.close();
    Object.assign(supabase, { from: original.from, rpc: original.rpc });
    supabase.auth.getUser = original.getUser;
    server?.closeAllConnections();
    server?.close();
    await db?.close();
    if (dist) fs.rmSync(dist, { recursive: true, force: true });
  });

  // A signed-in dashboard. aal2 = the authenticator code was entered.
  async function open(role, aal) {
    const context = await browser.newContext({ viewport: { width: 1500, height: 1000 }, reducedMotion: 'reduce' });
    await context.route((url) => url.origin !== base, (route) => { refused.add(new URL(route.request().url()).host); return route.abort(); });
    const session = { access_token: token(role, aal), refresh_token: 'r', token_type: 'bearer', expires_in: 3600, expires_at: Math.floor(Date.now() / 1000) + 3600,
      user: { id: ids[role], aud: 'authenticated', email: `${role}@example.test`, factors: role === 'admin' ? [{ id: uuid(), factor_type: 'totp', status: 'verified' }] : [] } };
    await context.addInitScript((s) => localStorage.setItem('sb-127-auth-token', s), JSON.stringify(session));
    const page = await context.newPage();
    page.setDefaultTimeout(15_000);
    const seen = { images: [], errors: [], webcamCalls: [] };
    page.on('pageerror', (e) => seen.errors.push(e.message));
    page.on('request', (r) => { if (r.url().includes('/api/webcam')) seen.webcamCalls.push(r.url()); });
    page.on('response', (r) => { if (r.url().includes('/api/webcam')) seen.images.push(r.headers()['content-type']); });
    await page.goto(base);
    return { context, page, seen };
  }
  const nav = (page, name) => page.locator('.ac-side').getByRole('button', { name, exact: true });
  const eventTable = (page) => page.locator('.ac-legacy table').last();
  const eventRows = (page) => eventTable(page).locator('tbody tr');
  const settled = async (page, count) => {
    await page.waitForFunction((n) => {
      const t = [...document.querySelectorAll('.ac-legacy table')].at(-1);
      return t && !t.innerText.includes('Loading...') && t.querySelectorAll('tbody tr').length === n;
    }, count);
  };

  test('nothing stored: the page says so', async () => {
    const { context, page, seen } = await open('admin', 'aal2');
    await nav(page, 'Webcam Security').click();
    await page.getByText('No webcam events for these filters.').waitFor();
    await page.getByText(/No endpoint has a webcam policy/).waitFor();
    assert.deepEqual(seen.errors, []);
    await context.close();
  });

  test('stored events are shown, opened, filtered, sorted and paged, without any picture', async () => {
    const { body: policy } = await post('/api/policies', { name: 'Webcam pilot', type: 'monitor_webcam', enabled: true, target_type: 'all', target_id: null,
      webcam_config: { confidence_threshold: 0.4 } }, token('admin', 'aal2'));
    assert.ok(policy.id, JSON.stringify(policy));
    const provenance = { policy_id: policy.id, policy_version: 1, policy_content_hash: policy.content_hash, policy_decision_id: uuid() };
    const newest = phone(1, 0.91, provenance);
    // 1 newest + 1 status + 53 older ones = 55 rows, i.e. two pages of 50.
    await send([started(100), newest, ...Array.from({ length: 53 }, (_, i) => phone(10 + i, 0.5, provenance))]);

    const { context, page, seen } = await open('admin', 'aal2');
    await nav(page, 'Webcam Security').click();
    await settled(page, 50);
    const first = eventRows(page).first();
    for (const text of ['WS-042', 'CORP\\alice', 'camera-0', 'Phone detected', '91%', 'webcam-detector-pretrained', 'log only · v1', 'incident raised']) {
      assert.ok((await first.innerText()).includes(text), `first row shows ${text}`);
    }
    const overview = await page.locator('.ac-legacy').innerText();
    for (const text of ['Webcam pilot · v1', 'enabled, log only', '40%', 'detects: phone', 'Phone detected: 54']) assert.ok(overview.includes(text), `overview shows ${text}`);

    await first.click();
    await page.getByText(newest.event_id).waitFor();
    const detail = await eventRows(page).nth(1).innerText();
    for (const re of [/Class: phone/, /Model version: pretrained-6ac2849833dc/, /Policy version: 1/, /Received: \S/, /Windows session: 2/,
      /Incident: Phone seen by the webcam/, /Alert: warning/, /Event risk: \d+/]) assert.match(detail, re);
    await first.click();

    await page.getByRole('button', { name: 'Next' }).click();
    await settled(page, 5);
    await page.getByText('Page 2 of 2').waitFor();

    await page.getByLabel('Minimum confidence').fill('0.9');
    await page.getByRole('button', { name: 'Apply' }).click();
    await settled(page, 1);
    await page.getByRole('button', { name: 'Clear' }).click();
    await settled(page, 50);
    await page.locator('.ac-legacy form select').nth(1).selectOption('webcam_monitoring_started');
    await page.getByRole('button', { name: 'Apply' }).click();
    await settled(page, 1);
    assert.match(await eventRows(page).first().innerText(), /Monitoring started/);
    await page.getByRole('button', { name: 'Clear' }).click();
    await settled(page, 50);
    await page.getByRole('button', { name: /^Confidence/ }).click();
    await page.getByRole('button', { name: 'Confidence ↓' }).waitFor();
    await settled(page, 50);
    assert.match(await eventRows(page).first().innerText(), /91%/);

    assert.equal(await page.locator('.ac-legacy').locator('img, video, canvas, picture').count(), 0);
    assert.ok(seen.images.length > 0 && seen.images.every((t) => /^application\/json/.test(t)), 'the webcam API serves JSON only');
    assert.deepEqual(seen.errors, []);
    await context.close();
  });

  test('webcam incidents have their own channel on the live map and an axis on the charts page', async () => {
    const n = (await q("select count(*)::int as n from public.incidents where source = 'webcam'"))[0].n;
    assert.ok(n > 0);
    const { context, page } = await open('admin', 'aal2');
    await nav(page, 'Live Map').click();
    const channel = (name) => page.locator('g.lm-node').filter({ has: page.locator('title', { hasText: new RegExp(`^${name}$`) }) }).locator('.lm-cnt');
    await channel('Webcam').waitFor();
    assert.equal(await channel('Webcam').textContent(), String(n));
    assert.equal(await channel('USB').count(), 0, 'not counted as USB');
    await nav(page, 'Charts').click();
    await page.locator('svg text', { hasText: /^Webcam/ }).first().waitFor();
    await context.close();
  });

  test('an API failure is shown as an error, not as an empty list', async () => {
    failWebcamApi = true;
    const { context, page } = await open('admin', 'aal2');
    await nav(page, 'Webcam Security').click();
    await page.getByText(/Failed to load webcam events/).waitFor();
    await page.getByText(/Failed to load the monitoring status/).waitFor();
    assert.equal(await page.getByText('No webcam events for these filters.').count(), 0);
    failWebcamApi = false;
    await page.getByRole('button', { name: 'Refresh' }).click();
    await settled(page, 50);
    await context.close();
  });

  test('auditor sees the page; read_only and an admin without the MFA step do not', async () => {
    const auditor = await open('auditor', 'aal1');
    await nav(auditor.page, 'Webcam Security').click();
    await settled(auditor.page, 50);
    await auditor.context.close();

    const reader = await open('read_only', 'aal1');
    await nav(reader.page, 'Endpoints').waitFor();
    assert.equal(await nav(reader.page, 'Webcam Security').count(), 0);
    assert.deepEqual(reader.seen.webcamCalls, []);
    await reader.context.close();

    const noMfa = await open('admin', 'aal1');
    await noMfa.page.getByText('Verify your authentication code to continue').waitFor();
    assert.equal(await noMfa.page.getByText('Webcam Security').count(), 0);
    assert.deepEqual(noMfa.seen.webcamCalls, []);
    await noMfa.context.close();
  });

  test('the browser was never allowed to reach another host', () => {
    // Only the web fonts are asked for; anything else would be a leak.
    assert.deepEqual([...refused].filter((h) => !/^fonts\.(googleapis|gstatic)\.com$/.test(h)), []);
  });
});
