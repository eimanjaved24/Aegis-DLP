// Dummy Supabase credentials so requiring src/routes/agents.js (which
// transitively requires src/lib/supabaseClient.js) doesn't throw at import
// time. The Supabase client is lazy -- it makes no network contact until a
// query runs -- and these tests never reach a handler that queries Supabase
// on the limit-failure path (the register/tamper handlers validate the
// request and return 400/401 before any DB call).
process.env.SUPABASE_URL = process.env.SUPABASE_URL || 'https://example.supabase.co';
process.env.SUPABASE_SERVICE_ROLE_KEY =
  process.env.SUPABASE_SERVICE_ROLE_KEY || 'dummy-service-role-key';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const {
  createLimiter,
  RATE_LIMIT_DEFAULTS,
  registerLimiter,
  uninstallVerifyLimiter,
  tamperAlertLimiter,
} = require('../src/middleware/rateLimit');
const { router: agentsRouter } = require('../src/routes/agents');

// ---------------------------------------------------------------------------
// Configuration tests -- lock the selected defaults so they cannot drift
// silently.
// ---------------------------------------------------------------------------
describe('agent-facing rate limit configuration', () => {
  test('register defaults to 20 requests per 10 minutes', () => {
    assert.strictEqual(RATE_LIMIT_DEFAULTS.register.max, 20);
    assert.strictEqual(RATE_LIMIT_DEFAULTS.register.windowMs, 600_000);
  });

  test('uninstall-token/verify defaults to 10 requests per minute', () => {
    assert.strictEqual(RATE_LIMIT_DEFAULTS.uninstallVerify.max, 10);
    assert.strictEqual(RATE_LIMIT_DEFAULTS.uninstallVerify.windowMs, 60_000);
  });

  test('tamper-alert defaults to 10 requests per minute', () => {
    assert.strictEqual(RATE_LIMIT_DEFAULTS.tamperAlert.max, 10);
    assert.strictEqual(RATE_LIMIT_DEFAULTS.tamperAlert.windowMs, 60_000);
  });

  test('named limiters are exported and truthy', () => {
    assert.ok(registerLimiter);
    assert.ok(uninstallVerifyLimiter);
    assert.ok(tamperAlertLimiter);
  });
});

// ---------------------------------------------------------------------------
// Middleware contract tests -- prove the limiter itself behaves correctly
// (429, pass-through, headers, non-interference).
// ---------------------------------------------------------------------------
describe('createLimiter middleware contract', () => {
  test('allows requests up to the limit and returns 429 when exceeded', async () => {
    const lim = createLimiter({ windowMs: 60_000, max: 2, message: { error: 'too many requests' } });
    const app = express();
    app.use(express.json());
    app.post(
      '/limited',
      lim,
      (req, res) => res.json({ ok: true, code: 'handler-ran' })
    );
    app.post('/unrelated', (req, res) => res.json({ ok: true }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const results = [];
      for (let i = 1; i <= 3; i++) {
        const r = await fetch(`${base}/limited`, {
          method: 'POST',
          body: '{}',
          headers: { 'Content-Type': 'application/json' },
        });
        results.push({ i, status: r.status, body: await r.json() });
      }
      assert.deepStrictEqual(results, [
        { i: 1, status: 200, body: { ok: true, code: 'handler-ran' } },
        { i: 2, status: 200, body: { ok: true, code: 'handler-ran' } },
        { i: 3, status: 429, body: { error: 'too many requests' } },
      ]);
    } finally {
      server.close();
    }
  });

  test('does not rate-limit an unrelated route', async () => {
    const lim = createLimiter({ windowMs: 60_000, max: 2 });
    const app = express();
    app.use(express.json());
    app.post('/limited', lim, (req, res) => res.json({ ok: true }));
    app.post('/unrelated', (req, res) => res.json({ ok: true, path: '/unrelated' }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      for (let i = 0; i < 3; i++) {
        await fetch(`${base}/limited`, {
          method: 'POST',
          body: '{}',
          headers: { 'Content-Type': 'application/json' },
        });
      }
      const r = await fetch(`${base}/unrelated`, { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' } });
      assert.strictEqual(r.status, 200);
      assert.deepStrictEqual(await r.json(), { ok: true, path: '/unrelated' });
    } finally {
      server.close();
    }
  });

  test('emits standard rate-limit headers when under the limit', async () => {
    const lim = createLimiter({ windowMs: 60_000, max: 5 });
    const app = express();
    app.use(express.json());
    app.post('/limited', lim, (req, res) => res.json({ ok: true }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const r = await fetch(`${base}/limited`, {
        method: 'POST',
        body: '{}',
        headers: { 'Content-Type': 'application/json' },
      });
      assert.strictEqual(r.status, 200);
      assert.ok(
        r.headers.get('ratelimit-limit') !== null ||
          r.headers.get('ratelimit-remaining') !== null,
        'expected at least one standard rate-limit header'
      );
    } finally {
      server.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Integration tests -- real routes, real named limiters, dummy Supabase.
// Each test file is a separate child process (node --test default), so
// limiter singletons are local to this file.
// ---------------------------------------------------------------------------
describe('rate limiters wired to agent-facing routes', () => {
  test('register and tamper-alert pass through to real handlers under the limit', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/agents', agentsRouter);
    app.post('/ping', (req, res) => res.json({ ok: true }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const register1 = await fetch(`${base}/api/agents/register`, {
        method: 'POST',
        body: '{}',
        headers: { 'Content-Type': 'application/json' },
      });
      assert.strictEqual(register1.status, 400, 'register under limit must reach real validation');
      assert.deepStrictEqual(await register1.json(), { error: 'hostname is required' });

      const tamper1 = await fetch(`${base}/api/agents/tamper-alert`, {
        method: 'POST',
        body: '{}',
        headers: { 'Content-Type': 'application/json' },
      });
      assert.strictEqual(tamper1.status, 401, 'tamper-alert under limit must reach real auth');
      assert.deepStrictEqual(await tamper1.json(), { error: 'missing bearer token' });
    } finally {
      server.close();
    }
  });

  test('register returns 429 once its limit is exceeded', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/agents', agentsRouter);
    app.post('/ping', (req, res) => res.json({ ok: true }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const statuses = [];
      for (let i = 0; i < 21; i++) {
        const r = await fetch(`${base}/api/agents/register`, {
          method: 'POST',
          body: '{}',
          headers: { 'Content-Type': 'application/json' },
        });
        statuses.push(r.status);
      }
      assert.strictEqual(statuses.length, 21);
      assert.ok(
        statuses.filter((s) => s === 429).length >= 1,
        'at least one register request must be rate-limited (429)'
      );
      assert.ok(
        statuses.filter((s) => s === 400).length >= 1,
        'under-limit register requests must still reach the validation handler (400)'
      );
    } finally {
      server.close();
    }
  });

  test('register limiter is route-scoped and does not affect /ping', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/agents', agentsRouter);
    app.post('/ping', (req, res) => res.json({ ok: true }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      for (let i = 0; i < 21; i++) {
        await fetch(`${base}/api/agents/register`, {
          method: 'POST',
          body: '{}',
          headers: { 'Content-Type': 'application/json' },
        });
      }
      const r = await fetch(`${base}/ping`, { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json' } });
      assert.strictEqual(r.status, 200, 'unrelated route must not be affected by the register limiter');
    } finally {
      server.close();
    }
  });

  test('tamper-alert returns 429 once its own limit is exceeded', async () => {
    const app = express();
    app.use(express.json());
    app.use('/api/agents', agentsRouter);
    app.post('/ping', (req, res) => res.json({ ok: true }));

    const server = app.listen(0);
    const port = server.address().port;
    const base = `http://127.0.0.1:${port}`;
    try {
      const statuses = [];
      for (let i = 0; i < 11; i++) {
        const r = await fetch(`${base}/api/agents/tamper-alert`, {
          method: 'POST',
          body: '{}',
          headers: { 'Content-Type': 'application/json' },
        });
        statuses.push(r.status);
      }
      assert.strictEqual(statuses.length, 11);
      assert.ok(
        statuses.filter((s) => s === 429).length >= 1,
        'at least one tamper-alert request must be rate-limited (429)'
      );
      assert.ok(
        statuses.filter((s) => s === 401).length >= 1,
        'under-limit tamper-alert requests must still reach the auth handler (401)'
      );
    } finally {
      server.close();
    }
  });
});
