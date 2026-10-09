// UEBA-Lite Round 2 API: user behavioural baselines. See docs/ueba-baselines.md.
//
//   GET  /api/ueba/baselines/:userId               current baseline + statistics
//   GET  /api/ueba/baselines/:userId/statistics    rows in the anomaly engine's input contract
//   POST /api/ueba/baselines/:userId               create (first-time build)
//   POST /api/ueba/baselines/:userId/recalculate   recalculate / replace
//
// Auth: Supabase bearer token (requireAuth) + role (requireRole, which also
// enforces the MFA mandate for admin roles). Reads: admin / auditor /
// super_admin, the same as the Round 1 event routes. Writes (create,
// recalculate) are narrower -- admin / super_admin only -- because they cost
// database work and replace stored data; the read-only auditor role cannot
// trigger them. `read_only` gets 403 everywhere.
//
// The :userId path parameter is the only subject: no route lists or returns
// more than one user's baseline. Writes accept only `window_days` and `tz`;
// sufficiency thresholds are server configuration, so a caller cannot ask for
// a "ready" baseline built on thin data.

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const service = require('../lib/ueba/baseline/service');

const router = express.Router();

const readGuard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];
const writeGuard = [requireAuth, requireRole(['admin', 'super_admin'])];

function fail(res, err, tag) {
  if (err instanceof service.UebaInputError) return res.status(400).json({ error: err.message });
  if (err instanceof service.BaselineNotFoundError) return res.status(404).json({ error: err.message });
  if (err instanceof service.BaselineConflictError) return res.status(409).json({ error: err.message });
  if (err instanceof service.BaselineCooldownError) {
    res.set('Retry-After', String(err.retryAfterSeconds));
    return res.status(429).json({ error: err.message });
  }
  console.error(`[ueba-baseline] ${tag} failed:`, err.message);
  return res.status(500).json({ error: 'internal error' });
}

// Body must be absent or a plain object; only window_days and tz are read.
function buildOptions(req) {
  const body = req.body === undefined || req.body === null ? {} : req.body;
  if (typeof body !== 'object' || Array.isArray(body)) {
    throw new service.UebaInputError('request body must be a JSON object');
  }
  return { windowDays: body.window_days, tz: body.tz };
}

router.get('/ueba/baselines/:userId', ...readGuard, async (req, res) => {
  try {
    const baseline = await service.getBaseline(req.params.userId);
    if (!baseline) return res.status(404).json({ error: 'no baseline exists for this user' });
    return res.json(baseline);
  } catch (err) {
    return fail(res, err, 'get');
  }
});

router.get('/ueba/baselines/:userId/statistics', ...readGuard, async (req, res) => {
  try {
    const result = await service.getStatisticalInputs(req.params.userId, {
      activityType: req.query.activity_type,
      metricKey: req.query.metric_key,
    });
    if (!result) return res.status(404).json({ error: 'no baseline exists for this user' });
    return res.json(result);
  } catch (err) {
    return fail(res, err, 'statistics');
  }
});

router.post('/ueba/baselines/:userId', ...writeGuard, async (req, res) => {
  try {
    const baseline = await service.createBaseline(req.params.userId, buildOptions(req));
    return res.status(201).json(baseline);
  } catch (err) {
    return fail(res, err, 'create');
  }
});

router.post('/ueba/baselines/:userId/recalculate', ...writeGuard, async (req, res) => {
  try {
    const baseline = await service.recalculateBaseline(req.params.userId, buildOptions(req));
    return res.json(baseline);
  } catch (err) {
    return fail(res, err, 'recalculate');
  }
});

module.exports = router;
