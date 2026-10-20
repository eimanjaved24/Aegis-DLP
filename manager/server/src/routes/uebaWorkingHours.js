// UEBA-Lite Round 3 API: working-hours configuration for the after-hours
// baseline. See docs/ueba-specialized-baselines.md.
//
//   GET|PUT|DELETE /api/ueba/working-hours/org
//   GET|PUT|DELETE /api/ueba/working-hours/users/:userId
//   GET|PUT|DELETE /api/ueba/working-hours/endpoints/:endpointId
//
// Auth: same as the baseline routes. Reads: admin / auditor / super_admin.
// Writes: admin / super_admin only (MFA enforced by requireRole). Every change
// is recorded in audit_logs. One subject per request; there is no listing, so
// no route returns another user's schedule in bulk. A change affects baselines
// at their next (re)calculation; it never rewrites history.

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');
const hours = require('../lib/ueba/baseline/workingHours');
const { UebaInputError } = require('../lib/ueba/repository');

const router = express.Router();
const readGuard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];
const writeGuard = [requireAuth, requireRole(['admin', 'super_admin'])];

function fail(res, err, tag) {
  if (err instanceof UebaInputError) return res.status(400).json({ error: err.message });
  console.error(`[ueba-working-hours] ${tag} failed:`, err.message);
  return res.status(500).json({ error: 'internal error' });
}

function mount(path, scope, subjectParam) {
  const subject = (req) => (subjectParam ? req.params[subjectParam] : null);
  const targetId = (req) => (subjectParam ? `${scope}:${subject(req)}` : scope);

  router.get(path, ...readGuard, async (req, res) => {
    try {
      const row = await hours.getWorkingHours(scope, subject(req));
      if (!row) return res.status(404).json({ error: 'no working hours configured' });
      return res.json(row);
    } catch (err) { return fail(res, err, 'get'); }
  });

  router.put(path, ...writeGuard, async (req, res) => {
    try {
      const before = await hours.getWorkingHours(scope, subject(req));
      const row = await hours.setWorkingHours(scope, subject(req), req.body === undefined ? {} : req.body);
      await logAuditAction(req, {
        action: 'ueba.working_hours_set', targetType: 'ueba_working_hours', targetId: targetId(req),
        oldValue: before, newValue: row,
      });
      return res.json(row);
    } catch (err) { return fail(res, err, 'set'); }
  });

  router.delete(path, ...writeGuard, async (req, res) => {
    try {
      const before = await hours.getWorkingHours(scope, subject(req));
      const removed = await hours.deleteWorkingHours(scope, subject(req));
      if (!removed) return res.status(404).json({ error: 'no working hours configured' });
      await logAuditAction(req, {
        action: 'ueba.working_hours_delete', targetType: 'ueba_working_hours', targetId: targetId(req),
        oldValue: before, newValue: null,
      });
      return res.status(204).end();
    } catch (err) { return fail(res, err, 'delete'); }
  });
}

mount('/ueba/working-hours/org', 'org', null);
mount('/ueba/working-hours/users/:userId', 'user', 'userId');
mount('/ueba/working-hours/endpoints/:endpointId', 'endpoint', 'endpointId');

module.exports = router;
