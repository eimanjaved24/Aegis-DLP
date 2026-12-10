// UEBA completion, Phase 5: behavioural alert API (Phase 3 alerts).
// See docs/ueba-risk-pipeline.md ("API") and docs/ueba-behavioral-alerts.md.
//
//   GET  /api/ueba/alerts                    list (?status=&severity=&trigger=&user_id=&limit=&cursor=)
//   GET  /api/ueba/alerts/:id                alert + its occurrences (evidence references)
//   POST /api/ueba/alerts/:id/acknowledge    open -> acknowledged
//   POST /api/ueba/alerts/:id/resolve        body { resolution, note? }
//   POST /api/ueba/alerts/:id/dismiss        body { note? }
//   POST /api/ueba/alerts/:id/reopen         body { note? }
//
// Reads: admin / auditor / super_admin. Changes: admin / super_admin only.
// requireRole enforces the MFA mandate (aal2) for both admin roles, which is
// the MFA check Phase 3 left to this route (the service role carries no user
// session). The auditor can read but never change anything.
//
// Audit: ueba_alert_transition (migration 0053) writes the audit_logs row in
// the SAME transaction as the change, with the verified caller passed here
// (req.user.id, getClientIp(req)) -- never a value from the request body.
// This route therefore does not call logAuditAction as well (that would log
// every change twice). A repeated change is a no-op with no audit row.
//
// No incident is created from a UEBA alert (master plan R4, deferred).

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { supabase } = require('../lib/supabaseClient');
const { getClientIp } = require('../lib/ip');
const readModel = require('../lib/ueba/api/readModel');
const { transitionBehavioralAlert, ALERT_RESOLUTIONS, ALERT_ACTIONS } = require('../lib/ueba/alerts');

const router = express.Router();

const readGuard = [requireAuth, requireRole(['admin', 'auditor', 'super_admin'])];
const writeGuard = [requireAuth, requireRole(['admin', 'super_admin'])];

const MAX_NOTE = 2000;

function fail(res, err, tag) {
  if (err instanceof readModel.UebaInputError) return res.status(400).json({ error: err.message });
  console.error(`[ueba-alerts] ${tag} failed:`, err.message);
  return res.status(500).json({ error: 'internal error' });
}

router.get('/ueba/alerts', ...readGuard, async (req, res) => {
  try {
    return res.json(await readModel.listAlerts(supabase, req.query));
  } catch (err) {
    return fail(res, err, 'list');
  }
});

router.get('/ueba/alerts/:id', ...readGuard, async (req, res) => {
  try {
    const result = await readModel.getAlert(supabase, req.params.id);
    if (!result) return res.status(404).json({ error: 'not found' });
    return res.json(result);
  } catch (err) {
    return fail(res, err, 'get');
  }
});

// Body: absent or a JSON object with only the fields this action accepts.
function parseBody(req, action) {
  const body = req.body === undefined || req.body === null ? {} : req.body;
  if (typeof body !== 'object' || Array.isArray(body)) throw new readModel.UebaInputError('request body must be a JSON object');
  const allowed = action === 'resolve' ? ['resolution', 'note'] : action === 'acknowledge' ? [] : ['note'];
  for (const key of Object.keys(body)) {
    if (!allowed.includes(key)) throw new readModel.UebaInputError(`unexpected field: ${key}`.slice(0, 80));
  }
  let resolution = null;
  if (action === 'resolve') {
    if (!ALERT_RESOLUTIONS.includes(body.resolution)) {
      throw new readModel.UebaInputError(`resolution must be one of: ${ALERT_RESOLUTIONS.join(', ')}`);
    }
    resolution = body.resolution;
  }
  let note = null;
  if (body.note !== undefined && body.note !== null) {
    if (typeof body.note !== 'string' || body.note.trim().length === 0 || body.note.length > MAX_NOTE) {
      throw new readModel.UebaInputError(`note must be 1-${MAX_NOTE} characters`);
    }
    note = body.note;
  }
  return { resolution, note };
}

const STATUS_FOR_REASON = {
  not_found: 404,
  invalid_transition: 409,
  group_already_open: 409,
  actor_not_permitted: 403,
  invalid_request: 400,
};

for (const action of ALERT_ACTIONS) {
  router.post(`/ueba/alerts/:id/${action}`, ...writeGuard, async (req, res) => {
    try {
      const id = readModel.parseUuid(req.params.id, 'id');
      const { resolution, note } = parseBody(req, action);
      const ip = getClientIp(req);
      const r = await transitionBehavioralAlert(supabase, id, {
        action,
        resolution,
        note,
        actor: { id: req.user.id, ip: ip ? ip.slice(0, 64) : null },
      });
      if (!r.ok) {
        const status = STATUS_FOR_REASON[r.reason];
        if (!status) {
          console.error(`[ueba-alerts] ${action} failed:`, r.reason);
          return res.status(500).json({ error: 'internal error' });
        }
        const body = { error: r.reason };
        if (r.alert && status === 409) body.status = r.alert.status;
        return res.status(status).json(body);
      }
      const alert = {};
      for (const c of readModel.ALERT_COLUMNS) alert[c] = r.alert && r.alert[c] !== undefined ? r.alert[c] : null;
      return res.json({ changed: r.changed, alert });
    } catch (err) {
      if (err instanceof TypeError) return res.status(400).json({ error: 'invalid request' });
      return fail(res, err, action);
    }
  });
}

module.exports = router;
