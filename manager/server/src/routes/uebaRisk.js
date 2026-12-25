// UEBA completion, Phase 5: risk, anomaly, episode and escalation read API.
// See docs/ueba-risk-pipeline.md ("API") and master plan section 14.
//
//   GET /api/ueba/risk/overview                 counts per level, open alerts, active episodes, trend
//   GET /api/ueba/risk/users                    leaderboard (?level=&min_score=&limit=&cursor=)
//   GET /api/ueba/risk/users/:userId            current state + latest snapshot (explanation)
//   GET /api/ueba/risk/users/:userId/history    snapshots (?from=&to=&limit=&cursor=)
//   GET /api/ueba/risk/config                   effective scoring / alert / escalation configuration
//   GET /api/ueba/anomalies                     flagged anomaly rows (?user_id=&level=&family=&from=&to=&limit=&cursor=)
//   GET /api/ueba/persistent-anomalies          episodes (?status=&user_id=&limit=&cursor=)
//   GET /api/ueba/escalations                   escalation history (?user_id=&trigger=&from=&to=&limit=&cursor=)
//   GET /api/ueba/users/:userId/summary         investigation bundle
//
// Auth: Supabase bearer token (requireAuth) + admin / auditor / super_admin
// (requireRole, which also enforces the MFA mandate for admin roles), the
// same read rule as every other UEBA route and the RLS policies of 0047-0054.
// `read_only` gets 403. Read-only: nothing here writes.
//
// Lists: { data, limit, next_cursor }; keyset pagination (pass next_cursor
// back as `cursor`), limit 1..500 (default 100). Invalid input -> 400.

const express = require('express');
const { requireAuth, requireRole } = require('../middleware/auth');
const { supabase } = require('../lib/supabaseClient');
const readModel = require('../lib/ueba/api/readModel');
const { getCompositeRisk } = require('../lib/ueba/risk/compositeService');
const settingsLib = require('../lib/ueba/risk/riskSettings');
const { getDeviceRisk } = require('../lib/ueba/risk/deviceService');
const esc = require('../lib/ueba/risk/escalationService');
const { listAutoEnforcements } = require('../lib/ueba/risk/autoEnforcement');
const { saveAssetContext } = require('../lib/ueba/risk/deviceContextStore');
const { logAuditAction } = require('../lib/auditLog');
const { getRanking } = require('../lib/ueba/risk/rankingService');
const { getSessionRisk } = require('../lib/ueba/risk/sessionService');
const { loadPipelineConfig, loadPipelineConfigFromEnv } = require('../lib/ueba/risk/scheduler');
const { explainRisk, getEventRisk } = require('../lib/ueba/risk/explain');
const { getRiskMetrics } = require('../lib/ueba/risk/eventRiskStore');
const { previewSettings } = require('../lib/ueba/risk/preview');
const baselineService = require('../lib/ueba/baseline/service');

const router = express.Router();

const UEBA_READ_ROLES = ['admin', 'auditor', 'super_admin'];
const guard = [requireAuth, requireRole(UEBA_READ_ROLES)];

class ConfigurationError extends Error {}

// The configuration the job runs with; read per request so it always matches
// the environment and the saved behaviour thresholds. An invalid environment
// is reported, not guessed.
async function activeConfig() {
  try {
    loadPipelineConfigFromEnv(process.env);
  } catch (err) {
    throw new ConfigurationError('the UEBA risk configuration is invalid');
  }
  return loadPipelineConfig(supabase, process.env);
}

function fail(res, err, tag) {
  if (err instanceof readModel.UebaInputError) return res.status(400).json({ error: err.message });
  if (err instanceof ConfigurationError) {
    console.error(`[ueba-risk] ${tag} failed: invalid_configuration`);
    return res.status(500).json({ error: 'internal error' });
  }
  console.error(`[ueba-risk] ${tag} failed:`, err.message);
  return res.status(500).json({ error: 'internal error' });
}

function handle(tag, fn) {
  return async (req, res) => {
    try {
      const body = await fn(req);
      if (body === null) return res.status(404).json({ error: 'not found' });
      return res.json(body);
    } catch (err) {
      return fail(res, err, tag);
    }
  };
}

router.get('/ueba/risk/overview', ...guard, handle('overview', async (req) =>
  readModel.riskOverview(supabase, { query: req.query, now: new Date(), config: await activeConfig() })));

router.get('/ueba/risk/users', ...guard, handle('users', (req) =>
  readModel.listRiskUsers(supabase, req.query)));

router.get('/ueba/risk/users/:userId', ...guard, handle('users/:userId', (req) =>
  readModel.getRiskUser(supabase, req.params.userId)));

router.get('/ueba/risk/users/:userId/composite', ...guard, handle('users/:userId/composite', (req) =>
  getCompositeRisk(supabase, req.params.userId)));

router.get('/ueba/risk/devices/:endpointId', ...guard, handle('devices/:endpointId', (req) =>
  getDeviceRisk(supabase, req.params.endpointId)));

router.get('/ueba/risk/sessions/:endpointId/:sessionKey', ...guard, handle('sessions/:endpointId/:sessionKey', (req) =>
  getSessionRisk(supabase, req.params.endpointId, req.params.sessionKey)));

router.get('/ueba/risk/explain/:kind/:id', ...guard, handle('explain', (req) =>
  explainRisk(supabase, req.params.kind, req.params.id)));
router.get('/ueba/risk/explain/:kind/:id/:sessionKey', ...guard, handle('explain/session', (req) =>
  explainRisk(supabase, req.params.kind, req.params.id, req.params.sessionKey)));
router.get('/ueba/risk/events/:source/:eventId', ...guard, handle('events/:source/:eventId', (req) =>
  getEventRisk(supabase, req.params.source, req.params.eventId)));
router.get('/ueba/risk/metrics', ...guard, handle('metrics', async () => getRiskMetrics()));

router.get('/ueba/risk/ranking', ...guard, handle('ranking', (req) => getRanking(supabase, req.query)));

router.get('/ueba/risk/escalations', ...guard, handle('escalations', (req) => esc.listEscalations(supabase, req.query)));

const adminOnly = [requireAuth, requireRole(['admin', 'super_admin'])];
router.post('/ueba/risk/escalations/evaluate', ...adminOnly, handle('escalations/evaluate', () => esc.evaluateEscalations(supabase)));
for (const action of ['acknowledge', 'resolve']) {
  router.post(`/ueba/risk/escalations/:id/${action}`, ...adminOnly, handle(`escalations/:id/${action}`, async (req) => {
    if (!/^[0-9a-f-]{36}$/i.test(req.params.id)) throw new readModel.UebaInputError('id must be a UUID');
    const note = req.body?.note;
    if (note !== undefined && (typeof note !== 'string' || note.length > 500)) throw new readModel.UebaInputError('note must be text up to 500 characters');
    return esc.actOnEscalation(supabase, req.params.id, action, req.user.id, note);
  }));
}

// Automatic enforcement actions (lock workstation / clipboard lockdown at the threshold).
router.get('/ueba/risk/auto-enforcements', ...guard, handle('auto-enforcements', (req) =>
  listAutoEnforcements(supabase, { limit: req.query.limit })));

// Criticality, owner and department of a device; also used by the central engine.
router.put('/ueba/risk/devices/:endpointId/context', ...adminOnly, handle('devices/:endpointId/context', async (req) => {
  const saved = await saveAssetContext(supabase, req.params.endpointId, req.body);
  if (!saved) return null;
  // false when migration 0088 is not applied: the change is saved, the console says it was not audited
  const audited = await logAuditAction(req, { action: 'endpoint.context_update', targetType: 'endpoint', targetId: req.params.endpointId,
    oldValue: saved.before, newValue: saved.after });
  return { ...saved.after, audited };
}));

router.get('/ueba/risk/settings', ...guard, handle('settings', async () => {
  const active = await settingsLib.getActiveSettings(supabase, Infinity);
  return { version: active.version, settings: active.settings, effective: active.resolved, behaviour_source: settingsLib.behaviourSource(active.settings), defaults: settingsLib.resolveSettings({}), versions: await settingsLib.listVersions(supabase) };
}));

router.post('/ueba/risk/settings/preview', requireAuth, requireRole(['admin', 'super_admin']), handle('settings/preview', async (req) => {
  try {
    return await previewSettings(supabase, req.body?.settings);
  } catch (err) {
    if (err instanceof settingsLib.SettingsError) throw new readModel.UebaInputError(err.message);
    throw err;
  }
}));

// Changing settings is admin-level: auditors can read but not write.
router.put('/ueba/risk/settings', requireAuth, requireRole(['admin', 'super_admin']), async (req, res) => {
  try {
    const out = await settingsLib.saveSettings(supabase, req.user.id, req.body?.settings, req.body?.note);
    return res.status(200).json(out);
  } catch (err) {
    if (err instanceof settingsLib.SettingsError) return res.status(400).json({ error: err.message });
    console.error('[ueba-risk] settings update failed:', err.message);
    return res.status(500).json({ error: 'internal error' });
  }
});

router.get('/ueba/risk/users/:userId/history', ...guard, handle('users/:userId/history', (req) =>
  readModel.listRiskHistory(supabase, req.params.userId, req.query, new Date())));

router.get('/ueba/risk/config', ...guard, handle('config', async () =>
  readModel.describeConfig(await activeConfig())));

router.get('/ueba/anomalies', ...guard, handle('anomalies', (req) =>
  readModel.listAnomalies(supabase, req.query, new Date())));

router.get('/ueba/persistent-anomalies', ...guard, handle('persistent-anomalies', (req) =>
  readModel.listPersistentAnomalies(supabase, req.query)));

router.get('/ueba/escalations', ...guard, handle('escalations', (req) =>
  readModel.listEscalations(supabase, req.query, new Date())));

router.get('/ueba/users/:userId/summary', ...guard, handle('users/:userId/summary', (req) =>
  readModel.userSummary(supabase, req.params.userId, {
    getBaseline: (userId) => baselineService.getBaseline(userId, { client: supabase }),
  })));

module.exports = router;
module.exports.UEBA_READ_ROLES = UEBA_READ_ROLES;
