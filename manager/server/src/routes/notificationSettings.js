const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { sendToChannel } = require('../lib/notifier');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_CHANNEL_TYPES = new Set(['email', 'webhook', 'desktop']);
// Must stay within notification_rules_alert_type_check (latest: migration
// 0053). 'ueba_behavioral_alert' rows carry no identity (see 0053's
// notification bridge), so routing them to email/webhook exposes no one.
const VALID_ALERT_TYPES = new Set(['incident_created', 'agent_offline', 'policy_changed', 'ueba_behavioral_alert']);

router.use(requireAuth);

// Per-type required config fields -- matches what lib/notifier.js's
// sendEmail/sendWebhook actually read, so a channel that passes this
// validation can never fail at send time for a missing field.
function validateChannelConfig(type, config) {
  if (typeof config !== 'object' || config === null || Array.isArray(config)) {
    return 'config must be an object';
  }

  if (type === 'email') {
    const required = ['smtp_host', 'smtp_port', 'from_address', 'to_address'];
    const missing = required.filter((key) => !config[key]);
    if (missing.length > 0) {
      return `email config is missing required field(s): ${missing.join(', ')}`;
    }
    // Catches e.g. someone pasting a whole descriptive string like
    // "25, 465, 587 or 2525" (what some SMTP providers' settings pages
    // literally display) into the port field instead of picking one
    // number -- that string is truthy, so the check above alone lets it
    // through, and it would otherwise only surface much later as a
    // confusing hang inside nodemailer rather than a clear error here.
    const portNumber = Number(config.smtp_port);
    if (!Number.isInteger(portNumber) || portNumber <= 0 || portNumber > 65535) {
      return 'smtp_port must be a single port number (e.g. 587), not a list or range';
    }
  }

  if (type === 'webhook') {
    if (!config.url) {
      return 'webhook config is missing required field: url';
    }
  }

  // desktop: no required fields -- see lib/notifier.js's sendDesktop.

  return null;
}

// ---------------------------------------------------------------------
// notification_channels
// ---------------------------------------------------------------------

// GET /api/notification-channels
// Admin+ only, matching the migration's own RLS intent (config can hold
// an SMTP password) -- Express uses the service-role client and bypasses
// RLS, so this requireRole call is what actually enforces it here, not
// the database policy.
router.get('/notification-channels', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { data, error } = await supabase
    .from('notification_channels')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) {
    console.error('[notification-channels] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

router.post('/notification-channels', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { type, name, config, enabled } = req.body || {};

  if (!type || !VALID_CHANNEL_TYPES.has(type)) {
    return res.status(400).json({ error: `type must be one of: ${[...VALID_CHANNEL_TYPES].join(', ')}` });
  }
  if (!name || typeof name !== 'string' || !name.trim()) {
    return res.status(400).json({ error: 'name is required' });
  }

  const configError = validateChannelConfig(type, config || {});
  if (configError) {
    return res.status(400).json({ error: configError });
  }

  const { data, error } = await supabase
    .from('notification_channels')
    .insert({
      type,
      name: name.trim(),
      config: config || {},
      enabled: enabled !== false,
      created_by: req.user.id,
    })
    .select()
    .single();

  if (error) {
    console.error('[notification-channels] insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(201).json(data);
});

router.patch('/notification-channels/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid channel id' });
  }

  const { data: existing, error: fetchError } = await supabase
    .from('notification_channels')
    .select('type')
    .eq('id', id)
    .maybeSingle();
  if (fetchError) {
    console.error('[notification-channels] fetch-before-update failed:', fetchError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!existing) {
    return res.status(404).json({ error: 'channel not found' });
  }

  const { name, config, enabled } = req.body || {};
  // type is intentionally not editable here -- changing a channel's type
  // without also replacing its config wholesale would leave a
  // mismatched config shape (e.g. an "email" channel holding a bare
  // webhook url). Delete and recreate instead.
  const update = { updated_at: new Date().toISOString() };

  if (name !== undefined) {
    if (typeof name !== 'string' || !name.trim()) {
      return res.status(400).json({ error: 'name must be a non-empty string' });
    }
    update.name = name.trim();
  }
  if (config !== undefined) {
    const configError = validateChannelConfig(existing.type, config);
    if (configError) {
      return res.status(400).json({ error: configError });
    }
    update.config = config;
  }
  if (enabled !== undefined) {
    update.enabled = Boolean(enabled);
  }

  const { data, error } = await supabase.from('notification_channels').update(update).eq('id', id).select().single();

  if (error) {
    console.error('[notification-channels] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

router.delete('/notification-channels/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid channel id' });
  }

  // notification_rules.channel_id is ON DELETE CASCADE (migration 0017),
  // so deleting a channel also removes every rule pointing at it -- no
  // separate cleanup needed here.
  const { error } = await supabase.from('notification_channels').delete().eq('id', id);
  if (error) {
    console.error('[notification-channels] delete failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(204).send();
});

// POST /api/notification-channels/:id/test
// Sends a real test notification through this exact channel, via the
// same sendToChannel a genuine alert dispatch uses (lib/notifier.js) --
// not a mock success response. Always 200 with { success, error? }
// rather than the usual 4xx/5xx-on-failure shape: a failed send here is
// an ordinary, expected outcome the caller wants to *see* (e.g. "bad SMTP
// password"), not a server error to catch and log.
router.post('/notification-channels/:id/test', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid channel id' });
  }

  const { data: channel, error: fetchError } = await supabase
    .from('notification_channels')
    .select('*')
    .eq('id', id)
    .maybeSingle();
  if (fetchError) {
    console.error('[notification-channels] test fetch failed:', fetchError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!channel) {
    return res.status(404).json({ error: 'channel not found' });
  }

  const testAlert = {
    type: 'test',
    severity: 'info',
    message: `This is a test notification from Aegis DLP, sent to verify the "${channel.name}" channel is configured correctly.`,
    created_at: new Date().toISOString(),
    incident_id: null,
  };

  try {
    await sendToChannel(channel, testAlert);
    return res.json({ success: true });
  } catch (err) {
    return res.json({ success: false, error: err.message });
  }
});

// ---------------------------------------------------------------------
// notification_rules
// ---------------------------------------------------------------------

router.get('/notification-rules', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { data, error } = await supabase
    .from('notification_rules')
    .select('*, notification_channels(id, type, name, enabled)')
    .order('created_at', { ascending: false });

  if (error) {
    console.error('[notification-rules] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// GET /api/notification-rules/desktop-types
// Any authenticated role (unlike everything else in this file), and
// deliberately narrow: returns ONLY which alert types have an enabled
// desktop rule, nothing else -- no channel config, no SMTP details,
// nothing admin-only. This is what the Manager frontend needs to decide
// whether to fire a browser Notification() toast for an alert it just
// received over the existing realtime subscription (see useAlerts.js);
// every logged-in console user needs that, not just admins, so this
// exposes a purpose-built safe subset rather than widening the
// admin-only read policy on the underlying tables (see migration 0017's
// header for why that policy is admin-only in the first place). Not
// consumed by anything yet -- the frontend toast itself isn't wired up
// (see README section 11).
router.get('/notification-rules/desktop-types', requireRole(null), async (req, res) => {
  const { data, error } = await supabase
    .from('notification_rules')
    .select('alert_type, notification_channels!inner(type, enabled)')
    .eq('enabled', true)
    .eq('notification_channels.type', 'desktop')
    .eq('notification_channels.enabled', true);

  if (error) {
    console.error('[notification-rules] desktop-types fetch failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const alertTypes = [...new Set((data || []).map((row) => row.alert_type))];
  return res.json({ alert_types: alertTypes });
});

router.post('/notification-rules', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { alert_type: alertType, channel_id: channelId, enabled } = req.body || {};

  if (!alertType || !VALID_ALERT_TYPES.has(alertType)) {
    return res.status(400).json({ error: `alert_type must be one of: ${[...VALID_ALERT_TYPES].join(', ')}` });
  }
  if (!channelId || !UUID_RE.test(channelId)) {
    return res.status(400).json({ error: 'channel_id must be a valid id' });
  }

  const { data: channel, error: channelError } = await supabase
    .from('notification_channels')
    .select('id')
    .eq('id', channelId)
    .maybeSingle();
  if (channelError) {
    console.error('[notification-rules] channel lookup failed:', channelError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!channel) {
    return res.status(400).json({ error: 'channel_id does not reference an existing channel' });
  }

  const { data, error } = await supabase
    .from('notification_rules')
    .insert({ alert_type: alertType, channel_id: channelId, enabled: enabled !== false })
    .select()
    .single();

  if (error) {
    // unique (alert_type, channel_id) -- Postgres error code 23505 on a
    // duplicate rule.
    if (error.code === '23505') {
      return res.status(409).json({ error: 'a rule for this alert_type and channel already exists' });
    }
    console.error('[notification-rules] insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(201).json(data);
});

router.patch('/notification-rules/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid rule id' });
  }

  const { enabled } = req.body || {};
  if (enabled === undefined) {
    return res.status(400).json({ error: 'enabled is required (this endpoint only toggles a rule on/off)' });
  }

  const { data, error } = await supabase
    .from('notification_rules')
    .update({ enabled: Boolean(enabled) })
    .eq('id', id)
    .select()
    .maybeSingle();

  if (error) {
    console.error('[notification-rules] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'rule not found' });
  }

  return res.json(data);
});

router.delete('/notification-rules/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid rule id' });
  }

  const { error } = await supabase.from('notification_rules').delete().eq('id', id);
  if (error) {
    console.error('[notification-rules] delete failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(204).send();
});

module.exports = router;