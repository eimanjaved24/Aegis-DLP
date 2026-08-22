const nodemailer = require('nodemailer');
const { supabase } = require('./supabaseClient');

// Round3 Part B (spec section O). Subscribes once, at server startup, to
// INSERT events on public.alerts -- deliberately NOT hooked into
// lib/alerts.js's createAlert() directly. alerts gets written from three
// different places (two Postgres trigger functions --
// incidentize_print_event, incidentize_browser_upload_event -- plus
// offlineSweeper.js's raw insert), and only routes/policies.js actually
// calls createAlert(). Hooking delivery into createAlert() alone would
// silently miss 2 of the 3 alert-creation paths, including every
// incident-triggered alert. Subscribing to the table's own realtime
// publication (already turned on for the Alert Center bell, migration
// 0013) catches every alert regardless of which path wrote it -- same
// mechanism the frontend's useAlerts.js already relies on for the same
// reason.
function startNotifier() {
  const channel = supabase
    .channel('notifier-alerts-dispatch')
    .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'alerts' }, (payload) => {
      dispatchForAlert(payload.new).catch((err) => {
        console.error('[notifier] dispatch failed for alert', payload.new && payload.new.id, err.message);
      });
    })
    .subscribe((status) => {
      if (status === 'SUBSCRIBED') {
        console.log('[notifier] subscribed to alerts INSERT for notification dispatch.');
      } else if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
        console.error('[notifier] realtime subscription problem:', status);
      }
    });

  return channel;
}

// Looks up which enabled channels this alert's type maps to and sends to
// each. One channel failing (bad SMTP creds, webhook URL down) must never
// block the others, so each send is isolated in its own try/catch inside
// the loop rather than one try/catch around the whole thing.
async function dispatchForAlert(alert) {
  if (!alert || !alert.type) return;

  const { data: rules, error: rulesError } = await supabase
    .from('notification_rules')
    .select('channel_id, notification_channels(*)')
    .eq('alert_type', alert.type)
    .eq('enabled', true);

  if (rulesError) {
    console.error('[notifier] failed to load rules for alert type', alert.type, rulesError.message);
    return;
  }

  for (const rule of rules || []) {
    const channelRow = rule.notification_channels;
    if (!channelRow || !channelRow.enabled) continue;

    try {
      await sendToChannel(channelRow, alert);
    } catch (err) {
      console.error(`[notifier] send failed for channel ${channelRow.id} (${channelRow.type}):`, err.message);
    }
  }
}

async function sendToChannel(channel, alert) {
  switch (channel.type) {
    case 'email':
      return sendEmail(channel.config || {}, alert);
    case 'webhook':
      return sendWebhook(channel.config || {}, alert);
    case 'desktop':
      return sendDesktop();
    default:
      console.warn(`[notifier] unknown channel type '${channel.type}' (channel ${channel.id}) -- skipping.`);
      return undefined;
  }
}

// config: { smtp_host, smtp_port, smtp_user, smtp_password, from_address,
// to_address, use_tls }. One destination per channel by design -- an
// admin who wants multiple recipients creates multiple email channels
// (and maps the same alert_type to each via separate notification_rules
// rows), rather than this needing its own multi-recipient list handling.
async function sendEmail(config, alert) {
  const {
    smtp_host: hostRaw,
    smtp_port: port,
    smtp_user: userRaw,
    smtp_password: passRaw,
    from_address: fromRaw,
    to_address: toRaw,
    use_tls: useTls,
  } = config;

  // Trimmed defensively -- copying credentials out of a dashboard
  // table/grid UI (Mailtrap's, and others like it) can silently include a
  // trailing space or newline that's invisible in the source but makes
  // SMTP auth fail with a generic "invalid credentials" error, since auth
  // is byte-exact. Untrimmed values here would look identical to correct
  // ones in every UI they're displayed in, making this exact bug very
  // hard to spot by eye.
  const host = hostRaw?.trim();
  const user = userRaw?.trim();
  const pass = passRaw?.trim();
  const from = fromRaw?.trim();
  const to = toRaw?.trim();

  if (!host || !port || !from || !to) {
    throw new Error('email channel config is missing a required field (smtp_host, smtp_port, from_address, to_address)');
  }

  const numericPort = Number(port);
  const transporter = nodemailer.createTransport({
    host,
    port: numericPort,
    // Implicit TLS only applies to port 465; other ports (587, 25) use
    // STARTTLS, which nodemailer negotiates automatically when secure is
    // false -- setting secure:true on a non-465 port would break the
    // handshake, not add safety.
    secure: useTls !== false && numericPort === 465,
    auth: user ? { user, pass } : undefined,
    // Without explicit timeouts, a wrong host/port/network issue can hang
    // the connection attempt for minutes before nodemailer's own (long)
    // defaults give up -- fine for a background send, wrong for a "Send
    // test" button whose entire point is fast feedback. 10s each is
    // generous for reaching any real SMTP server; a genuine connectivity
    // problem should fail fast and clearly rather than leave the UI
    // looking stuck.
    connectionTimeout: 10_000,
    greetingTimeout: 10_000,
    socketTimeout: 10_000,
  });

  await transporter.sendMail({
    from,
    to,
    subject: `[Endpoint DLP] ${alert.severity ? alert.severity.toUpperCase() : 'ALERT'}: ${alert.type}`,
    text: `${alert.message}\n\nType: ${alert.type}\nSeverity: ${alert.severity}\nCreated: ${alert.created_at}${
      alert.incident_id ? `\nIncident: ${alert.incident_id}` : ''
    }`,
  });
}

// config: { url }. Generic incoming-webhook POST -- deliberately not
// Slack/Teams-specific. Both accept a plain JSON body at their own
// incoming-webhook URL well enough for this payload shape; an admin
// wanting a nicer Slack/Teams-formatted message can front this URL with
// their own relay, but that's out of scope here per the round3 brief
// ("implement generic webhook first ... don't build provider-specific
// integrations unless webhook alone is insufficient").
async function sendWebhook(config, alert) {
  const { url } = config;
  if (!url) {
    throw new Error('webhook channel config is missing required field: url');
  }

  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      // Slack's incoming webhooks render nothing without a top-level
      // "text" field (they reject payloads that lack one) -- since the
      // whole point of this being generic is "point a webhook URL at
      // Slack/Teams and it just works," a payload that only Slack's own
      // Block Kit could render would defeat that. Teams' legacy
      // connector format also falls back to "text" if present. Kept
      // alongside the structured fields below for any other consumer
      // that wants them.
      text: `[Endpoint DLP] ${(alert.severity || 'alert').toUpperCase()}: ${alert.message}`,
      alert_type: alert.type,
      severity: alert.severity,
      message: alert.message,
      created_at: alert.created_at,
      incident_id: alert.incident_id || null,
    }),
  });

  if (!response.ok) {
    throw new Error(`webhook POST returned ${response.status}`);
  }
}

// Desktop notifications are delivered by the Manager frontend itself, not
// this server: the Alert Center's realtime subscription (useAlerts.js)
// already receives every alert INSERT live. A 'desktop' channel means the
// frontend should additionally fire a browser Notification() toast for
// alert types a rule enables it for -- it can determine that by fetching
// notification_rules once (GET /api/notification-rules) and checking
// each incoming alert's type against the enabled 'desktop' rules. There
// is no persistent desktop endpoint on the server side to push to, so
// there's nothing for this function to actually send -- it exists so the
// switch in sendToChannel has an explicit, documented case instead of
// silently falling through to "unknown channel type". The frontend toast
// itself is not wired up yet; see README section 11.
function sendDesktop() {
  return Promise.resolve();
}

module.exports = { startNotifier, sendToChannel };