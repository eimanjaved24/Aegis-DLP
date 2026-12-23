// Scores an Invoke-ChannelBlockingTest.ps1 run against what reached the
// manager. Read-only.
//
//   cd manager/server
//   node -r dotenv/config ../../tools/performance/count-channel-blocking.js ../../tools/performance/blocking-run-<id>.json
//
// Every incident trigger stamps incidents.created_at with the agent's own
// event time, so an incident belongs to the attempt whose window holds it:
// from one second before the attempt started until the next attempt
// started. Pickup-folder email is matched exactly instead, by message hash
// on email_dlp_events.
//
//   #1  sensitive attempt blocked  = a "blocked" incident from its channel
//       (email: decision quarantined).
//   #2  USB connection blocked     = a "blocked" usb incident in its window,
//       a usb_device_events row in a blocked state (some raise no incident),
//       or no drive letter appeared (block_usb_storage raises no incident).
//   #5  alerts = incidents on attempts (+ quarantined/alerted email
//       events); a false positive is one on a harmless attempt.
'use strict';
const fs = require('node:fs');
const { createClient } = require(require.resolve('@supabase/supabase-js', { paths: [process.cwd()] }));

const run = JSON.parse(fs.readFileSync(process.argv[2], 'utf8').replace(/^\uFEFF/, ''));
const sb = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
const ms = (t) => Date.parse(t);
const pct = (a, b) => (b ? `${((100 * a) / b).toFixed(1)}%` : 'n/a');
const ALERTING_EMAIL = new Set(['quarantined', 'alerted', 'blocked']);

(async () => {
  const { data: eps, error: e1 } = await sb.from('endpoints').select('id, hostname');
  if (e1) throw new Error(e1.message);
  const endpointIds = eps.filter((e) => e.hostname.toLowerCase() === String(run.hostname).toLowerCase()).map((e) => e.id);
  if (!endpointIds.length) throw new Error(`no endpoint with hostname ${run.hostname}`);

  // Incidents during the run on this endpoint.
  const from = new Date(ms(run.started_at) - 5000).toISOString();
  const to = new Date(ms(run.ended_at) + 60000).toISOString();
  let incidents = [];
  for (let off = 0; ; off += 1000) {
    const { data, error } = await sb.from('incidents').select('id, source, action_taken, summary, created_at')
      .in('endpoint_id', endpointIds).gte('created_at', from).lte('created_at', to).order('created_at').range(off, off + 999);
    if (error) throw new Error(error.message);
    incidents = incidents.concat(data);
    if (data.length < 1000) break;
  }

  // Pickup-folder email: exact match by hash.
  const emailAttempts = run.attempts.filter((a) => a.channel === 'email');
  const emailEvents = new Map();
  const hashes = emailAttempts.map((a) => a.message_hash);
  for (let i = 0; i < hashes.length; i += 100) {
    const { data, error } = await sb.from('email_dlp_events').select('message_hash, decision').in('message_hash', hashes.slice(i, i + 100));
    if (error) throw new Error(error.message);
    for (const r of data) emailEvents.set(r.message_hash, r);
  }

  // USB device records: some blocked states raise no incident
  // (already_disabled, legacy_driver_disabled).
  const USB_BLOCKED = new Set(['disabled_confirmed', 'disable_unconfirmed', 'already_disabled', 'legacy_driver_disabled']);
  let usbEvents = [];
  if (run.attempts.some((a) => a.channel === 'usb')) {
    const { data, error } = await sb.from('usb_device_events').select('occurred_at, event_type, enforcement_status')
      .in('endpoint_id', endpointIds).gte('occurred_at', from).lte('occurred_at', to).neq('event_type', 'removed');
    if (error) throw new Error(error.message);
    usbEvents = data;
  }

  // Windowed channels.
  const windowed = run.attempts.filter((a) => a.channel !== 'email').sort((a, b) => ms(a.start) - ms(b.start));
  windowed.forEach((a, i) => {
    a.win_from = ms(a.start) - 1000;
    a.win_to = i + 1 < windowed.length ? ms(windowed[i + 1].start) - 1000 : ms(a.end) + 30000;
    a.incidents = [];
  });
  // Only the channels under test are scored; incidents from other modules
  // (webcam, Bluetooth, ...) are listed for review, not counted.
  const tested = new Set(run.attempts.map((a) => a.source));
  if (tested.has('email_dlp') || tested.has('browser_upload')) tested.add('clipboard'); // copying the shown text
  const unattributed = [], otherModules = [];
  for (const inc of incidents) {
    const t = ms(inc.created_at);
    if (!tested.has(inc.source)) { otherModules.push(inc); continue; }
    // A browser upload names its file: match on that, since the decision can
    // land after you pressed Enter for the next file.
    const byFile = inc.source === 'browser_upload' && windowed.find((w) => w.file && inc.summary.includes(`"${w.file}"`));
    const a = byFile || windowed.find((w) => t >= w.win_from && t < w.win_to && !(inc.source === 'browser_upload' && w.file));
    // Pickup-folder email incidents are counted from their events above.
    if (inc.source === 'email_dlp' && (!a || a.channel !== 'gmail')) continue;
    if (a) a.incidents.push(inc); else unattributed.push(inc);
  }

  const rows = [];
  for (const a of run.attempts) {
    if (a.channel === 'email') {
      const ev = emailEvents.get(a.message_hash);
      rows.push({ ...a, alerts: ev && ALERTING_EMAIL.has(ev.decision) ? 1 : 0, blocked: ev?.decision === 'quarantined',
        detected: !!ev && ev.decision !== 'clean', db: ev ? ev.decision : 'no_event' });
    } else {
      const own = a.incidents.filter((i) => i.source === a.source);
      // block_usb_storage stops the USB storage driver before the drive
      // mounts and raises no incident; the script's own check (no drive
      // letter appeared) then shows the block.
      const usbBlockedEvent = a.channel === 'usb' && usbEvents.some((e) =>
        ms(e.occurred_at) >= a.win_from && ms(e.occurred_at) < a.win_to && USB_BLOCKED.has(e.enforcement_status));
      const usbLocal = a.channel === 'usb' && (a.local_result === 'no_volume' || usbBlockedEvent);
      rows.push({ ...a, alerts: a.incidents.length, blocked: own.some((i) => i.action_taken === 'blocked') || usbLocal,
        detected: own.length > 0 || usbLocal, db: a.incidents.map((i) => `${i.source}:${i.action_taken}`).join(' ') || 'no_incident' });
    }
  }

  const channels = {};
  for (const r of rows) {
    const c = (channels[r.channel] ||= { sensitive: 0, detected: 0, blocked: 0, harmless: 0, harmless_with_alert: 0, alerts: 0, false_alerts: 0 });
    c.alerts += r.alerts;
    if (r.label === 'sensitive') { c.sensitive++; if (r.detected) c.detected++; if (r.blocked) c.blocked++; }
    else { c.harmless++; if (r.alerts) { c.harmless_with_alert++; c.false_alerts += r.alerts; } }
  }
  const sum = (k) => Object.values(channels).reduce((s, c) => s + c[k], 0);
  for (const c of Object.values(channels)) {
    c.block_rate = pct(c.blocked, c.sensitive);
    c.block_rate_of_detected = pct(c.blocked, c.detected);
  }
  const usb = channels.usb;

  console.log(JSON.stringify({
    run: run.run_id,
    attempts: rows.length,
    target1_exfiltration: {
      sensitive_attempts: sum('sensitive'), detected: sum('detected'), blocked: sum('blocked'),
      block_rate_of_all: pct(sum('blocked'), sum('sensitive')),
      block_rate_of_detected: pct(sum('blocked'), sum('detected')),
    },
    target2_usb_mass_storage: usb ? { connections: usb.sensitive, blocked: usb.blocked, rate: usb.block_rate,
      locally_no_writable_volume: rows.filter((r) => r.channel === 'usb' && !String(r.local_result).startsWith('writable')).length } : 'not run',
    target5_false_positives: {
      alerts: sum('alerts'), false_alerts: sum('false_alerts'), fp_rate: pct(sum('false_alerts'), sum('alerts')),
      harmless_attempts: sum('harmless'), harmless_with_alert: sum('harmless_with_alert'),
    },
    channels,
    other_module_incidents: otherModules.map((i) => `${i.created_at} ${i.source}:${i.action_taken} ${i.summary.slice(0, 80)}`),
    unattributed_incidents: unattributed.map((i) => `${i.created_at} ${i.source}:${i.action_taken} ${i.summary.slice(0, 80)}`),
    attempts_detail: rows.map((r) => `#${r.n} ${r.channel} ${r.label} local=${r.local_result} db=${r.db}`),
  }, null, 1));
})().catch((e) => { console.error(e.message); process.exit(1); });
