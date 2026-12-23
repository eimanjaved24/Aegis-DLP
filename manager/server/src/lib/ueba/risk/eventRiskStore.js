'use strict';
const { sha256 } = require('./riskConfig');
const { scoreEvents } = require('./eventRisk');
const { getActiveSettings } = require('./riskSettings');
const { toRiskEvent } = require('./eventRiskAdapters');
const { normalizeSourceRow } = require('../normalize');
const { normalizeUserId } = require('../identity');

const TABLES = { file: 'file_events', print: 'print_events', usb: 'usb_device_events', browser_upload: 'browser_upload_events',
  pii: 'pii_scan_events', clipboard: 'clipboard_events', phishing: 'phishing_url_events' };

// Webcam is not a behaviour-baseline source, so there is no normalizer for its
// rows. The user is whoever held the unlocked console: 'inferred', as for USB.
// Sightings of one class in one session and hour are one activity.
function webcamAttribution(row) {
  const { userId } = normalizeUserId(row.user_name);
  const session = row.windows_session_id ?? null;
  return { windows_session_id: session, user_id: userId, identity_source: userId ? 'inferred' : null,
    group_key: `webcam:${row.endpoint_id}:${session}:${row.detection_class}:${new Date(row.occurred_at).toISOString().slice(0, 13)}` };
}

// Same identity rules as the UEBA sync, so user ids match behaviour scores.
function attribution(source, row, id) {
  if (source === 'webcam') return webcamAttribution(row);
  const result = TABLES[source] ? normalizeSourceRow(TABLES[source], { ...row, id }) : null;
  const userId = result?.ok ? result.event.user_id : null;
  const group = (source === 'print' && row.job_key) || (source === 'usb' && row.connection_id)
    || (source === 'file' && fileGroup(row)) || null;
  const session = row.windows_session_id ?? row.attributed_session_id ?? (source === 'screenshot' ? row.session_id : undefined);
  return { windows_session_id: Number.isInteger(session) ? session : null, user_id: userId, identity_source: userId ? result.event.identity_source || null : null,
    group_key: group ? `${source}:${row.endpoint_id}:${group}` : null };
}

// Writing one file raises several watcher events (a copy to USB is a create and
// a modify), often in different batches. One file on one device and UTC day is
// one activity. Windows paths ignore case; the path itself is not stored.
function fileGroup(row) {
  const at = new Date(row.occurred_at);
  if (!row.file_path || Number.isNaN(at.getTime())) return null;
  return `${at.toISOString().slice(0, 10)}:${sha256(String(row.file_path).toLowerCase()).slice(0, 32)}`;
}

// Counters since the server started; they reset on restart.
const metrics = { since: new Date().toISOString(), batches: 0, events_scored: 0, duplicates: 0, failed_batches: 0, last_latency_ms: null, max_latency_ms: 0 };
const getRiskMetrics = () => ({ ...metrics });

// Scores ingested rows. Idempotent (insert, ignore conflicts) and
// never throws: a scoring failure must not reject the agent's events.
async function recordRisk(supabase, source, rows) {
  try {
    const events = new Map();
    for (const row of rows) {
      const event = toRiskEvent(source, row);
      if (event && !events.has(event.id)) events.set(event.id, { ...event, attribution: attribution(source, row, event.id) });
    }
    if (events.size === 0) return true;
    const started = Date.now();
    let config;
    try { config = (await getActiveSettings(supabase)).resolved.event; } catch (err) {
      console.error('[event-risk] settings unreadable, scoring with defaults:', err.message);
    }
    const list = [...events.values()];
    const records = scoreEvents(list, config).map((s) => ({
      ...events.get(s.event_id).attribution,
      source: s.source, source_event_id: s.event_id, endpoint_id: events.get(s.event_id).deviceId,
      occurred_at: events.get(s.event_id).occurredAt, status: s.status, score: s.score, level: s.level,
      formula_version: s.formula_version, config_hash: s.config_hash, input_hash: s.input_hash,
      // As arrays: a JSON.stringify'd value would be stored as a jsonb string.
      factors: s.factors, missing: s.missing,
    }));
    const { error, count } = await supabase.from('event_risk_scores')
      .upsert(records, { onConflict: 'source,source_event_id,config_hash', ignoreDuplicates: true, count: 'exact' });
    if (error) throw new Error(error.message);
    const added = Number.isInteger(count) ? count : records.length;
    metrics.batches += 1;
    metrics.events_scored += added;
    metrics.duplicates += records.length - added;
    metrics.last_latency_ms = Date.now() - started;
    metrics.max_latency_ms = Math.max(metrics.max_latency_ms, metrics.last_latency_ms);
    return true;
  } catch (err) {
    metrics.failed_batches += 1;
    console.error('[event-risk] scoring failed:', source, err.message);
    return false;
  }
}
const recordBluetoothRisk = (supabase, rows) => recordRisk(supabase, 'bluetooth', rows);
module.exports = { recordRisk, recordBluetoothRisk, getRiskMetrics };
