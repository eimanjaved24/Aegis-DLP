// Finds the stored record behind an incident.
//
// Webcam and outbound e-mail incidents are linked by id. For the other sources the database
// trigger that raises an incident copies the event's own time to
// incidents.created_at, so the event is the row of that source's table with
// the same endpoint and exactly the same time.

const BY_TIME = Object.freeze({
  printing: { table: 'print_events', time: 'occurred_at' },
  usb: { table: 'usb_device_events', time: 'occurred_at' },
  bluetooth: { table: 'bluetooth_device_events', time: 'occurred_at' },
  browser_upload: { table: 'browser_upload_events', time: 'occurred_at' },
  phishing_url: { table: 'phishing_url_events', time: 'occurred_at', keep: (r) => r.source !== 'email' },
  phishing_email: { table: 'phishing_url_events', time: 'occurred_at', keep: (r) => r.source === 'email' },
  pii_discovery: { table: 'pii_scan_events', time: 'occurred_at' },
  clipboard: { table: 'clipboard_events', time: 'occurred_at' },
  screen_text: { table: 'screen_text_events', time: 'occurred_at' },
  screenshot: { table: 'screenshot_events', time: 'occurred_at' },
  network: { table: 'network_events', time: 'observed_at' },
});
const BY_ID = Object.freeze({
  webcam: { table: 'webcam_events', order: 'occurred_at' },
  email_dlp: { table: 'email_dlp_events', order: 'occurred_at' },
  network: { table: 'network_anomalies', order: 'created_at' },
});
const MAX_CANDIDATES = 50;

// Fields an incident summary quotes; used to tell apart records of one moment.
const QUOTED = ['detection_type', 'rule_name', 'file_name', 'document_name', 'printer_name', 'friendly_name', 'name', 'host',
  'email_sender_domain', 'email_subject', 'selected_file_name', 'destination_host', 'foreground_process', 'destination_process',
  'process_name', 'dns_query_name', 'remote_domain', 'remote_port', 'app_name', 'shortcut', 'risk_score'];

const flat = (v) => String(v).toLowerCase().replaceAll('_', ' ');

function quotedCount(row, summary) {
  const s = flat(summary);
  return QUOTED.filter((k) => row[k] !== null && row[k] !== undefined && row[k] !== '' && s.includes(flat(row[k]))).length;
}

// -> { row, table, sameMoment } or null. sameMoment: how many equally good
// records there were (1 = no doubt).
function pickRecord(rows, incident) {
  let list = rows;
  if (incident.file_path) {
    const samePath = rows.filter((r) => (r.file_path ?? r.selected_file_path) === incident.file_path);
    if (samePath.length) list = samePath;
  }
  if (!list.length) return null;
  const scored = list.map((row) => ({ row, n: quotedCount(row, incident.summary) }));
  const best = Math.max(...scored.map((x) => x.n));
  const top = scored.filter((x) => x.n === best);
  return { row: top[0].row, sameMoment: top.length };
}

async function rowsOf(query, table) {
  const { data, error } = await query;
  if (error) throw new Error(`${table}: ${error.message}`);
  return data || [];
}

async function findEvidence(db, incident) {
  if (Object.hasOwn(BY_ID, incident.source)) {
    const { table, order } = BY_ID[incident.source];
    const rows = await rowsOf(db.from(table).select('*').eq('incident_id', incident.id).order(order, { ascending: true }).limit(MAX_CANDIDATES), table);
    if (rows.length) return { table, row: rows[0], related: rows.length, sameMoment: 1 };
    if (incident.source !== 'network') return null; // other network incidents are found by time
  }
  const spec = Object.hasOwn(BY_TIME, incident.source) ? BY_TIME[incident.source] : null;
  if (!spec) return null;
  const rows = await rowsOf(db.from(spec.table).select('*').eq('endpoint_id', incident.endpoint_id)
    .eq(spec.time, incident.created_at).order('id', { ascending: true }).limit(MAX_CANDIDATES), spec.table);
  const found = pickRecord(spec.keep ? rows.filter(spec.keep) : rows, incident);
  return found ? { table: spec.table, related: 1, ...found } : null;
}

module.exports = { findEvidence, pickRecord, BY_TIME };
