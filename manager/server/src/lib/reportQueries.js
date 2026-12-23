const { supabase } = require('./supabaseClient');
const { collectComplianceEvidence, buildComplianceReport } = require('./complianceReport');

// ---------------------------------------------------------------------
// STANDALONE NOTICE (read this before touching the file/usb/printing
// logic below)
//
// This module is built against what exists in the schema *today* --
// file_events, print_events, browser_upload_events, endpoints. It is
// explicitly designed to be swapped, not rebuilt, once
// feature/incident-management lands its `incidents` table (source,
// action_taken, status, etc. -- see that branch's spec, Sections F/G).
//
// Every function below that has a known gap says so in a comment tagged
// "INCIDENTS TODO" at the point where the swap happens. The response
// shape each function returns (see REPORT_ENVELOPE shape in the route
// file) does NOT change when the swap happens -- only the query body
// inside each function does. That's the whole point of isolating each
// report into its own function instead of one shared query.
//
// Known gaps as of this writing (flagged to the team, not guesses):
//   1. No `clipboard_events` table exists yet -- Malaika's incidents
//      migration adds `clipboard` as an incident source. Until then,
//      every report that breaks activity down "by source" includes a
//      clipboard bucket that is always 0, so the shape won't need to
//      change when clipboard data starts flowing.
//   2. `file_events` (USB + general file activity) has no block/allow
//      outcome -- it's pure activity logging, not enforcement outcome.
//      Only `print_events.outcome` exists today. So "USB activity" below
//      is a raw count by event_type, not a block/allow split, until
//      incidents.action_taken exists.
//   3. Only `print_events.user_name` is a reliable *per-event* user.
//      `endpoints.logged_in_user` is a live snapshot (overwritten on
//      every heartbeat), not a historical record, so it can't be safely
//      joined against past file_events/browser_upload_events rows for
//      "top users." Top Users is print-only for now -- see
//      getTopUsersReport.
//
// UPDATE once feature/incident-management actually landed (migration
// 0013): the swap described above turned out to be mostly NOT available.
// Checked before changing anything:
//   - USB, file_copy, clipboard: `incidents.source` accepts these values
//     but nothing populates them in v1 (no event stream for USB/
//     file_copy enforcement, clipboard module not part of that branch).
//     Gap #2 is UNCHANGED -- still no swap possible for USB/File Copy.
//   - Top Users: `incidents` has no user/logged_in_user column at all.
//     Gap #3 is UNCHANGED -- still print-only.
//   - Printing: every print_events row with a qualifying outcome becomes
//     an incident 1:1, so swapping would produce identical numbers --
//     no benefit, not done.
//   - Browser Upload: incidents only include confidence in
//     ('medium','high') -- swapping would LOSE the 'low' confidence
//     bucket and the corroborating_domain stat (not its own column on
//     incidents). Not done.
//   The one genuinely new thing incidents adds: a `status` lifecycle
//   (open/investigating/resolved/false_positive) that event tables have
//   no equivalent of. Added as a purely additive "Marked false positive"
//   stat on Printing and Browser Upload (the only two sources incidents
//   actually populates) -- see countFalsePositives() below. Everything
//   else in this file is unchanged from the original standalone design.
// ---------------------------------------------------------------------

// Since migration 0038 print_events also logs allowed jobs (monitor_printing).
// A print *violation* is a blocked / attempted job, or an allowed job whose
// content was judged sensitive or suspicious -- the same rows
// incidentize_print_event turns into incidents. Older rows have no verdict
// and are blocked/attempted only, so they match the first branch.
const PRINT_VIOLATION_FILTER = 'outcome.in.(blocked,attempted),verdict.in.(sensitive,suspicious)';

const REPORT_TYPES = ['summary', 'top-users', 'top-violation-types', 'usb', 'file-copy', 'printing', 'browser-upload', 'compliance'];

const DEFAULT_RANGE_DAYS = 7;

// Normalizes an optional {from, to} query pair into real Date bounds.
// Defaults to the trailing week when neither is given -- the "daily/
// weekly/monthly" cadence in the spec is a caller-chosen window (pick
// from=yesterday, from=-7d, from=-30d), not three separate report types.
function resolveRange(from, to) {
  const toDate = to ? new Date(to) : new Date();
  const fromDate = from ? new Date(from) : new Date(toDate.getTime() - DEFAULT_RANGE_DAYS * 24 * 60 * 60 * 1000);
  return { fromDate, toDate };
}

async function countFileEventsByLocation(fromDate, toDate) {
  // USB bucket: location_type = 'usb'. Everything else (desktop/
  // downloads/documents/network_drive) is bucketed as "file_copy" --
  // there's no column that distinguishes "this create was flagged by
  // block_file_copy" from ordinary logged activity, so this is every
  // non-USB file_events row in range. See gap #2 above.
  const { count: usbCount, error: usbError } = await supabase
    .from('file_events')
    .select('*', { count: 'exact', head: true })
    .eq('location_type', 'usb')
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (usbError) throw usbError;

  const { count: totalFileCount, error: totalError } = await supabase
    .from('file_events')
    .select('*', { count: 'exact', head: true })
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (totalError) throw totalError;

  return { usb: usbCount || 0, fileCopy: (totalFileCount || 0) - (usbCount || 0) };
}

// GET /api/reports/summary
// Total violations (activity-count sense, see gap #2), breakdown by
// source, total/online/offline endpoint counts.
async function getSummaryReport({ fromDate, toDate }) {
  const { usb, fileCopy } = await countFileEventsByLocation(fromDate, toDate);

  const { count: printCount, error: printError } = await supabase
    .from('print_events')
    .select('*', { count: 'exact', head: true })
    .or(PRINT_VIOLATION_FILTER)
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (printError) throw printError;

  const { count: browserUploadCount, error: browserError } = await supabase
    .from('browser_upload_events')
    .select('*', { count: 'exact', head: true })
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (browserError) throw browserError;

  const { count: totalEndpoints, error: totalEpError } = await supabase
    .from('endpoints')
    .select('*', { count: 'exact', head: true });
  if (totalEpError) throw totalEpError;

  const { count: onlineEndpoints, error: onlineError } = await supabase
    .from('endpoints')
    .select('*', { count: 'exact', head: true })
    .eq('status', 'online');
  if (onlineError) throw onlineError;

  const clipboard = 0; // INCIDENTS TODO: gap #1 -- no clipboard_events table yet.
  const totalViolations = usb + fileCopy + (printCount || 0) + (browserUploadCount || 0) + clipboard;

  return {
    stats: [
      { label: 'Total violations (activity)', value: totalViolations },
      { label: 'Total endpoints', value: totalEndpoints || 0 },
      { label: 'Online', value: onlineEndpoints || 0 },
      { label: 'Offline', value: (totalEndpoints || 0) - (onlineEndpoints || 0) },
    ],
    columns: [
      { key: 'source', label: 'Source' },
      { key: 'count', label: 'Count' },
    ],
    rows: [
      { source: 'USB', count: usb },
      { source: 'File copy', count: fileCopy },
      { source: 'Clipboard', count: clipboard },
      { source: 'Printing', count: printCount || 0 },
      { source: 'Browser upload', count: browserUploadCount || 0 },
    ],
    note:
      'Clipboard is always 0 -- no clipboard_events table exists yet. USB/File copy/Browser upload are raw ' +
      'activity counts, not confirmed enforcement outcomes (only Printing has a real blocked/allowed outcome ' +
      'today). Both gaps close once feature/incident-management lands.',
  };
}

// GET /api/reports/top-users
// print_events.user_name is the only reliable per-event user in the
// schema today (see gap #3) -- so this is print-only until the incidents
// table exists and (per the note flagged back to Malaika) carries its own
// user attribution.
async function getTopUsersReport({ fromDate, toDate }) {
  const { data, error } = await supabase
    .from('print_events')
    .select('user_name')
    .not('user_name', 'is', null)
    .or(PRINT_VIOLATION_FILTER)
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (error) throw error;

  const counts = new Map();
  for (const row of data || []) {
    const key = row.user_name;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  const rows = [...counts.entries()]
    .map(([user_name, count]) => ({ user_name, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 20);

  return {
    stats: [{ label: 'Users ranked', value: rows.length }],
    columns: [
      { key: 'user_name', label: 'User' },
      { key: 'count', label: 'Print violations' },
    ],
    rows,
    note:
      'Print events only -- file_events and browser_upload_events have no reliable per-event user (only ' +
      "endpoints.logged_in_user, which is a live snapshot, not historical). Will expand once the incidents " +
      'table lands with its own user attribution -- see the note flagged to Malaika about incidents having no ' +
      'user column as currently spec\'d.',
  };
}

// GET /api/reports/top-violation-types
// "Type" here is deliberately finer than the summary's source breakdown
// (blocked vs attempted for printing, confidence tier for browser
// upload) since that's real, existing data -- not invented categories.
async function getTopViolationTypesReport({ fromDate, toDate }) {
  const { usb, fileCopy } = await countFileEventsByLocation(fromDate, toDate);

  const { data: printRows, error: printError } = await supabase
    .from('print_events')
    .select('outcome')
    .in('outcome', ['blocked', 'attempted'])
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (printError) throw printError;

  const { data: browserRows, error: browserError } = await supabase
    .from('browser_upload_events')
    .select('confidence')
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (browserError) throw browserError;

  const printBlocked = (printRows || []).filter((r) => r.outcome === 'blocked').length;
  const printAttempted = (printRows || []).filter((r) => r.outcome === 'attempted').length;
  const browserHigh = (browserRows || []).filter((r) => r.confidence === 'high').length;
  const browserMedium = (browserRows || []).filter((r) => r.confidence === 'medium').length;
  const browserLow = (browserRows || []).filter((r) => r.confidence === 'low').length;

  const rows = [
    { type: 'USB file activity', count: usb },
    { type: 'File copy (non-USB)', count: fileCopy },
    { type: 'Print (blocked)', count: printBlocked },
    { type: 'Print (attempted)', count: printAttempted },
    { type: 'Browser upload (high confidence)', count: browserHigh },
    { type: 'Browser upload (medium confidence)', count: browserMedium },
    { type: 'Browser upload (low confidence)', count: browserLow },
  ].sort((a, b) => b.count - a.count);

  return {
    stats: [],
    columns: [
      { key: 'type', label: 'Violation type' },
      { key: 'count', label: 'Count' },
    ],
    rows,
    note: 'Clipboard omitted -- no clipboard_events table exists yet.',
  };
}

// GET /api/reports/usb
async function getUsbReport({ fromDate, toDate }) {
  const { data, error } = await supabase
    .from('file_events')
    .select('event_type')
    .is('superseded_by', null) // a move's delete half is counted as the move (migration 0028)
    .eq('location_type', 'usb')
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (error) throw error;

  const counts = new Map();
  for (const row of data || []) {
    counts.set(row.event_type, (counts.get(row.event_type) || 0) + 1);
  }
  const rows = [...counts.entries()]
    .map(([event_type, count]) => ({ event_type, count }))
    .sort((a, b) => b.count - a.count);

  const total = (data || []).length;

  // USB device security (migration 0039): device connections and their
  // enforcement outcome. Optional so the report still works on a database
  // without that migration.
  const devices = await supabase
    .from('usb_device_events')
    .select('event_type, enforcement_status, would_block')
    .in('event_type', ['discovered', 'connected', 'policy_applied'])
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  const deviceRows = devices.error ? null : devices.data || [];
  const countWhere = (pred) => (deviceRows || []).filter(pred).length;
  const deviceStats = deviceRows === null ? [] : [
    { label: 'USB devices connected', value: countWhere((r) => r.event_type === 'connected') },
    { label: 'USB devices disabled', value: countWhere((r) => r.enforcement_status === 'disabled_confirmed') },
    { label: 'USB device blocks that failed', value: countWhere((r) => ['disable_failed', 'disable_unconfirmed'].includes(r.enforcement_status)) },
    { label: 'Would be blocked (monitoring)', value: countWhere((r) => r.would_block) },
  ];

  return {
    stats: [{ label: 'Total USB file activity', value: total }, ...deviceStats],
    columns: [
      { key: 'event_type', label: 'Event type' },
      { key: 'count', label: 'Count' },
    ],
    rows,
    note:
      'Rows: file activity on USB drives by event type (file_events has no block/allow outcome). ' +
      (deviceRows === null
        ? 'USB device security counts unavailable (migration 0039 not applied).'
        : 'Device counts come from USB device security events; blocked devices are also incidents with source "usb".'),
  };
}

// GET /api/reports/file-copy
// Same shape and same gap as getUsbReport (no block/allow outcome for
// file_events yet, see gap #2) -- everything file_events logs outside a
// USB location (desktop/downloads/documents/network_drive). Kept as its
// own per-channel report, not just the "File copy" bucket already in
// Summary/Top Violation Types, so it gets the same drill-down/export
// treatment USB and Printing already have.
async function getFileCopyReport({ fromDate, toDate }) {
  const { data, error } = await supabase
    .from('file_events')
    .select('event_type')
    .is('superseded_by', null) // a move's delete half is counted as the move (migration 0028)
    .neq('location_type', 'usb')
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (error) throw error;

  const counts = new Map();
  for (const row of data || []) {
    counts.set(row.event_type, (counts.get(row.event_type) || 0) + 1);
  }
  const rows = [...counts.entries()]
    .map(([event_type, count]) => ({ event_type, count }))
    .sort((a, b) => b.count - a.count);

  const total = (data || []).length;

  return {
    stats: [{ label: 'Total file copy activity', value: total }],
    columns: [
      { key: 'event_type', label: 'Event type' },
      { key: 'count', label: 'Count' },
    ],
    rows,
    note:
      'Raw activity by event type, across every non-USB location (desktop/downloads/documents/network_drive) ' +
      "-- same gap as USB (#2): no block/allow outcome exists yet. INCIDENTS TODO: swap to action_taken for " +
      "source='file_copy' once incidents lands.",
  };
}

// Counts incidents.status = 'false_positive' for a given source within
// the report's date range. Additive only -- see the note above
// getPrintingReport/getBrowserUploadReport for why this is a standalone
// extra stat, not a replacement for the existing print_events/
// browser_upload_events-based counts.
async function countFalsePositives(source, fromDate, toDate) {
  const { count, error } = await supabase
    .from('incidents')
    .select('*', { count: 'exact', head: true })
    .eq('source', source)
    .eq('status', 'false_positive')
    .gte('created_at', fromDate.toISOString())
    .lte('created_at', toDate.toISOString());
  if (error) throw error;
  return count || 0;
}

// GET /api/reports/printing
// The one report type with a real, existing block/allow outcome
// (print_events.outcome), so this one needs no swap later.
//
// feature/incident-management landed (see migration 0013) and was
// checked against this report before adding anything: swapping this
// report's counts over to `incidents` would produce IDENTICAL numbers
// (every print_events row with outcome in ('blocked','attempted') always
// becomes an incident, no filtering happens), so there's nothing to
// swap here. What incidents DOES add that print_events can't:
// admin-reviewed status. The "Marked false positive" stat below is
// purely additive -- it doesn't subtract from or replace any of the
// counts above it, just adds visibility into how many of them an admin
// has since reviewed and dismissed. incidents.created_at is set to the
// source event's occurred_at (see migration 0013), so filtering by the
// same date range as the print_events query above lines up correctly.
async function getPrintingReport({ fromDate, toDate }) {
  const { data, error } = await supabase
    .from('print_events')
    .select('printer_name, outcome, verdict')
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (error) throw error;

  const counts = new Map();
  for (const row of data || []) {
    const key = `${row.printer_name}::${row.outcome}`;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  const rows = [...counts.entries()]
    .map(([key, count]) => {
      const [printer_name, outcome] = key.split('::');
      return { printer_name, outcome, count };
    })
    .sort((a, b) => b.count - a.count);

  const blocked = (data || []).filter((r) => r.outcome === 'blocked').length;
  const attempted = (data || []).filter((r) => r.outcome === 'attempted').length;
  const allowed = (data || []).filter((r) => r.outcome === 'allowed').length;
  const allowedSensitive = (data || []).filter((r) => r.outcome === 'allowed' && ['sensitive', 'suspicious'].includes(r.verdict)).length;
  const falsePositives = await countFalsePositives('printing', fromDate, toDate);

  return {
    stats: [
      { label: 'Total print jobs logged', value: (data || []).length },
      { label: 'Blocked (confirmed)', value: blocked },
      // 'attempted' = a block was decided but deletion failed, could not be
      // confirmed, or came too late: the job may have printed.
      { label: 'Block attempted (may have printed)', value: attempted },
      { label: 'Allowed', value: allowed },
      { label: 'Allowed with sensitive/suspicious content', value: allowedSensitive },
      { label: 'Marked false positive', value: falsePositives },
    ],
    columns: [
      { key: 'printer_name', label: 'Printer' },
      { key: 'outcome', label: 'Outcome' },
      { key: 'count', label: 'Count' },
    ],
    rows,
  };
}

// GET /api/reports/browser-upload
// Detection-only, heuristic (see root README's "8. Browser upload
// detection" section) -- confidence is the closest thing this channel has
// to Printing's outcome, so that's the primary breakdown. Also surfaces
// how many detections were corroborated (browser_upload_events.
// corroborating_domain: the browser's address-bar host matched against the
// agent's UploadDomainMatchlist), since that's real signal this channel has that
// isn't visible anywhere else in Reports today.
//
// feature/incident-management landed (migration 0013) and was checked
// before adding anything: swapping this report to read from `incidents`
// instead would LOSE information, not gain it -- only confidence in
// ('medium','high') ever becomes an incident, so the 'low' confidence
// bucket shown below would silently disappear, and corroborating_domain
// isn't its own column on incidents (only folded into a free-text
// summary), so that stat would also become unrecoverable. So this stays
// on browser_upload_events directly, same as before. "Marked false
// positive" below is the one genuinely new, purely additive thing
// incidents offers -- doesn't touch the counts above it.
async function getBrowserUploadReport({ fromDate, toDate }) {
  const { data, error } = await supabase
    .from('browser_upload_events')
    .select('confidence, corroborating_domain')
    .gte('occurred_at', fromDate.toISOString())
    .lte('occurred_at', toDate.toISOString());
  if (error) throw error;

  const counts = new Map();
  for (const row of data || []) {
    counts.set(row.confidence, (counts.get(row.confidence) || 0) + 1);
  }
  const rows = [...counts.entries()]
    .map(([confidence, count]) => ({ confidence, count }))
    .sort((a, b) => b.count - a.count);

  const total = (data || []).length;
  const corroborated = (data || []).filter((r) => r.corroborating_domain).length;
  const falsePositives = await countFalsePositives('browser_upload', fromDate, toDate);

  return {
    stats: [
      { label: 'Total detections', value: total },
      { label: 'DNS-corroborated', value: corroborated },
      { label: 'Marked false positive', value: falsePositives },
    ],
    columns: [
      { key: 'confidence', label: 'Confidence' },
      { key: 'count', label: 'Count' },
    ],
    rows,
    note:
      'Detection-only and heuristic -- "high confidence" means worth a closer look, not a confirmed upload. ' +
      'See the root README\'s "8. Browser upload detection" section for how confidence is derived.',
  };
}

const REPORT_HANDLERS = {
  summary: { label: 'Summary', run: getSummaryReport },
  'top-users': { label: 'Top Users', run: getTopUsersReport },
  'top-violation-types': { label: 'Top Violation Types', run: getTopViolationTypesReport },
  usb: { label: 'USB', run: getUsbReport },
  'file-copy': { label: 'File Copy', run: getFileCopyReport },
  printing: { label: 'Printing', run: getPrintingReport },
  'browser-upload': { label: 'Browser Upload', run: getBrowserUploadReport },
  compliance: {
    label: 'Compliance (GDPR Art. 88 / PCI-DSS 12.10)',
    run: async (range) => buildComplianceReport(await collectComplianceEvidence(supabase, range)),
  },
};

// Shared entry point for both the JSON route and the export route, so
// they can never drift out of sync with each other.
async function runReport(type, { from, to }) {
  const handler = REPORT_HANDLERS[type];
  if (!handler) {
    throw Object.assign(new Error(`unknown report type: ${type}`), { status: 400 });
  }
  const { fromDate, toDate } = resolveRange(from, to);
  if (Number.isNaN(fromDate.getTime()) || Number.isNaN(toDate.getTime())) {
    throw Object.assign(new Error('from/to must be valid dates'), { status: 400 });
  }

  const result = await handler.run({ fromDate, toDate });

  return {
    type,
    label: handler.label,
    range: { from: fromDate.toISOString(), to: toDate.toISOString() },
    generated_at: new Date().toISOString(),
    stats: result.stats || [],
    columns: result.columns || [],
    rows: result.rows || [],
    note: result.note || null,
  };
}

module.exports = { REPORT_TYPES, runReport };