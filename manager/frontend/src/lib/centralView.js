// Display helpers for the Security Intelligence screens. Pure functions and lookup
// tables only (no React), so they can be tested without a browser.

export const SEVERITIES = ['informational', 'low', 'medium', 'high', 'critical'];
export const SEVERITY_LABEL = { informational: 'Informational', low: 'Low', medium: 'Medium', high: 'High', critical: 'Critical' };
export const SEVERITY_STYLE = {
  informational: 'bg-slate-100 text-slate-600',
  low: 'bg-sky-100 text-sky-800',
  medium: 'bg-amber-100 text-amber-800',
  high: 'bg-orange-100 text-orange-800',
  critical: 'bg-red-100 text-red-800',
};

export const STRENGTH_LABEL = { strong: 'Strong', moderate: 'Moderate', weak: 'Weak' };
export const STRENGTH_STYLE = {
  strong: 'bg-emerald-100 text-emerald-800',
  moderate: 'bg-amber-100 text-amber-800',
  weak: 'bg-slate-100 text-slate-600',
};

// What the engine knows about who did it. Never shown as more certain than it is.
export const ATTRIBUTION_LABEL = { confirmed: 'Confirmed', inferred: 'Inferred', device_level: 'Device-level', unresolved: 'Unresolved' };
export const ATTRIBUTION_STYLE = {
  confirmed: 'bg-emerald-50 text-emerald-700',
  inferred: 'bg-amber-50 text-amber-800',
  device_level: 'bg-slate-100 text-slate-600',
  unresolved: 'bg-slate-100 text-slate-500',
};
export const ATTRIBUTION_HINT = {
  confirmed: 'The operating system tied this to the user.',
  inferred: 'Worked out from context, for example the user signed in at the time. Not proof.',
  device_level: 'Known only to the device, not to a person.',
  unresolved: 'No user could be named.',
};
export const IDENTITY_LABEL = { confirmed: 'Confirmed', inferred: 'Inferred', unresolved: 'Unresolved', conflict: 'Conflicting' };

export const MODULE_LABEL = {
  file_activity: 'File activity', file_classification: 'File classification', pii_discovery: 'PII discovery', clipboard: 'Clipboard',
  screen_text: 'Screen text', print: 'Print', usb: 'USB', bluetooth: 'Bluetooth', browser_upload: 'Browser upload',
  phishing_url: 'Phishing (URL)', phishing_email: 'Phishing (e-mail)', screenshot: 'Screenshot', network: 'Network', user_activity: 'User activity',
  webcam: 'Webcam', email_dlp: 'Outbound e-mail',
};
export const SOURCE_TABLE_LABEL = {
  file_events: 'File events', file_classifications: 'File classifications', pii_scan_events: 'PII scans', clipboard_events: 'Clipboard',
  screen_text_events: 'Screen text', print_events: 'Print', usb_device_events: 'USB', bluetooth_device_events: 'Bluetooth',
  browser_upload_events: 'Browser uploads', phishing_url_events: 'Phishing URLs', screenshot_events: 'Screenshots',
  network_events: 'Network', user_activity_events: 'User activity', webcam_events: 'Webcam',
  email_dlp_events: 'Outbound e-mail',
};

export const STATUS_LABEL = { open: 'Open', investigating: 'Investigating', resolved: 'Resolved', false_positive: 'Dismissed (false positive)' };
export const STATUS_STYLE = {
  open: 'bg-red-50 text-red-700', investigating: 'bg-amber-50 text-amber-800', resolved: 'bg-emerald-50 text-emerald-700', false_positive: 'bg-slate-100 text-slate-600',
};

export const ROLE_LABEL = {
  transfer: 'The transfer', sensitive_scan: 'Sensitive file finding', origin_file: 'Earlier copy of the file', usb_connected: 'USB device connected',
  upload: 'Upload chosen', network_flow: 'Network traffic', file_operation: 'File operation', violation: 'Policy violation',
  critical_device_event: 'Event on a high-importance device',
};
export const LINK_LABEL = {
  content_hash_match: 'Same file content', source_path_match: 'Copied from a sensitive path', path_hash_match: 'Same file path',
  destination_host_match: 'Same destination', process_match: 'Same process', process_name_match: 'Same program name',
  usb_connected_before: 'USB connected just before', after_hours: 'Outside working hours', sequence_close_in_time: 'Steps close together in time',
  cross_source: 'Seen by several sources', source_reported_sensitive: 'The event itself reports sensitive content',
  device_criticality: 'High-importance device', outbound_bytes: 'Data was sent', same_user_confirmed: 'Same user (confirmed)',
  same_user_inferred: 'Same user (inferred)', event_count: 'Number of events', modules: 'Number of sources',
};
export const HISTORY_LABEL = {
  created: 'Incident created', attached: 'Pattern added', updated: 'New evidence added', escalated: 'Severity raised', reopened: 'Reopened', skipped: 'Not made an incident',
};

export const label = (map, key) => map[key] || String(key ?? '—').replace(/_/g, ' ');
export const linkLabel = (basis) => label(LINK_LABEL, basis);
export const roleLabel = (role) => label(ROLE_LABEL, role);

export const fmtTime = (t) => (t ? new Date(t).toLocaleString() : '—');
export const shortId = (id) => (id ? String(id).slice(0, 8) : '—');
export const fmtSeconds = (s) => (s === null || s === undefined ? '—' : s < 60 ? `${s} s` : `${Math.round(s / 6) / 10} min`);

// Is this source's sync healthy? ok / catching up / failing.
export function sourceHealth(row) {
  if (row.last_error || Number(row.consecutive_failures) > 0) return 'failing';
  if (Number(row.missing) > 0) return 'catching_up';
  return 'ok';
}
export const HEALTH_LABEL = { ok: 'Up to date', catching_up: 'Catching up', failing: 'Failing' };
export const HEALTH_STYLE = { ok: 'bg-emerald-50 text-emerald-700', catching_up: 'bg-amber-50 text-amber-800', failing: 'bg-red-50 text-red-700' };

// Headline numbers for the overview, from GET /central/overview.
export function overviewTiles(o) {
  const sources = o.sources || [];
  const backlog = sources.reduce((n, s) => n + Number(s.missing || 0), 0);
  const att = o.attribution_24h || {};
  const total = Object.values(att).reduce((n, v) => n + Number(v), 0);
  const unresolved = Number(att.unresolved || 0);
  return {
    events24h: Number(o.pipeline?.events_24h || 0),
    backlog,
    stuck: Number(o.pipeline?.unclassified || 0) + Number(o.pipeline?.unenriched || 0),
    openIncidents: Number(o.incidents?.by_status?.open || 0),
    openGroups: Number(o.correlation?.open_groups || 0),
    unresolvedPercent: total ? Math.round((unresolved / total) * 100) : 0,
    rejected24h: Number(o.rejections?.count_24h || 0),
    failingSources: sources.filter((s) => sourceHealth(s) === 'failing').length,
  };
}

// Plain-language "what is confirmed and what is not" for one incident group.
export function confirmedVsInferred(group) {
  const events = (group.evidence || []).map((e) => e.event);
  const confirmedUsers = new Set(events.filter((e) => e.user_attribution === 'confirmed').map((e) => e.user_id));
  const inferredUsers = new Set(events.filter((e) => e.user_attribution === 'inferred').map((e) => e.user_id));
  const dataLinks = (group.score?.breakdown || []).filter((b) => ['content_hash_match', 'source_path_match', 'path_hash_match', 'destination_host_match', 'process_match'].includes(b.basis));
  return {
    identity: group.identity_status,
    confirmed: [
      ...(confirmedUsers.size ? [`User identity was confirmed on ${events.filter((e) => e.user_attribution === 'confirmed').length} event(s).`] : []),
      ...dataLinks.map((b) => `${linkLabel(b.basis)} (a direct link between events).`),
    ],
    inferred: [
      ...(inferredUsers.size ? [`User identity was inferred on ${events.filter((e) => e.user_attribution === 'inferred').length} event(s).`] : []),
      ...(events.some((e) => e.user_attribution === 'unresolved') ? ['Some events name no user.'] : []),
    ],
    notKnown: group.limitations || [],
  };
}

// Builds the timeline query from the filter form. Dates (YYYY-MM-DD) become whole UTC days.
export function timelineQuery(f) {
  const q = {};
  if (f.from) q.from = `${f.from}T00:00:00.000Z`;
  if (f.to) q.to = `${f.to}T23:59:59.999Z`;
  for (const k of ['source_module', 'min_severity', 'attribution', 'user_id']) if (f[k]) q[k] = f[k].trim();
  return q;
}
export const EMPTY_TIMELINE_FILTERS = { from: '', to: '', source_module: '', min_severity: '', attribution: '', user_id: '' };
