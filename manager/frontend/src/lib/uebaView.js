// UEBA screen helpers (pure; covered by server/test/uebaView.test.js against
// the manager's own vocabularies). Labels, query builders, identity
// confidence and the monitor_user_activity policy form.

export const RISK_LEVELS = ['low', 'medium', 'high', 'critical'];
export const RISK_LEVEL_STYLE = {
  low: 'bg-slate-100 text-slate-700',
  medium: 'bg-amber-100 text-amber-800',
  high: 'bg-orange-100 text-orange-800',
  critical: 'bg-red-100 text-red-800',
};
export const ANOMALY_LEVELS = ['SUSPICIOUS', 'ANOMALOUS'];
export const ALERT_STATUSES = ['open', 'acknowledged', 'resolved', 'dismissed'];
export const ALERT_SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const ALERT_RESOLUTIONS = ['true_positive', 'benign', 'false_positive'];
export const EPISODE_STATUSES = ['TRACKING', 'PERSISTENT', 'RECOVERED', 'EXPIRED'];

export const CATEGORY_LABELS = {
  application_usage: 'Application usage',
  file_access: 'File access',
  clipboard_activity: 'Clipboard',
  customer_profile_access: 'Customer profile access',
  authentication_activity: 'Logon / unlock',
  after_hours_activity: 'After hours',
  other_security_activity: 'Other security',
  session_activity: 'Session (logoff, lock, disconnect)',
  device_activity: 'Device (USB)',
};
export const ACTIVITY_CATEGORIES = Object.keys(CATEGORY_LABELS);

export const SESSION_EVENT_LABELS = {
  'session.logon': 'Logged on',
  'session.logoff': 'Logged off',
  'session.lock': 'Locked',
  'session.unlock': 'Unlocked',
  'session.disconnect': 'Disconnected',
  'session.reconnect': 'Reconnected',
  'session.observed': 'Session observed (start not seen)',
  'session.end_unobserved': 'Session ended (end not seen)',
  'app.usage': 'Application in use',
  'usb.connected': 'USB device connected',
  'usb.removed': 'USB device removed',
};

export const END_STATUS_LABELS = {
  open: 'Open',
  ended: 'Ended (logoff seen)',
  ended_unobserved: 'Ended (end time unknown)',
};

export const label = (v) => (v === null || v === undefined || v === '' ? '' : String(v).replaceAll('_', ' '));

export function eventLabel(eventType) {
  return SESSION_EVENT_LABELS[eventType] || label(eventType);
}

// How sure the attribution of an event to a person is.
//   confirmed    -- the event's own account (session token, process token, file owner...)
//   inferred     -- from context (a USB device: the unlocked console user at the time)
//   device-level -- no person: only the endpoint is known
export function identityConfidence(event) {
  if (!event || !event.user_id) return 'device-level';
  if (event.identity_source === 'inferred' || (event.quality_flags || []).includes('identity_inferred')) return 'inferred';
  return 'confirmed';
}

export const CONFIDENCE_STYLE = {
  confirmed: 'bg-emerald-50 text-emerald-700',
  inferred: 'bg-amber-50 text-amber-800',
  'device-level': 'bg-slate-100 text-slate-600',
};

export const CONFIDENCE_HINT = {
  confirmed: 'Attributed from the account that performed the action.',
  inferred: 'Inferred from context (for USB: the user of the active, unlocked console session). Not proof of who acted.',
  'device-level': 'No user could be attributed; only the endpoint is known.',
};

export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || !Number.isFinite(Number(seconds))) return '—';
  const s = Math.max(0, Math.round(Number(seconds)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0) return `${h} h ${m} min`;
  if (m > 0) return `${m} min`;
  return `${s} s`;
}

// A date input (YYYY-MM-DD, local) to an ISO instant: start of day for
// `from`, end of day for `to`. Empty -> undefined (the API default applies).
export function dayToIso(day, end = false) {
  if (!day) return undefined;
  const d = new Date(`${day}T${end ? '23:59:59.999' : '00:00:00.000'}`);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

// Drops empty values; lists are comma-joined (the API's list syntax).
export function compactQuery(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (v === undefined || v === null || v === '') continue;
    if (Array.isArray(v)) {
      if (v.length) out[k] = v.join(',');
      continue;
    }
    out[k] = String(v);
  }
  return out;
}

export function toSearch(obj) {
  const q = compactQuery(obj);
  const s = new URLSearchParams(q).toString();
  return s ? `?${s}` : '';
}

export const EMPTY_TIMELINE_FILTERS = { user_id: '', device_id: '', category: '', from: '', to: '' };

export function timelineQueries(filters, limit = 100) {
  const from = dayToIso(filters.from);
  const to = dayToIso(filters.to, true);
  return {
    events: compactQuery({ user_id: filters.user_id?.trim(), device_id: filters.device_id, category: filters.category, from, to, limit }),
    sessions: compactQuery({ user_id: filters.user_id?.trim(), device_id: filters.device_id, from, to, limit: Math.min(limit, 200) }),
  };
}

// ---------------------------------------------------------------------------
// monitor_user_activity policy form
// ---------------------------------------------------------------------------

export const UA_DEFAULTS = {
  track_sessions: true,
  track_idle: true,
  track_applications: true,
  record_executable_path: false,
  record_publisher: true,
  idle_threshold_seconds: 300,
  sample_interval_seconds: 15,
  excluded_users: [],
};

export function userActivityFormState(config) {
  const c = { ...UA_DEFAULTS, ...(config || {}) };
  return { ...c, excluded_users: (c.excluded_users || []).join('\n') };
}

// Returns { config } or { error }. Only keys that differ from the defaults
// are saved, so a later change of a default reaches every policy.
export function buildUserActivityConfig(state) {
  const config = {};
  for (const key of ['track_sessions', 'track_idle', 'track_applications', 'record_executable_path', 'record_publisher']) {
    const v = Boolean(state[key]);
    if (v !== UA_DEFAULTS[key]) config[key] = v;
  }
  const idle = Number(state.idle_threshold_seconds);
  if (!Number.isInteger(idle) || idle < 60 || idle > 7200) return { error: 'Idle threshold must be a whole number of seconds from 60 to 7200.' };
  if (idle !== UA_DEFAULTS.idle_threshold_seconds) config.idle_threshold_seconds = idle;
  const sample = Number(state.sample_interval_seconds);
  if (!Number.isInteger(sample) || sample < 5 || sample > 300) return { error: 'Sample interval must be a whole number of seconds from 5 to 300.' };
  if (sample !== UA_DEFAULTS.sample_interval_seconds) config.sample_interval_seconds = sample;
  const users = String(state.excluded_users || '').split(/[\n,]/).map((u) => u.trim()).filter(Boolean);
  const unique = [...new Map(users.map((u) => [u.toLowerCase(), u])).values()];
  if (unique.length > 100) return { error: 'At most 100 excluded users.' };
  if (unique.some((u) => u.length > 256)) return { error: 'An excluded user name is longer than 256 characters.' };
  if (unique.length) config.excluded_users = unique;
  if (!state.track_sessions && !state.track_idle && !state.track_applications) {
    return { error: 'Turn on at least one of sessions, idle time or applications.' };
  }
  return { config };
}

export const UA_PRIVACY_NOTE =
  'Collects Windows logon, logoff, lock and idle times and which application is in the foreground (executable name, time in use per hour). ' +
  'Never keystrokes, typed text, pointer positions, window titles, screenshots, clipboard or document contents, or URLs. ' +
  'Executable paths are off by default because a path can contain a user name.';
