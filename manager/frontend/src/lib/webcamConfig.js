// Webcam security (monitor_webcam, migrations 0067 and 0071): labels, the policy form's
// state <-> webcam_config, and the activity page's query. Mirrors
// manager/server/src/lib/webcamSecurity.js (checked by webcamConfigForm.test.js).

export const WC_PRIVACY_NOTE =
  'The camera image is analysed in memory on the endpoint and discarded: no image, frame or video is stored or sent. '
  + 'Monitoring runs only while a person is signed in at the unlocked computer.';

export const WC_MODE_LABELS = {
  log_only: 'Log only (report detections, never cover the screen)',
  blackout: 'Blackout (cover the screen while a phone or camera is in view)',
};

export const WC_BLACKOUT_NOTE =
  'Blackout covers every monitor with a black screen while the object is in view, and uncovers it a few seconds after it leaves. '
  + 'The user can always close it with Ctrl+Shift+R (or Esc / Restore), and any overlay failure leaves the screen visible.';

export const WC_EVENT_LABELS = {
  phone_detected: 'Phone detected',
  camera_device_detected: 'Camera detected',
  webcam_monitoring_started: 'Monitoring started',
  webcam_monitoring_stopped: 'Monitoring stopped',
  webcam_unavailable: 'Webcam unavailable',
  webcam_detection_error: 'Detection error',
};

export const WC_REASON_LABELS = {
  policy_disabled: 'Policy turned off',
  session_locked: 'Computer locked',
  session_not_eligible: 'Nobody signed in at the computer, or the user is not monitored',
  helper_ended: 'User signed out or the session helper ended',
  agent_stopping: 'Agent stopping',
  settings_changed: 'Settings changed (restarting)',
  camera_not_opened: 'No camera, or it is in use or not permitted',
  camera_disconnected: 'Camera disconnected',
  model_unavailable: 'Detection model is not installed',
  model_rejected: 'Detection model failed its integrity check',
  inference_failed: 'Detection kept failing',
  capture_failed: 'Camera capture failed',
  worker_crashed: 'Detection process ended unexpectedly',
  worker_stalled: 'Detection process stopped responding',
};

export const WC_STATE_LABELS = {
  monitoring: 'Monitoring',
  stopped: 'Stopped',
  unavailable: 'No webcam',
  error: 'Error',
  not_reported: 'Nothing reported yet',
};

const NUMBERS = [
  ['camera_id', 'Camera number', 0, 15, 0],
  ['capture_fps', 'Frames per second', 2, 5, 2],
  ['detection_interval_seconds', 'Seconds between checks', 1, 10, 1],
  ['throttle_seconds', 'Repeat summary (seconds)', 10, 3600, 60],
  ['incident_window_minutes', 'One incident per (minutes)', 1, 1440, 15],
  ['blackout_seconds', 'Longest blackout (seconds)', 5, 600, 30],
];
export const WC_NUMBER_FIELDS = NUMBERS.map(([key, label, min, max]) => ({ key, label, min, max }));

export function webcamFormState(config) {
  const c = config || {};
  const state = {
    mode: c.mode === 'blackout' ? 'blackout' : 'log_only',
    confidence_threshold: c.confidence_threshold === undefined ? '' : String(c.confidence_threshold),
    monitored_users: (c.monitored_users || []).join('\n'),
    excluded_users: (c.excluded_users || []).join('\n'),
    raise_incidents: c.raise_incidents ?? true,
    incident_severity: c.incident_severity || 'warning',
  };
  for (const [key, , , , def] of NUMBERS) state[key] = String(c[key] ?? def);
  return state;
}

// -> { config } (only what differs from the defaults; null = every default) or { error }
export function buildWebcamConfig(state) {
  const config = {};
  for (const [key, label, min, max, def] of NUMBERS) {
    const n = Number(state[key]);
    if (String(state[key]).trim() === '' || !Number.isInteger(n) || n < min || n > max) return { error: `${label} must be a whole number from ${min} to ${max}` };
    if (n !== def) config[key] = n;
  }
  const threshold = String(state.confidence_threshold).trim();
  if (threshold !== '') {
    const n = Number(threshold);
    if (!(n >= 0.1 && n <= 0.95)) return { error: 'Confidence threshold must be from 0.1 to 0.95, or empty for the model\'s default' };
    config.confidence_threshold = n;
  }
  for (const key of ['monitored_users', 'excluded_users']) {
    const users = [...new Set(state[key].split('\n').map((u) => u.trim()).filter(Boolean))];
    if (users.length > 200 || users.some((u) => u.length > 256)) return { error: 'A user list holds at most 200 account names' };
    if (users.length > 0) config[key] = users;
  }
  if (!state.raise_incidents) config.raise_incidents = false;
  if (state.incident_severity !== 'warning') config.incident_severity = state.incident_severity;
  if (state.mode === 'blackout') config.mode = 'blackout';
  return { config: Object.keys(config).length > 0 ? config : null };
}

export const WC_EMPTY_FILTERS = {
  endpoint_id: '', user_name: '', event_type: '', from: '', to: '', min_confidence: '',
};

// Dates are the browser's local days, like the other activity pages.
export function webcamQuery(filters, sort, page, pageSize) {
  return {
    ...filters,
    from: filters.from ? new Date(`${filters.from}T00:00:00`).toISOString() : '',
    to: filters.to ? new Date(`${filters.to}T23:59:59.999`).toISOString() : '',
    sort: sort.key,
    order: sort.order,
    page,
    pageSize,
  };
}
