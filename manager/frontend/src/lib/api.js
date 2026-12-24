// Thin client for the admin write actions the Express API exposes. The
// anon Supabase key used elsewhere in the app is read-only for
// unauthenticated access (see supabaseClient.js) -- every route here
// requires a signed-in session, so each request attaches the current
// Supabase Auth access token as a bearer token for the server's
// requireAuth/requireRole middleware to verify.
import { supabase } from '../supabaseClient';
import { cacheGeneration, clearCache, recall, remember } from './cache';

const API_URL = import.meta.env.VITE_API_URL;

if (!API_URL) {
  throw new Error('VITE_API_URL must be set (see .env.example).');
}

// Reads: the same read already on its way is shared, not sent twice, and the
// promise carries the last answer as `.cached` (see cachedFirst in cache.js).
// Anything else can change what the reads return, so it clears the cache.
const inFlight = new Map();

// Number of reads on their way, for the loading bar in ConsoleShell.
let reading = 0;
const readingListeners = new Set();
function countReading(change) {
  reading += change;
  readingListeners.forEach((notify) => notify());
}
export const isReading = () => reading > 0;
export function onReadingChange(notify) {
  readingListeners.add(notify);
  return () => readingListeners.delete(notify);
}

export function resetReads() {
  inFlight.clear();
  clearCache();
}

export function request(path, options = {}) {
  if (options.method && options.method !== 'GET') {
    resetReads();
    return send(path, options).finally(resetReads);
  }
  const running = inFlight.get(path);
  if (running) return running;
  const since = cacheGeneration();
  countReading(1);
  const read = send(path, options)
    .then((body) => {
      remember(path, body, since);
      return body;
    })
    .finally(() => {
      countReading(-1);
      if (inFlight.get(path) === read) inFlight.delete(path);
    });
  read.cached = recall(path);
  inFlight.set(path, read);
  return read;
}

async function send(path, options) {
  const {
    data: { session },
  } = await supabase.auth.getSession();

  const headers = { 'Content-Type': 'application/json' };
  if (session?.access_token) {
    headers.Authorization = `Bearer ${session.access_token}`;
  }

  const res = await fetch(`${API_URL}${path}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    if (res.status === 401 || res.status === 403) resetReads(); // access was taken away: forget what was loaded
    // The server refused this session (revoked, expired, account removed): back to
    // the login page. A check that could not be made is a 503, not a 401. Skipped
    // if the session has changed since this request was sent.
    if (res.status === 401 && session) {
      const { data: now } = await supabase.auth.getSession();
      if (now.session?.access_token === session.access_token) await supabase.auth.signOut({ scope: 'local' });
    }
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `request failed (${res.status})`);
  }
  if (res.status === 204) return null;
  return res.json();
}

export function updateEndpoint(id, updates) {
  return request(`/api/endpoints/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(updates),
  });
}

export function removeEndpoint(id) {
  return request(`/api/endpoints/${id}`, { method: 'DELETE' });
}

// Enrollment codes -- the only way a new endpoint gets created now (see
// POST /api/agents/register). Generates a single-use, time-limited code
// for the admin to hand to whoever installs the agent.
export function generateEnrollmentCode() {
  return request('/api/enrollment-codes', { method: 'POST' });
}

export function createGroup(name) {
  return request('/api/groups', {
    method: 'POST',
    body: JSON.stringify({ name }),
  });
}

export function renameGroup(id, name) {
  return request(`/api/groups/${id}`, {
    method: 'PATCH',
    body: JSON.stringify({ name }),
  });
}

export function deleteGroup(id) {
  return request(`/api/groups/${id}`, { method: 'DELETE' });
}

// Recorded right after a successful sign-in; identity is derived
// server-side from the bearer token, not from anything sent here.
export function recordLogin() {
  return request('/api/auth/login-history', { method: 'POST' });
}

export function fetchLoginHistory(page = 1, pageSize = 50) {
  return request(`/api/auth/login-history?page=${page}&pageSize=${pageSize}`);
}

export function listUsers() {
  return request('/api/users');
}

export function updateUserRole(id, role) {
  return request(`/api/users/${id}/role`, {
    method: 'PATCH',
    body: JSON.stringify({ role }),
  });
}

// Policies -- the list itself is normally read directly from Supabase with
// realtime (see hooks/usePolicies.js, same pattern as useGroups); these
// cover the writes and the sync-status views, which need server-side
// resolution logic (see manager/server/src/lib/policyResolver.js).
export function createPolicy(policy) {
  return request('/api/policies', {
    method: 'POST',
    body: JSON.stringify(policy),
  });
}

export function updatePolicy(id, updates) {
  return request(`/api/policies/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(updates),
  });
}

export function deletePolicy(id) {
  return request(`/api/policies/${id}`, { method: 'DELETE' });
}

// Policy version history (migration 0059).
export function fetchPolicyVersions(id) {
  return request(`/api/policies/${id}/versions`);
}

export function fetchPolicyVersion(id, version) {
  return request(`/api/policies/${id}/versions/${version}`);
}

export function comparePolicyVersions(id, from, to) {
  return request(`/api/policies/${id}/versions/compare?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
}

export function rollbackPolicy(id, version, changeNote) {
  return request(`/api/policies/${id}/rollback`, {
    method: 'POST',
    body: JSON.stringify({ version, change_note: changeNote || undefined }),
  });
}

export function fetchPolicySyncStatus(id) {
  return request(`/api/policies/${id}/sync-status`);
}

export function fetchEndpointsSyncStatus() {
  return request('/api/endpoints/sync-status');
}

// File activity -- read_only+ (any authenticated role) via Express rather
// than a direct Supabase read (see routes/fileEvents.js): filtering/
// pagination logic lives server-side, same reasoning as login-history.
export function fetchFileEvents(filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/file-events?${params.toString()}`);
}

// Values for the File Activity filters (detected types, sensitivity levels),
// served from the backend's own validation sets -- not duplicated here.
export function fetchFileEventFilters() {
  return request('/api/file-events/filters');
}

// Browser upload detection -- heuristic, detection-only (see root
// README's "8. Browser upload detection" section). Same server-side
// filtering/pagination reasoning as fetchFileEvents above (see
// routes/browserUploadEvents.js).
// Print jobs (GET /api/print-events, migrations 0012 + 0038).
export function fetchPrintEvents(filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/print-events?${params.toString()}`);
}

// Aegis-DLP browser extension / native host health (migration 0042).
export function fetchBrowserExtensionStatus() {
  return request('/api/browser-extension-status');
}

export function fetchBrowserUploadEvents(filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/browser-upload-events?${params.toString()}`);
}
// Remote actions -- creates a pending remote_commands row for the given
// endpoint (see routes/endpoints.js POST /:id/commands). Status/result
// then update live via useRemoteCommands' realtime subscription; this
// call's return value isn't used for display, just error surfacing.
export function issueCommand(endpointId, commandType) {
  return request(`/api/endpoints/${endpointId}/commands`, {
    method: 'POST',
    body: JSON.stringify({ command_type: commandType }),
  });
}

// Incidents -- admin+ only (see routes/incidents.js). Same server-side
// filtering/pagination shape as fetchFileEvents: status/source/endpoint/
// date-range filters, page/pageSize.
export function fetchIncidents(filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/incidents?${params.toString()}`);
}

export function updateIncident(id, updates) {
  return request(`/api/incidents/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(updates),
  });
}

// Alerts -- read_only+ for the list (see routes/alerts.js). The live feed
// itself comes from a realtime subscription (useAlerts), this is the
// initial-fetch backstop.
export function fetchAlerts(limit = 50) {
  return request(`/api/alerts?limit=${limit}`);
}

// Acknowledging is a write, so admin+ (see routes/alerts.js).
export function acknowledgeAlert(id) {
  return request(`/api/alerts/${id}/ack`, { method: 'POST' });
}

// Reports -- admin/auditor/super_admin only (see routes/reports.js
// REPORT_ROLES). `type` is a path segment (GET /api/reports/:type), not
// a query param -- filters are just from/to.
export function fetchReport(type, filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/reports/${type}?${params.toString()}`);
}
// Self-protection (spec M) -- generates a single-use, 1-hour uninstall
// token scoped to one endpoint (see routes/endpoints.js POST
// /:id/uninstall-token). Plaintext token is returned exactly once here;
// the caller must copy/hand it off immediately, same as enrollment codes.
export function generateUninstallToken(endpointId) {
  return request(`/api/endpoints/${endpointId}/uninstall-token`, {
    method: 'POST',
  });
}

// Downloads a report export (CSV/PDF/XLSX) and saves it via the browser.
// Can't reuse request() above -- a successful response here is a raw
// file buffer (see GET /api/reports/:type/export in routes/reports.js),
// not JSON, so this attaches the same bearer-token auth by hand and
// reads res.blob() instead. Filename comes from the server's
// Content-Disposition header rather than being re-derived here, so the
// two can never drift apart.
export async function downloadReportExport(type, format, filters = {}) {
  const {
    data: { session },
  } = await supabase.auth.getSession();

  const params = new URLSearchParams({ ...filters, format });
  const res = await fetch(`${API_URL}/api/reports/${type}/export?${params.toString()}`, {
    headers: session?.access_token ? { Authorization: `Bearer ${session.access_token}` } : {},
  });

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `export failed (${res.status})`);
  }

  const blob = await res.blob();
  const disposition = res.headers.get('Content-Disposition') || '';
  const match = disposition.match(/filename="?([^"]+)"?/);
  const filename = match ? match[1] : `${type}-report.${format}`;
  
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// Notifications (round 3, part B) -- admin/super_admin only (see
// routes/notificationSettings.js), no realtime: this is a Settings page,
// edited rarely and refetched on the admin's own save action, same
// reasoning as fetchReport/listUsers rather than the
// usePolicies/useAlerts realtime-hook pattern.
export function fetchNotificationChannels() {
  return request('/api/notification-channels');
}

export function createNotificationChannel(channel) {
  return request('/api/notification-channels', {
    method: 'POST',
    body: JSON.stringify(channel),
  });
}

export function updateNotificationChannel(id, updates) {
  return request(`/api/notification-channels/${id}`, {
    method: 'PATCH',
    body: JSON.stringify(updates),
  });
}

export function deleteNotificationChannel(id) {
  return request(`/api/notification-channels/${id}`, { method: 'DELETE' });
}

// Sends a real test notification through this channel and reports back
// whether it actually succeeded -- always resolves (never throws for a
// failed send), since the server returns { success, error? } with a 200
// either way. See routes/notificationSettings.js's POST .../test for why.
export function testNotificationChannel(id) {
  return request(`/api/notification-channels/${id}/test`, { method: 'POST' });
}

export function fetchNotificationRules() {
  return request('/api/notification-rules');
}

export function createNotificationRule(alertType, channelId) {
  return request('/api/notification-rules', {
    method: 'POST',
    body: JSON.stringify({ alert_type: alertType, channel_id: channelId }),
  });
}

export function setNotificationRuleEnabled(id, enabled) {
  return request(`/api/notification-rules/${id}`, {
    method: 'PATCH',
    body: JSON.stringify({ enabled }),
  });
}

export function deleteNotificationRule(id) {
  return request(`/api/notification-rules/${id}`, { method: 'DELETE' });
}

// Any authenticated role (unlike everything else notification-related) --
// see routes/notificationSettings.js's GET /notification-rules/desktop-types
// for why this one's deliberately narrower/safer than the rest.
export function fetchDesktopNotificationTypes() {
  return request('/api/notification-rules/desktop-types');
}

// Agent updates (round 3, part A). fetchAgentBuilds/fetchBuildRolloutStatus
// are plain GETs like everything else here; uploadAgentBuild needs
// multipart, so it bypasses the request() helper's JSON content-type to
// let the browser set the multipart boundary itself.
export function fetchAgentBuilds() {
  return request('/api/agent-builds');
}

export function fetchBuildRolloutStatus(buildId) {
  return request(`/api/agent-builds/${buildId}/rollout-status`);
}

export async function uploadAgentBuild({ version, targetType, targetId, releaseNotes, file }) {
  const {
    data: { session },
  } = await supabase.auth.getSession();

  const form = new FormData();
  form.append('version', version);
  form.append('target_type', targetType);
  if (targetId) form.append('target_id', targetId);
  if (releaseNotes) form.append('release_notes', releaseNotes);
  form.append('build', file);

  const res = await fetch(`${API_URL}/api/agent-builds`, {
    method: 'POST',
    headers: session?.access_token ? { Authorization: `Bearer ${session.access_token}` } : {},
    body: form,
  });

  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `upload failed (${res.status})`);
  }
  return res.json();
}

export function widenBuildTarget(buildId, targetType, targetId) {
  return request(`/api/agent-builds/${buildId}`, {
    method: 'PATCH',
    body: JSON.stringify({ target_type: targetType, target_id: targetId || null }),
  });
}

// Audit log -- admin/auditor/super_admin only (see routes/auditLogs.js,
// same role gate as login history). Same server-side filtering/pagination
// shape as fetchIncidents: actor (partial email), action, from/to date
// range, page/pageSize. Each row carries old_value/new_value jsonb
// snapshots for the diff view.
export function fetchAuditLogs(filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/audit-logs?${params.toString()}`);
}

// Audit log hash-chain check (migration 0073): { ok, checked, total,
// firstBadSeq, firstBadId, reason, checkedAt }.
export function fetchAuditLogIntegrity() {
  return request('/api/audit-logs/integrity');
}

function usbQuery(path, filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`${path}?${params.toString()}`);
}

// USB device inventory and lifecycle events (migration 0039).
export function fetchUsbDevices(filters = {}) {
  return usbQuery('/api/usb-devices', filters);
}

export function fetchUsbDeviceEvents(filters = {}) {
  return usbQuery('/api/usb-device-events', filters);
}

// Network monitoring (migration 0043).
export function fetchNetworkEvents(filters = {}) {
  return usbQuery('/api/network-events', filters);
}

export function fetchNetworkConnections(filters = {}) {
  return usbQuery('/api/network-connections', filters);
}

export function fetchNetworkHealth() {
  return request('/api/network-health');
}

export function fetchNetworkSummary() {
  return request('/api/network-summary');
}

// Network behaviour analytics (migration 0057; admin / auditor / super_admin).
export function fetchNetworkAnomalies(filters = {}) {
  return usbQuery('/api/network-anomalies', filters);
}

export function fetchNetworkBaselines(filters = {}) {
  return usbQuery('/api/network-baselines', filters);
}

// Bluetooth device inventory and events (migration 0040).
export function fetchBluetoothDevices(filters = {}) {
  return usbQuery('/api/bluetooth-devices', filters);
}

export function fetchBluetoothDeviceEvents(filters = {}) {
  return usbQuery('/api/bluetooth-device-events', filters);
}

// Screenshot security events (migration 0056).
export function fetchScreenshotEvents(filters = {}) {
  return usbQuery('/api/screenshot-events', filters);
}

// Webcam security (migration 0067; admin / auditor / super_admin).
export function fetchWebcamEvents(filters = {}) {
  return usbQuery('/api/webcam-events', filters);
}

export function fetchWebcamEvent(id) {
  return usbQuery(`/api/webcam-events/${encodeURIComponent(id)}`);
}

export function fetchWebcamStatus() {
  return usbQuery('/api/webcam-security/status');
}

// Outbound email DLP (migration 0074; admin / auditor / super_admin).
export function fetchEmailDlpEvents(filters = {}) {
  return usbQuery('/api/email-dlp-events', filters);
}

// UEBA (admin / auditor / super_admin; read_only gets 403). Lists are keyset
// paginated: { data, limit, next_cursor } -- pass next_cursor back as cursor.
function uebaGet(path, query = {}) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
  }
  const s = params.toString();
  return request(s ? `${path}?${s}` : path);
}

export const fetchUebaOverview = (query) => uebaGet('/api/ueba/risk/overview', query);
export const fetchUebaRiskUsers = (query) => uebaGet('/api/ueba/risk/users', query);
export const fetchUebaUserSummary = (userId) => uebaGet(`/api/ueba/users/${encodeURIComponent(userId)}/summary`);
export const fetchUebaRiskHistory = (userId, query) => uebaGet(`/api/ueba/risk/users/${encodeURIComponent(userId)}/history`, query);
export const fetchUebaRanking = (params) => uebaGet(`/api/ueba/risk/ranking?${new URLSearchParams(params)}`);
export const fetchUebaRiskSettings = () => uebaGet('/api/ueba/risk/settings');
export const fetchUebaAutoEnforcements = (limit = 20) => uebaGet('/api/ueba/risk/auto-enforcements', { limit });
export const saveUebaRiskSettings = (settings, note) => request('/api/ueba/risk/settings', { method: 'PUT', body: JSON.stringify({ settings, note }) });
export const fetchUebaEscalations = (status, filters = {}) => uebaGet('/api/ueba/risk/escalations', { status, ...filters });
export const fetchUebaExplain = (kind, id) => uebaGet(`/api/ueba/risk/explain/${kind}/${String(id).split('/').map(encodeURIComponent).join('/')}`);
export const fetchUebaEventRisk = (source, id) => uebaGet(`/api/ueba/risk/events/${encodeURIComponent(source)}/${encodeURIComponent(id)}`);
export const fetchUebaRiskMetrics = () => uebaGet('/api/ueba/risk/metrics');
export const previewUebaRiskSettings = (settings) => request('/api/ueba/risk/settings/preview', { method: 'POST', body: JSON.stringify({ settings }) });
export const evaluateUebaEscalations = () => request('/api/ueba/risk/escalations/evaluate', { method: 'POST' });
export const actUebaEscalation = (id, action, note) => request(`/api/ueba/risk/escalations/${id}/${action}`, { method: 'POST', body: JSON.stringify({ note }) });
export const fetchUebaCompositeRisk = (userId) => uebaGet(`/api/ueba/risk/users/${encodeURIComponent(userId)}/composite`);
export const saveUebaDeviceContext = (id, body) => request(`/api/ueba/risk/devices/${encodeURIComponent(id)}/context`, { method: 'PUT', body: JSON.stringify(body) });
export const fetchUebaDeviceRisk = (id) => uebaGet(`/api/ueba/risk/devices/${encodeURIComponent(id)}`);
export const fetchUebaAnomalies = (query) => uebaGet('/api/ueba/anomalies', query);
export const fetchUebaEpisodes = (query) => uebaGet('/api/ueba/persistent-anomalies', query);
export const fetchUebaAlerts = (query) => uebaGet('/api/ueba/alerts', query);
export const fetchUebaEvents = (query) => uebaGet('/api/ueba/events', query);
export const fetchUebaSessions = (query) => uebaGet('/api/ueba/sessions', query);

// admin / super_admin only (the server enforces it; the UI hides the buttons).
export function transitionUebaAlert(id, action, body = {}) {
  return request(`/api/ueba/alerts/${encodeURIComponent(id)}/${action}`, { method: 'POST', body: JSON.stringify(body) });
}

// Enforcement Center (routes/enforcement.js; admin/auditor/super_admin).
export function fetchEnforcementResults(filters = {}) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) {
    if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
  }
  return request(`/api/enforcement/results?${params.toString()}`);
}
export function fetchEnforcementSummary(days = 7) {
  return request(`/api/enforcement/summary?days=${encodeURIComponent(days)}`);
}
export function fetchEnforcementResult(id) {
  return request(`/api/enforcement/results/${encodeURIComponent(id)}`);
}
export function fetchEnforcementCommands(endpointId) {
  return request(`/api/enforcement/commands${endpointId ? `?endpoint_id=${encodeURIComponent(endpointId)}` : ''}`);
}
export function fetchEnforcementCommandHistory(id) {
  return request(`/api/enforcement/commands/${encodeURIComponent(id)}/history`);
}
// Remote enforcement command (admin/super_admin with MFA). body:
// { command_type, parameters, confirm_target?, reason?, expires_in_minutes?, idempotency_key? }
export function issueEnforcementCommand(endpointId, body) {
  return request(`/api/endpoints/${endpointId}/commands`, { method: 'POST', body: JSON.stringify(body) });
}
export function cancelCommand(endpointId, commandId) {
  return request(`/api/endpoints/${endpointId}/commands/${commandId}/cancel`, { method: 'POST' });
}
