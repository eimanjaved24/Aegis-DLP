// Thin client for the admin write actions the Express API exposes. The
// anon Supabase key used elsewhere in the app is read-only for
// unauthenticated access (see supabaseClient.js) -- every route here
// requires a signed-in session, so each request attaches the current
// Supabase Auth access token as a bearer token for the server's
// requireAuth/requireRole middleware to verify.
import { supabase } from '../supabaseClient';

const API_URL = import.meta.env.VITE_API_URL;

if (!API_URL) {
  throw new Error('VITE_API_URL must be set (see .env.example).');
}

async function request(path, options = {}) {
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

// Browser upload detection -- heuristic, detection-only (see root
// README's "8. Browser upload detection" section). Same server-side
// filtering/pagination reasoning as fetchFileEvents above (see
// routes/browserUploadEvents.js).
export function fetchBrowserUploadEvents(filters = {}) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (value !== undefined && value !== null && value !== '') {
      params.set(key, value);
    }
  }
  return request(`/api/browser-upload-events?${params.toString()}`);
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
