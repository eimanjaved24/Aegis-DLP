// Thin client for the admin write actions the Express API exposes. The
// anon Supabase key used elsewhere in the app is read-only (see
// supabaseClient.js), so any create/update/delete goes through here instead.
const API_URL = import.meta.env.VITE_API_URL;

if (!API_URL) {
  throw new Error('VITE_API_URL must be set (see .env.example).');
}

async function request(path, options) {
  const res = await fetch(`${API_URL}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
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
