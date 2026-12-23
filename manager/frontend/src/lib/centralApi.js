// Client for the Security Intelligence API (GET /api/central/*, routes/central.js).
// Read-only. Admin, auditor and super_admin only; the server answers 403 to anyone else.
// Kept separate from lib/api.js so that file stays untouched.
import { supabase } from '../supabaseClient';

const API_URL = import.meta.env.VITE_API_URL;

async function get(path, query = {}) {
  const {
    data: { session },
  } = await supabase.auth.getSession();
  const headers = {};
  if (session?.access_token) headers.Authorization = `Bearer ${session.access_token}`;
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
  }
  const qs = params.toString();
  const res = await fetch(`${API_URL}${path}${qs ? `?${qs}` : ''}`, { headers });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `request failed (${res.status})`);
  }
  return res.json();
}

export const fetchCentralOverview = () => get('/api/central/overview');
export const fetchCentralTimeline = (query) => get('/api/central/timeline', query);
export const fetchCentralEvent = (id) => get(`/api/central/events/${encodeURIComponent(id)}`);
export const fetchCentralIncidents = (query) => get('/api/central/incidents', query);
export const fetchCentralIncident = (id) => get(`/api/central/incidents/${encodeURIComponent(id)}`);
export const fetchCentralFailures = (query) => get('/api/central/failures', query);
