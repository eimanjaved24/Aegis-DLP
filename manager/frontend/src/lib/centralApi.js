// Client for the Security Intelligence API (GET /api/central/*, routes/central.js).
// Read-only. Admin, auditor and super_admin only; the server answers 403 to anyone else.
import { request } from './api';

function get(path, query = {}) {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v !== undefined && v !== null && v !== '') params.set(k, String(v));
  }
  const qs = params.toString();
  return request(`${path}${qs ? `?${qs}` : ''}`);
}

export const fetchCentralOverview = () => get('/api/central/overview');
export const fetchCentralTimeline = (query) => get('/api/central/timeline', query);
export const fetchCentralEvent = (id) => get(`/api/central/events/${encodeURIComponent(id)}`);
export const fetchCentralIncidents = (query) => get('/api/central/incidents', query);
export const fetchCentralIncident = (id) => get(`/api/central/incidents/${encodeURIComponent(id)}`);
export const fetchCentralFailures = (query) => get('/api/central/failures', query);
