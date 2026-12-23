// Client for the explainability API (server: routes/explanations.js).
// Kept separate from lib/api.js so that file stays untouched.
import { supabase } from '../supabaseClient';

const API_URL = import.meta.env.VITE_API_URL;

async function call(method, path) {
  const {
    data: { session },
  } = await supabase.auth.getSession();
  const headers = {};
  if (session?.access_token) headers.Authorization = `Bearer ${session.access_token}`;
  const res = await fetch(`${API_URL}${path}`, { method, headers });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || `request failed (${res.status})`);
  return body;
}

export const fetchExplanation = (incidentId) => call('GET', `/api/explanations/incidents/${encodeURIComponent(incidentId)}`);
export const requestAiExplanation = (incidentId) => call('POST', `/api/explanations/incidents/${encodeURIComponent(incidentId)}/ai`);
