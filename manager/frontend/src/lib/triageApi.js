// Client for the Alert Triage Assistant (server: routes/triage.js).
import { supabase } from '../supabaseClient';

const API_URL = import.meta.env.VITE_API_URL;

async function call(path, body) {
  const {
    data: { session },
  } = await supabase.auth.getSession();
  const headers = {};
  if (session?.access_token) headers.Authorization = `Bearer ${session.access_token}`;
  if (body) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(`${API_URL}${path}`, { method: body ? 'POST' : 'GET', headers, body: body && JSON.stringify(body) });
  } catch {
    throw new Error('The manager server could not be reached.');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `request failed (${res.status})`);
  return data;
}

export const fetchTriageQueue = () => call('/api/triage/queue');
export const fetchTriageIncident = (id) => call(`/api/triage/incidents/${encodeURIComponent(id)}`);
export const askTriage = (body) => call('/api/triage/ask', body);
