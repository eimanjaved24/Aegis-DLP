import { createClient } from '@supabase/supabase-js';

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL;
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;

if (!supabaseUrl || !supabaseAnonKey) {
  throw new Error(
    'VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY must be set (see .env.example).'
  );
}

// "Keep me signed in" on the login page. Checked (the default) keeps the
// session in localStorage as Supabase normally does; unchecked keeps it in
// sessionStorage, so it ends when the tab is closed. The choice is stored in
// localStorage and read at write time, so token refreshes follow it too.
const KEEP_KEY = 'aegis.keepSignedIn';

export function setKeepSignedIn(keep) {
  try {
    localStorage.setItem(KEEP_KEY, keep ? '1' : '0');
  } catch {
    // Storage unavailable (private mode etc.) -- Supabase falls back to memory.
  }
}

function sessionOnly() {
  try {
    return localStorage.getItem(KEEP_KEY) === '0';
  } catch {
    return false;
  }
}

const authStorage = {
  getItem(key) {
    try {
      return sessionStorage.getItem(key) ?? localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  setItem(key, value) {
    try {
      if (sessionOnly()) {
        sessionStorage.setItem(key, value);
        localStorage.removeItem(key);
      } else {
        localStorage.setItem(key, value);
        sessionStorage.removeItem(key);
      }
    } catch {
      // ignore
    }
  },
  removeItem(key) {
    try {
      sessionStorage.removeItem(key);
      localStorage.removeItem(key);
    } catch {
      // ignore
    }
  },
};

// Browser-side client using the public anon key. RLS on the `endpoints`
// table restricts this to read-only access -- see manager/supabase.
export const supabase = createClient(supabaseUrl, supabaseAnonKey, {
  auth: { storage: authStorage },
});
