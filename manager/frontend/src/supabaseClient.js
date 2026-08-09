import { createClient } from '@supabase/supabase-js';

const supabaseUrl = import.meta.env.VITE_SUPABASE_URL;
const supabaseAnonKey = import.meta.env.VITE_SUPABASE_ANON_KEY;

if (!supabaseUrl || !supabaseAnonKey) {
  throw new Error(
    'VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY must be set (see .env.example).'
  );
}

// Browser-side client using the public anon key. RLS on the `endpoints`
// table restricts this to read-only access -- see manager/supabase.
export const supabase = createClient(supabaseUrl, supabaseAnonKey);
