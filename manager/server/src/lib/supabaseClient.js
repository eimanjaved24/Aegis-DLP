const { createClient } = require('@supabase/supabase-js');
const { Agent } = require('undici');

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseServiceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !supabaseServiceKey) {
  throw new Error(
    'SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set (see .env.example). ' +
      'The service role key must never be exposed to the frontend or agent.'
  );
}

// Node closes an idle connection after 4 seconds, so almost every console click
// paid for a new TLS connection to the hosted project (a second or more on a
// slow link). Keep idle connections for a minute instead.
const dispatcher = new Agent({ keepAliveTimeout: 60_000 });
const fetchKeepAlive = (url, init) => fetch(url, { ...init, dispatcher });

// Server-side only. This client uses the service role key and therefore
// bypasses Row Level Security -- it must never be shared with the agent or
// the browser.
const supabase = createClient(supabaseUrl, supabaseServiceKey, {
  auth: { persistSession: false, autoRefreshToken: false },
  global: { fetch: fetchKeepAlive },
});

module.exports = { supabase };
