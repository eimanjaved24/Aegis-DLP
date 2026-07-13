const express = require('express');
const { supabase } = require('../lib/supabaseClient');

const router = express.Router();

// GET /api/endpoints
// Debugging/passthrough only -- the admin console normally reads directly
// from Supabase with the anon key + realtime subscription instead of
// polling this route. Never returns api_token_hash (it lives in a
// separate table the service role client doesn't select here).
router.get('/endpoints', async (req, res) => {
  const { data, error } = await supabase
    .from('endpoints')
    .select('id, hostname, os_version, agent_version, device_guid, ip_address, status, first_registered_at, last_seen_at')
    .order('hostname', { ascending: true });

  if (error) {
    console.error('[endpoints] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

module.exports = router;
