const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { getClientIp } = require('../lib/ip');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

// POST /api/auth/login-history
// Called by the frontend right after a successful sign-in. Identity comes
// from the verified JWT (req.user), never from the request body, so a
// caller can only ever record their own login.
router.post('/auth/login-history', requireAuth, async (req, res) => {
  const { error } = await supabase.from('login_history').insert({
    user_id: req.user.id,
    email: req.user.email,
    ip_address: getClientIp(req),
    user_agent: req.headers['user-agent'] || null,
  });

  if (error) {
    console.error('[auth] login-history insert failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.status(201).json({ ok: true });
});

// GET /api/auth/login-history?page=1&pageSize=50
router.get('/auth/login-history', requireAuth, requireRole(['admin', 'auditor', 'super_admin']), async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
  const from = (page - 1) * pageSize;
  const to = from + pageSize - 1;

  const { data, error, count } = await supabase
    .from('login_history')
    .select('*', { count: 'exact' })
    .order('logged_in_at', { ascending: false })
    .range(from, to);

  if (error) {
    console.error('[auth] login-history list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json({ data, page, pageSize, total: count });
});

module.exports = router;
