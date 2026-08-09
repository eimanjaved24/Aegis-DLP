const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { generateEnrollmentCode } = require('../lib/token');
const { requireAuth, requireRole } = require('../middleware/auth');

const router = express.Router();

router.use(requireAuth, requireRole(['admin', 'super_admin']));

// POST /api/enrollment-codes
// Admin action: mints a single-use code an installer pastes into
// install.ps1 -EnrollmentCode. Retries on the rare unique-constraint
// collision instead of trusting an 8-char code is always unused.
router.post('/enrollment-codes', async (req, res) => {
  const MAX_ATTEMPTS = 5;

  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    const code = generateEnrollmentCode();

    const { data, error } = await supabase
      .from('enrollment_codes')
      .insert({ code })
      .select('code, expires_at')
      .single();

    if (!error) {
      return res.status(201).json(data);
    }
    if (error.code !== '23505') {
      console.error('[enrollment-codes] insert failed:', error.message);
      return res.status(500).json({ error: 'failed to generate enrollment code' });
    }
    // 23505 = unique_violation on `code` -- loop and try another one.
  }

  return res.status(500).json({ error: 'failed to generate a unique enrollment code, try again' });
});

module.exports = router;
