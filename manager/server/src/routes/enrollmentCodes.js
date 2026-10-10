const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { generateEnrollmentCode } = require('../lib/token');
const { requireAuth, requireRole } = require('../middleware/auth');
const { logAuditAction } = require('../lib/auditLog');

const router = express.Router();

// Scoped to this file's paths: this router is mounted at /api, so a
// pathless router.use would gate every later /api route by this role too.
router.use('/enrollment-codes', requireAuth, requireRole(['admin', 'super_admin']));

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
      // The generated code itself is the target (enrollment_codes has no
      // returned row id) -- a single-use, 24h-expiry secret only ever
      // shown to the admin who generated it, so recording it in the
      // audit trail is useful and safe for admin/auditor reviewers.
      await logAuditAction(req, {
        action: 'enrollment_code.generate',
        targetType: 'enrollment_code',
        targetId: data.code,
        newValue: data,
      });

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
