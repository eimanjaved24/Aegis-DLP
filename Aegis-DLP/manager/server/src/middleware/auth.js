const jwt = require('jsonwebtoken');
const { supabase } = require('../lib/supabaseClient');

// Roles that must have completed an MFA (TOTP) challenge this session --
// i.e. their access token's `aal` claim must be "aal2" -- before they can
// use any part of the console, read or write. Mirrors
// session_meets_role_requirements() in migration 0005, which enforces the
// same rule at the RLS layer for the frontend's direct Supabase reads.
const MFA_REQUIRED_ROLES = new Set(['admin', 'super_admin']);

// Verifies the Supabase Auth JWT sent as "Authorization: Bearer <token>"
// and attaches { id, email, aal } to req.user. Does not check role --
// that's requireRole's job, since not every route needs the same one.
//
// Verification is delegated to Supabase's own Auth server via
// supabase.auth.getUser() rather than checked locally against a shared
// secret: Supabase projects can sign tokens with either a legacy HS256
// shared secret or newer asymmetric keys (ES256/RS256), and hardcoding one
// algorithm breaks the other. getUser() works for both, at the cost of a
// network round-trip per request -- fine for this console's traffic
// volume. Once genuine, the token's own payload is trustworthy, so `aal`
// is read via jwt.decode() (parses the payload, doesn't re-verify).
async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match) {
    return res.status(401).json({ error: 'missing bearer token' });
  }
  const token = match[1].trim();

  const { data, error } = await supabase.auth.getUser(token);
  if (error || !data.user) {
    return res.status(401).json({ error: `invalid session: ${error?.message || 'unknown user'}` });
  }

  const payload = jwt.decode(token) || {};
  req.user = { id: data.user.id, email: data.user.email, aal: payload.aal };
  return next();
}

// Looks up the caller's role from `profiles` and enforces both the role
// allowlist and the MFA mandate. Pass `null` for allowedRoles to mean "any
// authenticated user with a profile" (no specific role required).
function requireRole(allowedRoles) {
  return async (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'missing bearer token' });
    }

    const { data: profile, error } = await supabase
      .from('profiles')
      .select('role')
      .eq('id', req.user.id)
      .maybeSingle();

    if (error) {
      console.error('[auth] profile lookup failed:', error.message);
      return res.status(500).json({ error: 'internal error' });
    }
    if (!profile) {
      return res.status(403).json({ error: 'no profile found for this account' });
    }

    if (allowedRoles && !allowedRoles.includes(profile.role)) {
      return res.status(403).json({
        error: `insufficient permissions -- requires role: ${allowedRoles.join(' or ')}`,
      });
    }

    if (MFA_REQUIRED_ROLES.has(profile.role) && req.user.aal !== 'aal2') {
      return res
        .status(403)
        .json({ error: 'MFA verification required for this role -- complete a TOTP challenge' });
    }

    req.user.role = profile.role;
    return next();
  };
}

module.exports = { requireAuth, requireRole };
