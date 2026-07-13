const crypto = require('crypto');

// Opaque bearer token: "edlp_" prefix (for easy identification in logs /
// secret scanners) + 32 bytes of CSPRNG entropy as hex.
function generateApiToken() {
  return `edlp_${crypto.randomBytes(32).toString('hex')}`;
}

// One-way hash stored in Supabase. SHA-256 is appropriate here (not
// bcrypt/scrypt) because the input is already a high-entropy random token,
// not a low-entropy user password -- there's nothing to slow-hash against.
function hashApiToken(token) {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

module.exports = { generateApiToken, hashApiToken };
