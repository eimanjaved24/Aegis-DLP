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

// Crockford-ish alphabet with 0/O/1/I/L removed -- an admin reads this
// aloud or retypes it into an install prompt, so ambiguous characters are
// worth avoiding. Unlike the API token, this is short-lived and single-use,
// so 8 chars of a 32-symbol alphabet (40 bits) is plenty.
const ENROLLMENT_CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';

function generateEnrollmentCode() {
  const bytes = crypto.randomBytes(8);
  let code = '';
  for (const byte of bytes) {
    code += ENROLLMENT_CODE_ALPHABET[byte % ENROLLMENT_CODE_ALPHABET.length];
  }
  return code;
}

module.exports = { generateApiToken, hashApiToken, generateEnrollmentCode };
