const crypto = require('crypto');

// The Ed25519 private key that signs every agent build at upload time
// (see routes/agentBuilds.js). PEM-encoded (PKCS8), kept out of the
// codebase in an env var the same way every other secret here is
// (SUPABASE_SERVICE_ROLE_KEY etc. -- see supabaseClient.js). Generate a
// keypair with `node scripts/generate-update-signing-key.js` (prints both
// halves once, never stores either): the private half goes here,
// server-side only; the public half is baked into the agent's own config
// (agent/appsettings.json) at build time, NOT fetched from this server at
// runtime -- an agent that asked this server "what key should I trust"
// would have no real trust boundary at all, since a compromised server
// could just hand back its own attacker-controlled key.
const PRIVATE_KEY_PEM = process.env.AGENT_UPDATE_SIGNING_PRIVATE_KEY;

if (!PRIVATE_KEY_PEM) {
  throw new Error(
    'AGENT_UPDATE_SIGNING_PRIVATE_KEY must be set (see .env.example) -- the Ed25519 private key that signs agent ' +
      'builds. Generate one with scripts/generate-update-signing-key.js.'
  );
}

let privateKey;
try {
  privateKey = crypto.createPrivateKey(PRIVATE_KEY_PEM);
} catch (err) {
  throw new Error(`AGENT_UPDATE_SIGNING_PRIVATE_KEY is set but isn't a valid PEM key: ${err.message}`);
}
if (privateKey.asymmetricKeyType !== 'ed25519') {
  throw new Error(
    `AGENT_UPDATE_SIGNING_PRIVATE_KEY must be an Ed25519 key, got "${privateKey.asymmetricKeyType}" -- ` +
      're-generate with scripts/generate-update-signing-key.js.'
  );
}

// Signs a build's sha256 hash (hex string, as stored in
// agent_builds.sha256_hash) and returns the signature as base64 -- the
// two values GET /api/agents/update-check hands back for the agent to
// verify against its baked-in public key. Ed25519 signs the message
// directly (crypto.sign takes `null` for the digest algorithm -- Ed25519
// doesn't use a separate one); we sign the hash's raw bytes, not its hex
// *string*, so the agent must decode the hex hash to bytes before
// verifying -- same decode this does.
function signBuildHash(sha256HashHex) {
  const message = Buffer.from(sha256HashHex, 'hex');
  return crypto.sign(null, message, privateKey).toString('base64');
}

module.exports = { signBuildHash };