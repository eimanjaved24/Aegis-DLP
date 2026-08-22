// One-off dev tool -- NOT run by the server itself. Generates the Ed25519
// keypair that backs round3's agent-update signing (see lib/updateSigning.js
// and routes/agentBuilds.js). Run once per environment you actually deploy
// to (dev, and again for whatever you demo from); re-running this
// generates a brand new, unrelated keypair, so don't run it more than once
// per environment or every previously-signed build stops verifying.
//
// Usage: node scripts/generate-update-signing-key.js
//
// Prints both halves once. Nothing is written to disk or stored anywhere
// -- copy each half to where it belongs immediately:
//   - PRIVATE key -> this server's .env, as AGENT_UPDATE_SIGNING_PRIVATE_KEY
//     (never commit it)
//   - PUBLIC key -> agent/appsettings.json, baked in at build time, so the
//     agent can verify updates without ever asking this server what to
//     trust

const crypto = require('crypto');

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519', {
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});

console.log('--- PRIVATE KEY (server .env: AGENT_UPDATE_SIGNING_PRIVATE_KEY) ---');
console.log(privateKey);
console.log('--- PUBLIC KEY (bake into agent/appsettings.json) ---');
console.log(publicKey);