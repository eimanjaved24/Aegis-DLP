// test-round3.js
// Run with: node scripts/test-round3.js
// (from manager/server, with the real server already running via `npm run dev`
// in another terminal, against your real Supabase project)
//
// What this does: registers a throwaway test agent (via a real enrollment
// code, same path a real install would use), uploads a small real build,
// and walks through the exact sequence UpdateWorker.cs will follow --
// checking for an update, downloading it, confirming the hash is
// genuinely correct (recomputed here, not just trusted from the
// response), and reporting status back through to "installed". Safe to
// re-run: mints a fresh enrollment code, a fresh random device, and a
// fresh build version each time, so nothing collides with a previous run.
//
// You WILL end up with a few "round3-test-agent" rows in your Endpoints
// list after running this -- fine to delete them from the Manager UI
// afterward, they're inert test rows.
//
// Requires an admin/super_admin JWT (see instructions in chat for how to
// grab one from your browser's DevTools). Pass it as an env var so it
// never ends up pasted into this file:
//   ADMIN_JWT=eyJ... node scripts/test-round3.js

const crypto = require('crypto');

// Same 3-part numeric comparison as the server's own (routes/agents.js) --
// duplicated here rather than imported since this script runs standalone,
// outside the Express app.
function compareVersions(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

const API = process.env.API_URL || 'http://localhost:4000';
const ADMIN_JWT = process.env.ADMIN_JWT;

let passed = 0;
let failed = 0;

function check(label, condition, detail) {
  if (condition) {
    console.log(`  \u2713 ${label}`);
    passed += 1;
  } else {
    console.log(`  \u2717 ${label}${detail ? ` -- ${detail}` : ''}`);
    failed += 1;
  }
}

async function main() {
  if (!ADMIN_JWT) {
    console.error('Set ADMIN_JWT first, e.g.:\n  ADMIN_JWT=eyJ... node scripts/test-round3.js');
    process.exit(1);
  }

  console.log('1. Minting an enrollment code...');
  const codeRes = await fetch(`${API}/api/enrollment-codes`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${ADMIN_JWT}` },
  });
  const codeBody = await codeRes.json();
  check('Enrollment code minted', codeRes.ok && Boolean(codeBody.code), JSON.stringify(codeBody));
  if (!codeBody.code) process.exit(1);

  console.log('2. Registering a throwaway test agent...');
  const deviceGuid = crypto.randomUUID();
  const registerRes = await fetch(`${API}/api/agents/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      hostname: 'round3-test-agent',
      device_guid: deviceGuid,
      enrollment_code: codeBody.code,
    }),
  });
  const registerBody = await registerRes.json();
  check('Test agent registered', registerRes.ok && Boolean(registerBody.token), JSON.stringify(registerBody));
  const agentToken = registerBody.token;
  if (!agentToken) process.exit(1);
  console.log(`     endpoint_id: ${registerBody.endpoint_id}`);

  console.log('3. Uploading a real build (version, target_type=all, a small dummy binary)...');
  // Timestamp-derived patch number so re-running this script never
  // collides with a version uploaded by a previous run (agent_builds.
  // version is unique -- see migration 0016).
  const testVersion = `1.0.${Math.floor(Date.now() / 1000) % 100000}`;
  const dummyBytes = new TextEncoder().encode(`dummy agent build for round3 testing -- ${Date.now()}`);

  const form = new FormData();
  form.append('version', testVersion);
  form.append('target_type', 'all');
  form.append('build', new Blob([dummyBytes]), 'dummy-build.bin');

  const uploadRes = await fetch(`${API}/api/agent-builds`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${ADMIN_JWT}` },
    body: form,
  });
  const uploadBody = await uploadRes.json();
  check(
    'Build uploaded, hashed, and signed',
    uploadRes.ok && Boolean(uploadBody.sha256_hash) && Boolean(uploadBody.signature),
    JSON.stringify(uploadBody)
  );
  const buildId = uploadBody.id;
  if (!buildId) process.exit(1);
  console.log(`     build_id: ${buildId}, targeted_endpoint_count: ${uploadBody.targeted_endpoint_count}`);

  console.log('4. Checking for an update as the test agent (current_version=0.0.0)...');
  const checkRes1 = await fetch(`${API}/api/agents/update-check?current_version=0.0.0`, {
    headers: { Authorization: `Bearer ${agentToken}` },
  });
  const checkBody1 = await checkRes1.json();
  // Deliberately does NOT assert checkBody1.build_id === buildId -- if an
  // earlier test (manual or scripted) left a higher-versioned build also
  // targeting 'all' sitting in this same project, THAT build is correctly
  // the one returned, not necessarily this run's own upload. Asserting
  // "some real update is available, at least as new as what I just
  // uploaded" is the actual invariant that should always hold; asserting
  // "it's exactly mine" only holds in a pristine environment.
  const foundVersionIsAtLeastOurs =
    checkBody1.version && compareVersions(checkBody1.version, testVersion) >= 0;
  check(
    'Update-check finds a real update, at least as new as what was just uploaded',
    checkBody1.update_available === true && foundVersionIsAtLeastOurs,
    JSON.stringify(checkBody1)
  );

  console.log('5. Downloading via the signed URL and verifying the bytes + hash are internally consistent...');
  if (checkBody1.download_url && checkBody1.sha256_hash) {
    const downloadRes = await fetch(checkBody1.download_url);
    const downloadedBytes = new Uint8Array(await downloadRes.arrayBuffer());
    const realHash = crypto.createHash('sha256').update(Buffer.from(downloadedBytes)).digest('hex');
    // Verifies the returned hash matches the returned file's actual bytes
    // -- true regardless of whether the returned build happens to be this
    // run's own upload or a pre-existing higher-versioned one. This is
    // the check that actually matters: "does the server's claimed hash
    // match what you actually get if you download it," which is exactly
    // what UpdateWorker.cs relies on before trusting a signature check.
    check(
      "Downloaded file's real hash matches the server's claimed sha256_hash",
      realHash === checkBody1.sha256_hash,
      `expected ${checkBody1.sha256_hash}, got ${realHash}`
    );

    if (checkBody1.build_id === buildId) {
      const matches =
        downloadedBytes.length === dummyBytes.length && downloadedBytes.every((b, i) => b === dummyBytes[i]);
      check('Downloaded bytes match exactly what this run uploaded (it was the highest version)', matches);
    } else {
      console.log(
        `     (skipping exact-bytes check -- the returned build (v${checkBody1.version}) isn't this run's own ` +
          `upload (v${testVersion}), it's a higher-versioned build already in this project -- expected and fine)`
      );
    }
  } else {
    check("Downloaded file's real hash matches the server's claimed sha256_hash", false, 'no download_url/sha256_hash in response');
  }

  console.log(`6. Re-checking with current_version=${checkBody1.version || testVersion} (whatever was just returned as newest -- should now report none)...`);
  const checkRes2 = await fetch(`${API}/api/agents/update-check?current_version=${checkBody1.version || testVersion}`, {
    headers: { Authorization: `Bearer ${agentToken}` },
  });
  const checkBody2 = await checkRes2.json();
  check(
    'Update-check correctly reports none once caught up to the actual newest version',
    checkBody2.update_available === false,
    JSON.stringify(checkBody2)
  );

  console.log('7. Reporting status through the same sequence UpdateWorker.cs follows...');
  for (const status of ['downloading', 'verifying', 'installed']) {
    const statusRes = await fetch(`${API}/api/agents/updates/${buildId}/status`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${agentToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    const statusBody = await statusRes.json();
    check(`Status reported: ${status}`, statusRes.ok && statusBody.status === status, JSON.stringify(statusBody));
  }

  console.log('8. Confirming the rollout-status view reflects it...');
  const rolloutRes = await fetch(`${API}/api/agent-builds/${buildId}/rollout-status`, {
    headers: { Authorization: `Bearer ${ADMIN_JWT}` },
  });
  const rolloutBody = await rolloutRes.json();
  check(
    'Rollout status shows at least 1 installed',
    rolloutRes.ok && rolloutBody.counts && rolloutBody.counts.installed >= 1,
    JSON.stringify(rolloutBody)
  );

  console.log(`\n${passed} passed, ${failed} failed.`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('Script crashed:', err);
  process.exit(1);
});