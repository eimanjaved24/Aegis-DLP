const express = require('express');
const crypto = require('crypto');
const multer = require('multer');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { signBuildHash } = require('../lib/updateSigning');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_TARGET_TYPES = new Set(['all', 'device', 'group']);
// Keep versioning simple and comparable as plain strings/ordering isn't
// even needed server-side -- update-check just looks for "not equal to the
// agent's current version" within its target scope. MAJOR.MINOR.PATCH
// only (no pre-release/build-metadata suffixes) so there's no ambiguity
// about what "newer" means without pulling in a semver comparison library.
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const STORAGE_BUCKET = 'agent-builds';
// Generous headroom over a real agent installer -- this is a backstop
// against a wrong/huge upload, not a real constraint on build size.
const MAX_BUILD_SIZE_BYTES = 200 * 1024 * 1024;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BUILD_SIZE_BYTES },
});

router.use(requireAuth);

// Same target_type/target_id shape and lookup tables as
// policies.js's validatePolicyInput, reimplemented rather than imported --
// agent_builds doesn't share every field policies validates (no
// extensions/excluded_group_id), so a shared helper would need to grow
// options just for this one caller.
async function validateTarget(targetType, targetId) {
  if (!targetType || !VALID_TARGET_TYPES.has(targetType)) {
    return `target_type must be one of: ${[...VALID_TARGET_TYPES].join(', ')}`;
  }
  if (targetType === 'all') {
    if (targetId) {
      return 'target_id must be empty when target_type is "all"';
    }
    return null;
  }
  if (!targetId || !UUID_RE.test(targetId)) {
    return 'target_id must be a valid id when target_type is "device" or "group"';
  }
  const table = targetType === 'device' ? 'endpoints' : 'endpoint_groups';
  const { data, error } = await supabase.from(table).select('id').eq('id', targetId).maybeSingle();
  if (error) {
    console.error('[agent-builds] target validation lookup failed:', error.message);
    return 'internal error validating target_id';
  }
  if (!data) {
    return `target_id does not reference an existing ${targetType === 'device' ? 'endpoint' : 'group'}`;
  }
  return null;
}

// Resolves which endpoints a build's target_type/target_id actually
// covers, so POST can seed one 'pending' agent_update_status row per
// targeted endpoint up front. This is what lets the rollout-progress
// endpoint below just count existing rows by status instead of
// re-resolving targeting (and re-joining against endpoints/groups) on
// every read.
async function resolveTargetedEndpointIds(targetType, targetId) {
  if (targetType === 'all') {
    const { data, error } = await supabase.from('endpoints').select('id');
    if (error) throw error;
    return (data || []).map((e) => e.id);
  }
  if (targetType === 'device') {
    return [targetId];
  }
  const { data, error } = await supabase.from('endpoints').select('id').eq('group_id', targetId);
  if (error) throw error;
  return (data || []).map((e) => e.id);
}

// GET /api/agent-builds
// Any authenticated role can read (same as GET /api/policies) -- this is
// the Builds page list. Newest-first per agent_builds_created_at_idx.
router.get('/agent-builds', requireRole(null), async (req, res) => {
  const { data, error } = await supabase
    .from('agent_builds')
    .select('id, version, target_type, target_id, release_notes, created_at, uploaded_by')
    .order('created_at', { ascending: false });

  if (error) {
    console.error('[agent-builds] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// GET /api/agent-builds/:id/rollout-status
// Aggregated status counts for one build's targeted endpoints, e.g.
// { pending: 3, installed: 12, failed: 1 }. agent_update_status is
// realtime-published (migration 0015), so the frontend can layer a live
// subscription on top of this initial fetch the same way it already does
// for alerts, rather than polling this endpoint.
router.get('/agent-builds/:id/rollout-status', requireRole(null), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid build id' });
  }

  const { data: build, error: buildError } = await supabase.from('agent_builds').select('id').eq('id', id).maybeSingle();
  if (buildError) {
    console.error('[agent-builds] rollout-status build lookup failed:', buildError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!build) {
    return res.status(404).json({ error: 'build not found' });
  }

  const { data, error } = await supabase.from('agent_update_status').select('status').eq('build_id', id);
  if (error) {
    console.error('[agent-builds] rollout-status fetch failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const counts = { pending: 0, downloading: 0, verifying: 0, installed: 0, failed: 0, rolled_back: 0 };
  for (const row of data) {
    counts[row.status] = (counts[row.status] || 0) + 1;
  }

  return res.json({ build_id: id, total: data.length, counts });
});

// POST /api/agent-builds
// multipart/form-data: fields { version, release_notes?, target_type,
// target_id? } + file field "build". Hashes and Ed25519-signs the
// uploaded binary server-side (see lib/updateSigning.js) before it's
// stored anywhere -- the private key never leaves this process. The
// stored hash + signature are exactly what GET /api/agents/update-check
// hands back for the agent to verify against its own baked-in public key.
// Admin+ only.
router.post('/agent-builds', requireRole(['admin', 'super_admin']), upload.single('build'), async (req, res) => {
  const { version, release_notes: releaseNotes, target_type: targetType, target_id: targetId } = req.body || {};

  if (!version || typeof version !== 'string' || !VERSION_RE.test(version.trim())) {
    return res.status(400).json({ error: 'version is required and must look like MAJOR.MINOR.PATCH (e.g. 1.2.0)' });
  }
  if (!req.file) {
    return res.status(400).json({ error: 'build file is required (multipart field "build")' });
  }
  if (!req.file.buffer || req.file.buffer.length === 0) {
    return res.status(400).json({ error: 'the uploaded build file is empty (0 bytes) -- choose a file that actually has content' });
  }

  const trimmedTargetId = targetType === 'all' ? null : targetId || null;
  const targetValidationError = await validateTarget(targetType, trimmedTargetId);
  if (targetValidationError) {
    return res.status(400).json({ error: targetValidationError });
  }

  const trimmedVersion = version.trim();
  const { data: existing, error: existingError } = await supabase
    .from('agent_builds')
    .select('id')
    .eq('version', trimmedVersion)
    .maybeSingle();
  if (existingError) {
    console.error('[agent-builds] version lookup failed:', existingError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (existing) {
    return res.status(409).json({ error: `version ${trimmedVersion} has already been uploaded` });
  }

  const sha256Hash = crypto.createHash('sha256').update(req.file.buffer).digest('hex');

  let signature;
  try {
    signature = signBuildHash(sha256Hash);
  } catch (err) {
    console.error('[agent-builds] signing failed:', err.message);
    return res.status(500).json({ error: "failed to sign build -- check the server's update-signing key configuration" });
  }

  // Strip anything but a conservative filename charset before it becomes
  // part of a storage path -- req.file.originalname is client-supplied.
  const safeFilename = (req.file.originalname || 'agent-build').replace(/[^a-zA-Z0-9._-]/g, '_');
  const storagePath = `${trimmedVersion}/${safeFilename}`;

  const { error: uploadError } = await supabase.storage.from(STORAGE_BUCKET).upload(storagePath, req.file.buffer, {
    contentType: req.file.mimetype || 'application/octet-stream',
    upsert: false,
  });
  if (uploadError) {
    console.error('[agent-builds] storage upload failed:', uploadError.message);
    return res.status(500).json({ error: 'failed to store build binary' });
  }

  const { data: build, error: insertError } = await supabase
    .from('agent_builds')
    .insert({
      version: trimmedVersion,
      storage_bucket: STORAGE_BUCKET,
      storage_path: storagePath,
      sha256_hash: sha256Hash,
      signature,
      target_type: targetType,
      target_id: trimmedTargetId,
      release_notes: releaseNotes || null,
      uploaded_by: req.user.id,
    })
    .select()
    .single();

  if (insertError) {
    console.error('[agent-builds] insert failed:', insertError.message);
    // Best-effort cleanup: the binary already landed in storage but the DB
    // row failed, so remove it -- otherwise a retry with the same version
    // collides with an orphaned object. Not the response's concern if this
    // itself fails; it's logged, not retried, since the insert failure is
    // what the caller needs to hear about.
    await supabase.storage.from(STORAGE_BUCKET).remove([storagePath]);
    return res.status(500).json({ error: 'failed to save build record' });
  }

  let endpointIds = [];
  try {
    endpointIds = await resolveTargetedEndpointIds(targetType, trimmedTargetId);
  } catch (err) {
    console.error('[agent-builds] failed to resolve targeted endpoints:', err.message);
    // The build row and binary are already saved -- don't fail the whole
    // request over seeding status rows. GET /api/agents/update-check
    // resolves targeting live (it doesn't depend on agent_update_status
    // existing yet), so the update still ships; only the rollout-progress
    // view is affected until this is retried.
  }

  if (endpointIds.length > 0) {
    const statusRows = endpointIds.map((endpointId) => ({
      build_id: build.id,
      endpoint_id: endpointId,
      status: 'pending',
    }));
    const { error: statusError } = await supabase.from('agent_update_status').insert(statusRows);
    if (statusError) {
      console.error('[agent-builds] failed to seed agent_update_status rows:', statusError.message);
    }
  }

  return res.status(201).json({ ...build, targeted_endpoint_count: endpointIds.length });
});

// PATCH /api/agent-builds/:id
// Admin+ only. Widens (or otherwise changes) a build's target scope
// after upload -- e.g. "this was a canary/pilot-group build, now roll it
// out to everyone." Deliberately NOT a full approval/scheduling system:
// there's no "staged, not yet live" state a build sits in before this --
// a build starts rolling out to its initial target the moment it's
// uploaded (see POST above), same as CrowdStrike/SentinelOne/Defender's
// ring-assignment model (a group is on a channel, or it isn't -- there's
// no separate per-release approval click). This route is the one thing
// that model needs and didn't have yet: a way to widen the ring without
// re-uploading the exact same binary under a new version number.
router.patch('/agent-builds/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid build id' });
  }

  const { data: existing, error: fetchError } = await supabase.from('agent_builds').select('*').eq('id', id).maybeSingle();
  if (fetchError) {
    console.error('[agent-builds] fetch-before-update failed:', fetchError.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!existing) {
    return res.status(404).json({ error: 'build not found' });
  }

  const { target_type: targetType, target_id: targetId, release_notes: releaseNotes } = req.body || {};
  const update = {};

  if (targetType !== undefined) {
    const trimmedTargetId = targetType === 'all' ? null : targetId || null;
    const targetValidationError = await validateTarget(targetType, trimmedTargetId);
    if (targetValidationError) {
      return res.status(400).json({ error: targetValidationError });
    }
    update.target_type = targetType;
    update.target_id = trimmedTargetId;
  }
  if (releaseNotes !== undefined) {
    update.release_notes = releaseNotes || null;
  }

  if (Object.keys(update).length === 0) {
    return res.status(400).json({ error: 'nothing to update' });
  }

  const { data: build, error: updateError } = await supabase.from('agent_builds').update(update).eq('id', id).select().single();
  if (updateError) {
    console.error('[agent-builds] update failed:', updateError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  // If the target changed, seed 'pending' rows for any newly-included
  // endpoints -- but only ones that don't already have a status row for
  // this build. Endpoints already mid-flight (or done) keep their real
  // status; widening a rollout must never quietly reset an endpoint that
  // already installed back to 'pending'.
  let newlySeededCount = 0;
  if (update.target_type !== undefined) {
    try {
      const endpointIds = await resolveTargetedEndpointIds(build.target_type, build.target_id);
      const { data: existingStatusRows, error: statusFetchError } = await supabase
        .from('agent_update_status')
        .select('endpoint_id')
        .eq('build_id', id);
      if (statusFetchError) throw statusFetchError;

      const alreadyTracked = new Set((existingStatusRows || []).map((row) => row.endpoint_id));
      const toInsert = endpointIds
        .filter((endpointId) => !alreadyTracked.has(endpointId))
        .map((endpointId) => ({ build_id: id, endpoint_id: endpointId, status: 'pending' }));

      if (toInsert.length > 0) {
        const { error: insertError } = await supabase.from('agent_update_status').insert(toInsert);
        if (insertError) throw insertError;
        newlySeededCount = toInsert.length;
      }
    } catch (err) {
      console.error('[agent-builds] failed to seed status rows after target widen:', err.message);
      // Same reasoning as POST above: the target change itself already
      // succeeded and shouldn't be rolled back over a seeding failure --
      // GET /api/agents/update-check resolves targeting live regardless,
      // so newly-included endpoints will still get the update on their
      // next poll even if this seeding step failed.
    }
  }

  return res.json({ ...build, newly_seeded_endpoints: newlySeededCount });
});

module.exports = router;