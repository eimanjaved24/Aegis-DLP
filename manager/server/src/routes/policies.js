const express = require('express');
const { supabase } = require('../lib/supabaseClient');
const { requireAuth, requireRole } = require('../middleware/auth');
const { resolveEffectivePolicies, computeResolvedHash } = require('../lib/policyResolver');

const router = express.Router();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VALID_TYPES = new Set(['block_usb_storage', 'block_sensitive_clipboard', 'warn_on_phishing']);
const VALID_TARGET_TYPES = new Set(['all', 'device', 'group']);

router.use(requireAuth);

// Validates the {name, type, enabled, target_type, target_id} shape shared
// by create and update, including that target_id actually references an
// existing endpoint/group (there's no DB-level FK for it -- see migration
// 0006, target_id is polymorphic). Returns an error string, or null if
// valid; `partial` allows PATCH to omit fields it isn't changing.
async function validatePolicyInput(body, { partial } = { partial: false }) {
  const { name, type, enabled, target_type: targetType, target_id: targetId } = body || {};

  if (!partial || name !== undefined) {
    if (!name || typeof name !== 'string' || !name.trim()) {
      return 'name is required';
    }
  }
  if (!partial || type !== undefined) {
    if (!type || !VALID_TYPES.has(type)) {
      return `type must be one of: ${[...VALID_TYPES].join(', ')}`;
    }
  }
  if (!partial || enabled !== undefined) {
    if (typeof enabled !== 'boolean') {
      return 'enabled must be a boolean';
    }
  }
  if (!partial || targetType !== undefined || targetId !== undefined) {
    if (!targetType || !VALID_TARGET_TYPES.has(targetType)) {
      return `target_type must be one of: ${[...VALID_TARGET_TYPES].join(', ')}`;
    }
    if (targetType === 'all') {
      if (targetId !== null && targetId !== undefined) {
        return 'target_id must be null when target_type is "all"';
      }
    } else {
      if (!targetId || !UUID_RE.test(targetId)) {
        return 'target_id must be a valid id when target_type is "device" or "group"';
      }
      const table = targetType === 'device' ? 'endpoints' : 'endpoint_groups';
      const { data, error } = await supabase.from(table).select('id').eq('id', targetId).maybeSingle();
      if (error) {
        console.error('[policies] target validation lookup failed:', error.message);
        return 'internal error validating target_id';
      }
      if (!data) {
        return `target_id does not reference an existing ${targetType === 'device' ? 'endpoint' : 'group'}`;
      }
    }
  }

  return null;
}

// GET /api/policies
// Any authenticated role can read. The frontend normally reads Supabase
// directly (with realtime) for the live list, same as endpoints/groups --
// this route exists for parity/debugging, matching GET /api/endpoints.
router.get('/policies', requireRole(null), async (req, res) => {
  const { data, error } = await supabase.from('policies').select('*').order('name', { ascending: true });

  if (error) {
    console.error('[policies] list failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }

  return res.json(data);
});

// POST /api/policies
router.post('/policies', requireRole(['admin', 'super_admin']), async (req, res) => {
  const validationError = await validatePolicyInput(req.body);
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }

  const { name, type, enabled, target_type: targetType, target_id: targetId } = req.body;

  const { data, error } = await supabase
    .from('policies')
    .insert({
      name: name.trim(),
      type,
      enabled,
      target_type: targetType,
      target_id: targetType === 'all' ? null : targetId,
      created_by: req.user.id,
    })
    .select()
    .single();

  if (error) {
    console.error('[policies] create failed:', error.message);
    return res.status(500).json({ error: 'failed to create policy' });
  }

  return res.status(201).json(data);
});

// PATCH /api/policies/:id
router.patch('/policies/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid policy id' });
  }

  const validationError = await validatePolicyInput(req.body, { partial: true });
  if (validationError) {
    return res.status(400).json({ error: validationError });
  }

  const { name, type, enabled, target_type: targetType, target_id: targetId } = req.body || {};
  const update = { updated_at: new Date().toISOString() };
  if (name !== undefined) update.name = name.trim();
  if (type !== undefined) update.type = type;
  if (enabled !== undefined) update.enabled = enabled;
  if (targetType !== undefined) {
    update.target_type = targetType;
    update.target_id = targetType === 'all' ? null : targetId;
  }

  const { data, error } = await supabase.from('policies').update(update).eq('id', id).select().maybeSingle();

  if (error) {
    console.error('[policies] update failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'policy not found' });
  }

  return res.json(data);
});

// DELETE /api/policies/:id
// Acknowledgment rows for this policy are removed too (ON DELETE CASCADE).
router.delete('/policies/:id', requireRole(['admin', 'super_admin']), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid policy id' });
  }

  const { data, error } = await supabase.from('policies').delete().eq('id', id).select('id').maybeSingle();

  if (error) {
    console.error('[policies] delete failed:', error.message);
    return res.status(500).json({ error: 'internal error' });
  }
  if (!data) {
    return res.status(404).json({ error: 'policy not found' });
  }

  return res.status(204).end();
});

function targetSetForPolicy(policy, allEndpoints) {
  if (policy.target_type === 'all') return allEndpoints;
  if (policy.target_type === 'device') return allEndpoints.filter((e) => e.id === policy.target_id);
  if (policy.target_type === 'group') return allEndpoints.filter((e) => e.group_id === policy.target_id);
  return [];
}

// GET /api/policies/:id/sync-status
// Per-endpoint status among this policy's own target set:
//   - "overridden": a more specific policy of the same type wins at this
//     endpoint, so this policy isn't the one actually in effect there.
//   - "synced" / "pending" / "never_synced": this policy IS the effective
//     one there, compared against whether/when the endpoint last acked
//     with the current resolved hash. See policyResolver.js and migration
//     0006 for why "most specific wins" and the hash comparison work this
//     way.
router.get('/policies/:id/sync-status', requireRole(null), async (req, res) => {
  const { id } = req.params;
  if (!UUID_RE.test(id)) {
    return res.status(400).json({ error: 'invalid policy id' });
  }

  const [{ data: policy, error: policyError }, { data: allPolicies, error: allPoliciesError }, { data: allEndpoints, error: endpointsError }] =
    await Promise.all([
      supabase.from('policies').select('*').eq('id', id).maybeSingle(),
      supabase.from('policies').select('*'),
      supabase.from('endpoints').select('id, hostname, display_name, group_id'),
    ]);

  if (policyError || allPoliciesError || endpointsError) {
    console.error(
      '[policies] sync-status lookup failed:',
      policyError?.message || allPoliciesError?.message || endpointsError?.message
    );
    return res.status(500).json({ error: 'internal error' });
  }
  if (!policy) {
    return res.status(404).json({ error: 'policy not found' });
  }

  const targets = targetSetForPolicy(policy, allEndpoints || []);
  const targetIds = targets.map((e) => e.id);

  const { data: acks, error: ackError } = await supabase
    .from('policy_acknowledgments')
    .select('endpoint_id, policy_id, applied_hash, acknowledged_at')
    .eq('policy_id', id)
    .in('endpoint_id', targetIds.length > 0 ? targetIds : ['00000000-0000-0000-0000-000000000000']);

  if (ackError) {
    console.error('[policies] sync-status ack lookup failed:', ackError.message);
    return res.status(500).json({ error: 'internal error' });
  }

  const ackByEndpoint = new Map((acks || []).map((a) => [a.endpoint_id, a]));
  const summary = { synced: 0, pending: 0, never_synced: 0, overridden: 0, total: targets.length };

  const endpointStatuses = targets.map((endpoint) => {
    const winners = resolveEffectivePolicies(allPolicies || [], endpoint);
    const winner = winners.find((w) => w.type === policy.type);
    let status;
    if (!winner || winner.id !== policy.id) {
      status = 'overridden';
    } else {
      const resolvedHash = computeResolvedHash(winners);
      const ack = ackByEndpoint.get(endpoint.id);
      if (!ack) status = 'never_synced';
      else if (ack.applied_hash === resolvedHash) status = 'synced';
      else status = 'pending';
    }
    summary[status] += 1;
    return {
      endpoint_id: endpoint.id,
      hostname: endpoint.display_name || endpoint.hostname,
      status,
      acknowledged_at: ackByEndpoint.get(endpoint.id)?.acknowledged_at || null,
    };
  });

  return res.json({ policy_id: id, summary, endpoints: endpointStatuses });
});

// GET /api/endpoints/sync-status
// Overall per-endpoint status, for the Endpoints page column: "no_policies"
// (nothing currently targets it -- distinct from pending/never_synced,
// since nothing is actually owed), "synced" (every currently-effective
// policy has been acked with the current resolved hash), "pending" (some
// acks exist but are stale, or only partially cover the effective set), or
// "never_synced" (policies apply but none have ever been acked).
router.get('/endpoints/sync-status', requireRole(null), async (req, res) => {
  const [{ data: allEndpoints, error: endpointsError }, { data: allPolicies, error: policiesError }, { data: allAcks, error: acksError }] =
    await Promise.all([
      supabase.from('endpoints').select('id, group_id'),
      supabase.from('policies').select('*'),
      supabase.from('policy_acknowledgments').select('endpoint_id, policy_id, applied_hash'),
    ]);

  if (endpointsError || policiesError || acksError) {
    console.error(
      '[endpoints] sync-status lookup failed:',
      endpointsError?.message || policiesError?.message || acksError?.message
    );
    return res.status(500).json({ error: 'internal error' });
  }

  const ackByKey = new Map((allAcks || []).map((a) => [`${a.endpoint_id}:${a.policy_id}`, a]));

  const statuses = (allEndpoints || []).map((endpoint) => {
    const winners = resolveEffectivePolicies(allPolicies || [], endpoint);
    if (winners.length === 0) {
      return { endpoint_id: endpoint.id, status: 'no_policies' };
    }
    const resolvedHash = computeResolvedHash(winners);
    const ackEntries = winners.map((w) => ackByKey.get(`${endpoint.id}:${w.id}`));
    const allSynced = ackEntries.every((a) => a && a.applied_hash === resolvedHash);
    const anyAcked = ackEntries.some((a) => a !== undefined);

    let status;
    if (allSynced) status = 'synced';
    else if (anyAcked) status = 'pending';
    else status = 'never_synced';

    return { endpoint_id: endpoint.id, status };
  });

  return res.json(statuses);
});

module.exports = router;