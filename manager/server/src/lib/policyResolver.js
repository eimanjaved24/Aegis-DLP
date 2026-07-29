const crypto = require('crypto');

// Precedence when an endpoint matches multiple policies of the same type:
// device-targeted beats group-targeted beats all-targeted. See migration
// 0006 for the full rationale.
const SPECIFICITY = { device: 3, group: 2, all: 1 };

function policyMatchesEndpoint(policy, endpoint) {
  if (policy.target_type === 'all') return true;
  if (policy.target_type === 'device') return policy.target_id === endpoint.id;
  if (policy.target_type === 'group') {
    return endpoint.group_id != null && policy.target_id === endpoint.group_id;
  }
  return false;
}

// Resolves the full policy list down to one effective (winning) policy per
// type for a given endpoint. Ties (same specificity, e.g. two 'all'
// policies of the same type) break on most-recently-updated, then on id
// for total determinism if updated_at is also equal.
function resolveEffectivePolicies(allPolicies, endpoint) {
  const matched = allPolicies.filter((p) => policyMatchesEndpoint(p, endpoint));
  const byType = new Map();

  for (const policy of matched) {
    const current = byType.get(policy.type);
    if (!current) {
      byType.set(policy.type, policy);
      continue;
    }
    const rank = SPECIFICITY[policy.target_type];
    const currentRank = SPECIFICITY[current.target_type];
    if (
      rank > currentRank ||
      (rank === currentRank && policy.updated_at > current.updated_at) ||
      (rank === currentRank && policy.updated_at === current.updated_at && policy.id > current.id)
    ) {
      byType.set(policy.type, policy);
    }
  }

  return [...byType.values()];
}

// Stable hash over the effective (winning) policy set -- what the agent
// echoes back on ack, and what sync-status compares against to tell
// "synced" from "pending". Order-independent (sorted by type) so the same
// effective set always hashes the same regardless of query order.
function computeResolvedHash(winners) {
  const normalized = winners
    .map((p) => ({ id: p.id, type: p.type, enabled: p.enabled, updated_at: p.updated_at }))
    .sort((a, b) => a.type.localeCompare(b.type));
  return crypto.createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

module.exports = { policyMatchesEndpoint, resolveEffectivePolicies, computeResolvedHash };
