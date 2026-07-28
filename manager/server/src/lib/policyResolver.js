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

// True when `policy` excludes `endpoint` via excluded_group_id (migration
// 0008 -- "block everyone except IT"). An endpoint with no group can never
// be excluded (there's nothing for excluded_group_id to match).
function isExcludedForEndpoint(policy, endpoint) {
  if (!policy.excluded_group_id) return false;
  return endpoint.group_id != null && policy.excluded_group_id === endpoint.group_id;
}

// Picks the most-recently-updated candidate, breaking a further tie on id
// (highest wins) for total determinism -- same tie-break rule used at
// every specificity tier, factored out since resolveWinnerForType applies
// it independently per tier.
function pickTieBreakWinner(candidates) {
  return candidates.reduce((best, candidate) => {
    if (!best) return candidate;
    if (candidate.updated_at > best.updated_at) return candidate;
    if (candidate.updated_at === best.updated_at && candidate.id > best.id) return candidate;
    return best;
  }, null);
}

// Resolves one type's worth of candidate policies (all already known to
// match this endpoint) down to a single winner, or null if none applies.
//
// Exclusion is folded INTO winner selection, not applied afterward to
// whichever policy the tie-break already picked: candidates are grouped by
// specificity tier (device > group > all, same ranks as SPECIFICITY), and
// at each tier -- starting from the most specific -- any candidate that
// excludes this endpoint's group is filtered out *before* the
// most-recently-updated tie-break runs among what's left. Only once
// filtering removes every candidate at a tier does resolution fall through
// to the next, less specific tier and repeat. If every candidate at every
// tier excludes this endpoint, the type correctly resolves to no winner at
// all (a legitimate outcome, not an error) rather than to whichever policy
// happened to win a tie-break irrespective of exclusion -- that was the
// bug this replaced (see CHANGELOG-worthy note in the README's "Policy
// exceptions" section): previously, exclusion was checked only against the
// tie-break winner, so a same-specificity, non-excluding sibling policy
// could lose out to an excluding one purely because the excluding one
// happened to be updated more recently.
function resolveWinnerForType(candidates, endpoint) {
  const byRank = new Map();
  for (const candidate of candidates) {
    const rank = SPECIFICITY[candidate.target_type];
    if (!byRank.has(rank)) byRank.set(rank, []);
    byRank.get(rank).push(candidate);
  }

  const ranksDescending = [...byRank.keys()].sort((a, b) => b - a);
  for (const rank of ranksDescending) {
    const nonExcluded = byRank.get(rank).filter((c) => !isExcludedForEndpoint(c, endpoint));
    if (nonExcluded.length > 0) {
      return pickTieBreakWinner(nonExcluded);
    }
    // Every candidate at this tier excludes the endpoint -- fall through
    // to the next, less specific tier instead of returning null here.
  }

  return null;
}

// Resolves the full policy list down to one effective (winning) policy per
// type for a given endpoint -- see resolveWinnerForType for how
// specificity, tie-breaking, and exclusion interact within one type.
function resolveEffectivePolicies(allPolicies, endpoint) {
  const matched = allPolicies.filter((p) => policyMatchesEndpoint(p, endpoint));

  const byType = new Map();
  for (const policy of matched) {
    if (!byType.has(policy.type)) byType.set(policy.type, []);
    byType.get(policy.type).push(policy);
  }

  const winners = [];
  for (const candidates of byType.values()) {
    const winner = resolveWinnerForType(candidates, endpoint);
    if (winner) winners.push(winner);
  }
  return winners;
}

// Stable hash over the effective (winning) policy set -- what the agent
// echoes back on ack, and what sync-status compares against to tell
// "synced" from "pending". Order-independent (sorted by type) so the same
// effective set always hashes the same regardless of query order. No
// exclusion-specific logic needed here: `winners` already reflects the
// corrected (exclusion-aware, per-tier) resolution by the time it gets
// here, same as it reflected the old (buggy) resolution before -- this
// function has always just hashed whatever winners it's handed.
function computeResolvedHash(winners) {
  const normalized = winners
    .map((p) => ({ id: p.id, type: p.type, enabled: p.enabled, updated_at: p.updated_at }))
    .sort((a, b) => a.type.localeCompare(b.type));
  return crypto.createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
}

module.exports = {
  policyMatchesEndpoint,
  isExcludedForEndpoint,
  resolveEffectivePolicies,
  computeResolvedHash,
};
