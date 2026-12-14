// Policy decision provenance on agent events (migration 0060,
// docs/CENTRAL_POLICY_EVALUATOR.md). Shared by every module routed through
// the agent's central policy evaluator. Mirrors
// public.policy_provenance_is_valid().

const PROVENANCE_KEYS = Object.freeze(['policy_version', 'policy_content_hash', 'policy_decision_id']);

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HASH_RE = /^[0-9a-f]{64}$/;
const isNull = (v) => v === undefined || v === null;

function validatePolicyProvenance(p, at) {
  const version = p.policy_version;
  const hash = p.policy_content_hash;
  const id = p.policy_decision_id;
  if (!isNull(version) && !(Number.isInteger(version) && version >= 1 && version <= 999999999)) {
    return `${at}.policy_version must be a positive integer or null`;
  }
  if (!isNull(hash) && !(typeof hash === 'string' && HASH_RE.test(hash))) {
    return `${at}.policy_content_hash must be 64 lowercase hex digits or null`;
  }
  if (!isNull(id) && !(typeof id === 'string' && UUID_RE.test(id))) return `${at}.policy_decision_id must be a UUID or null`;
  if (isNull(id) && (!isNull(version) || !isNull(hash))) {
    return `${at}.policy_version / policy_content_hash need the policy_decision_id they describe`;
  }
  return null;
}

function provenanceColumns(p) {
  return {
    policy_version: p.policy_version ?? null,
    policy_content_hash: p.policy_content_hash ?? null,
    policy_decision_id: p.policy_decision_id ?? null,
  };
}

module.exports = { PROVENANCE_KEYS, validatePolicyProvenance, provenanceColumns };
