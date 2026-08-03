using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One effective (already resolved server-side -- most-specific-target
// wins) policy for a single type. See GET /api/agents/policy on the
// manager: this is never a raw, unresolved list.
public record PolicyItem(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("enabled")] bool Enabled,
    [property: JsonPropertyName("updated_at")] string UpdatedAt,
    // Only populated for type="block_file_copy" (null for every other
    // type) -- the extensions to delete on sight when found on a USB
    // drive. See IFileCopyEnforcer for the enforcement mechanism.
    [property: JsonPropertyName("extensions")] List<string>? Extensions = null);

// Also what's persisted at %ProgramData%\EndpointDLP\policy.json -- the
// local cache PolicyStore reads/writes, and what's kept as "the last known
// policy" for offline enforcement.
public record PolicyResponse(
    [property: JsonPropertyName("policies")] List<PolicyItem> Policies,
    [property: JsonPropertyName("resolved_hash")] string ResolvedHash,
    [property: JsonPropertyName("poll_interval_seconds")] int PollIntervalSeconds);

public record PolicyAckRequest(
    [property: JsonPropertyName("policy_ids")] List<string> PolicyIds,
    [property: JsonPropertyName("resolved_hash")] string ResolvedHash);

public record PolicyAckResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("acknowledged")] int Acknowledged);
