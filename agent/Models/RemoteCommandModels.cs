using System.Text.Json.Serialization;
using EndpointDlp.Agent.Services.Enforcement;

namespace EndpointDlp.Agent.Models;

// Remote command as the manager returns it. The enforcement fields are
// null for the original admin commands (restart_agent ... force_scan).
public record RemoteCommandItem(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("command_type")] string CommandType,
    [property: JsonPropertyName("requested_at")] string RequestedAt)
{
    [JsonPropertyName("endpoint_id")] public string? EndpointId { get; init; }
    [JsonPropertyName("requested_by")] public string? RequestedBy { get; init; }
    [JsonPropertyName("parameters")] public Dictionary<string, string>? Parameters { get; init; }
    [JsonPropertyName("expires_at")] public string? ExpiresAt { get; init; }
    [JsonPropertyName("idempotency_key")] public string? IdempotencyKey { get; init; }
    [JsonPropertyName("integrity_mac")] public string? IntegrityMac { get; init; }
}

public record RemoteCommandsResponse(
    [property: JsonPropertyName("commands")] List<RemoteCommandItem> Commands);

public record CommandAckRequest(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("result")] string? Result)
{
    // Structured outcome of an enforcement command (completion only).
    [JsonPropertyName("enforcement_result")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public EnforcementResultItem? EnforcementResult { get; init; }
}
