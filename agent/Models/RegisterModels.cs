using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

public record RegisterRequest(
    [property: JsonPropertyName("hostname")] string Hostname,
    [property: JsonPropertyName("os_version")] string OsVersion,
    [property: JsonPropertyName("agent_version")] string AgentVersion,
    [property: JsonPropertyName("device_guid")] string DeviceGuid,
    [property: JsonPropertyName("logged_in_user")] string? LoggedInUser,
    [property: JsonPropertyName("enrollment_code")] string EnrollmentCode)
{
    // Platform report (EndpointPlatform.cs); omitted when not set.
    [JsonPropertyName("platform"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Platform { get; init; }
    [JsonPropertyName("os_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? OsName { get; init; }
    [JsonPropertyName("architecture"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Architecture { get; init; }
    [JsonPropertyName("kernel_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? KernelVersion { get; init; }
    [JsonPropertyName("capabilities"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyDictionary<string, EndpointDlp.Agent.Services.ModuleCapability>? Capabilities { get; init; }
}

public record RegisterResponse(
    [property: JsonPropertyName("token")] string Token,
    [property: JsonPropertyName("endpoint_id")] string EndpointId,
    [property: JsonPropertyName("heartbeat_interval_seconds")] int HeartbeatIntervalSeconds);
