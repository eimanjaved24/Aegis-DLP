using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

public record HeartbeatRequest(
    [property: JsonPropertyName("hostname")] string Hostname,
    [property: JsonPropertyName("os_version")] string OsVersion,
    [property: JsonPropertyName("agent_version")] string AgentVersion,
    [property: JsonPropertyName("logged_in_user")] string? LoggedInUser,
    [property: JsonPropertyName("cpu_usage_percent")] double? CpuUsagePercent,
    [property: JsonPropertyName("ram_usage_percent")] double? RamUsagePercent,
    [property: JsonPropertyName("disk_usage_percent")] double? DiskUsagePercent,
    [property: JsonPropertyName("uptime_seconds")] long UptimeSeconds)
{
    // Platform report (EndpointPlatform.cs); omitted when not set.
    [JsonPropertyName("platform"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Platform { get; init; }
    [JsonPropertyName("os_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? OsName { get; init; }
    [JsonPropertyName("architecture"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Architecture { get; init; }
    [JsonPropertyName("kernel_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? KernelVersion { get; init; }
    [JsonPropertyName("capabilities"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyDictionary<string, EndpointDlp.Agent.Services.ModuleCapability>? Capabilities { get; init; }
}

public record AgentHealthMetrics(
    double? CpuUsagePercent,
    double? RamUsagePercent,
    double? DiskUsagePercent,
    long UptimeSeconds);

public record HeartbeatResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("heartbeat_interval_seconds")] int HeartbeatIntervalSeconds);