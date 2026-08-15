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
    [property: JsonPropertyName("uptime_seconds")] long UptimeSeconds);

public record AgentHealthMetrics(
    double? CpuUsagePercent,
    double? RamUsagePercent,
    double? DiskUsagePercent,
    long UptimeSeconds);

public record HeartbeatResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("heartbeat_interval_seconds")] int HeartbeatIntervalSeconds);