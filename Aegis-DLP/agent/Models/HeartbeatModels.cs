using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

public record HeartbeatRequest(
    [property: JsonPropertyName("hostname")] string Hostname,
    [property: JsonPropertyName("os_version")] string OsVersion,
    [property: JsonPropertyName("agent_version")] string AgentVersion,
    [property: JsonPropertyName("logged_in_user")] string? LoggedInUser);

public record HeartbeatResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("heartbeat_interval_seconds")] int HeartbeatIntervalSeconds);
