using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

public record RegisterRequest(
    [property: JsonPropertyName("hostname")] string Hostname,
    [property: JsonPropertyName("os_version")] string OsVersion,
    [property: JsonPropertyName("agent_version")] string AgentVersion,
    [property: JsonPropertyName("device_guid")] string DeviceGuid,
    [property: JsonPropertyName("logged_in_user")] string? LoggedInUser,
    [property: JsonPropertyName("enrollment_code")] string EnrollmentCode);

public record RegisterResponse(
    [property: JsonPropertyName("token")] string Token,
    [property: JsonPropertyName("endpoint_id")] string EndpointId,
    [property: JsonPropertyName("heartbeat_interval_seconds")] int HeartbeatIntervalSeconds);
