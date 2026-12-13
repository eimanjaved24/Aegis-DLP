using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// monitor_user_activity (manager migration 0058): one session, input-idle or
// application-usage event, as queued locally (UserActivityEventQueue,
// encrypted) and sent to POST /api/agents/user-activity-events.
//
// Metadata only. There is deliberately no field for window titles,
// keystrokes, pointer positions, typed text, screenshots, clipboard or
// document contents, or URLs -- and the manager refuses unknown fields.
public sealed record UserActivityEventItem
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("schema_version")] public int SchemaVersion { get; init; } = 1;
    // session.logon | logoff | lock | unlock | disconnect | reconnect |
    // observed | end_unobserved, activity.idle | activity.active, app.usage
    [JsonPropertyName("event_type")] public required string EventType { get; init; }
    [JsonPropertyName("occurred_at")] public required string OccurredAt { get; init; }
    // One per logon instance, chosen by the agent and kept across restarts.
    [JsonPropertyName("session_key")] public required string SessionKey { get; init; }
    [JsonPropertyName("windows_session_id")] public required int WindowsSessionId { get; init; }
    [JsonPropertyName("user_sid")] public string? UserSid { get; init; }
    [JsonPropertyName("user_name")] public string? UserName { get; init; }
    // session_token (SID from the session's own token) | session_query (WTS
    // name only) | unresolved
    [JsonPropertyName("user_resolution")] public required string UserResolution { get; init; }
    [JsonPropertyName("account_scope")] public required string AccountScope { get; init; }
    [JsonPropertyName("session_kind")] public required string SessionKind { get; init; }
    // scm | wts_reconcile | helper | agent
    [JsonPropertyName("source")] public required string Source { get; init; }
    // confirmed | inferred
    [JsonPropertyName("confidence")] public required string Confidence { get; init; }
    [JsonPropertyName("started_at")] public string? StartedAt { get; init; }
    [JsonPropertyName("ended_at")] public string? EndedAt { get; init; }
    [JsonPropertyName("duration_seconds")] public int? DurationSeconds { get; init; }
    [JsonPropertyName("idle_seconds")] public int? IdleSeconds { get; init; }
    [JsonPropertyName("end_reason")] public string? EndReason { get; init; }
    [JsonPropertyName("process_name")] public string? ProcessName { get; init; }
    [JsonPropertyName("executable_path")] public string? ExecutablePath { get; init; }
    [JsonPropertyName("publisher")] public string? Publisher { get; init; }
    [JsonPropertyName("process_id")] public int? ProcessId { get; init; }
    [JsonPropertyName("foreground_seconds")] public int? ForegroundSeconds { get; init; }
    [JsonPropertyName("activations")] public int? Activations { get; init; }
}

public record UserActivityEventBatchRequest([property: JsonPropertyName("events")] List<UserActivityEventItem> Events);

public record UserActivityEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);

// Settings of a monitor_user_activity policy (all optional; see
// UserActivitySettings.From for every default).
public record UserActivityConfig(
    [property: JsonPropertyName("track_sessions")] bool? TrackSessions = null,
    [property: JsonPropertyName("track_idle")] bool? TrackIdle = null,
    [property: JsonPropertyName("track_applications")] bool? TrackApplications = null,
    [property: JsonPropertyName("record_executable_path")] bool? RecordExecutablePath = null,
    [property: JsonPropertyName("record_publisher")] bool? RecordPublisher = null,
    [property: JsonPropertyName("idle_threshold_seconds")] int? IdleThresholdSeconds = null,
    [property: JsonPropertyName("sample_interval_seconds")] int? SampleIntervalSeconds = null,
    [property: JsonPropertyName("excluded_users")] List<string>? ExcludedUsers = null);
