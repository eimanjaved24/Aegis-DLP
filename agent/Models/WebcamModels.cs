using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// Webcam security (monitor_webcam): what is uploaded to
// POST /api/agents/webcam-events. Structured metadata only -- there is no
// field for an image, a thumbnail or a box position, and the manager refuses
// unknown fields. Contract: docs/WEBCAM_EVENT_SCHEMA.md.
public sealed record WebcamEventItem
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("schema_version")] public int SchemaVersion { get; init; } = 1;
    // WebcamEventTypes
    [JsonPropertyName("event_type")] public required string EventType { get; init; }
    [JsonPropertyName("occurred_at")] public required string OccurredAt { get; init; }

    [JsonPropertyName("windows_session_id")] public int? WindowsSessionId { get; init; }
    // The user signed in to the session the camera was used in, when known.
    // Not a claim about who is in front of the camera.
    [JsonPropertyName("user_name")] public string? UserName { get; init; }
    [JsonPropertyName("user_sid")] public string? UserSid { get; init; }
    // console_session | unresolved
    [JsonPropertyName("user_attribution")] public required string UserAttribution { get; init; }

    [JsonPropertyName("webcam_device_id")] public string? WebcamDeviceId { get; init; }
    // phone | camera, on the two detection types only
    [JsonPropertyName("detection_class")] public string? DetectionClass { get; init; }
    [JsonPropertyName("confidence")] public double? Confidence { get; init; }
    [JsonPropertyName("model_name")] public string? ModelName { get; init; }
    [JsonPropertyName("model_version")] public string? ModelVersion { get; init; }
    // Classes the loaded model can report (monitoring_started only).
    [JsonPropertyName("supported_classes")] public List<string>? SupportedClasses { get; init; }
    // webcam_model (a detection) | agent (a status)
    [JsonPropertyName("detection_source")] public required string DetectionSource { get; init; }
    // WebcamReasons, on the stopped / unavailable / error types only
    [JsonPropertyName("status_reason")] public string? StatusReason { get; init; }

    // Throttling: how many confirmed detections this event stands for.
    [JsonPropertyName("recurrence_count")] public int? RecurrenceCount { get; init; }
    [JsonPropertyName("first_seen_at")] public string? FirstSeenAt { get; init; }
    [JsonPropertyName("last_seen_at")] public string? LastSeenAt { get; init; }

    // The policy's mode when the event was raised: log_only, or blackout
    // (the screen is covered while a phone / camera is in view).
    [JsonPropertyName("mode")] public string Mode { get; init; } = "log_only";
    // blackout mode, detections only: whether the overlay covered the screen
    // during this event's window. Absent in log_only mode.
    [JsonPropertyName("screen_blackout")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? ScreenBlackout { get; init; }

    [JsonPropertyName("policy_id")] public string? PolicyId { get; init; }
    [JsonPropertyName("policy_version")] public int? PolicyVersion { get; init; }
    [JsonPropertyName("policy_content_hash")] public string? PolicyContentHash { get; init; }
    [JsonPropertyName("policy_decision_id")] public string? PolicyDecisionId { get; init; }
}

public record WebcamEventBatchRequest([property: JsonPropertyName("events")] List<WebcamEventItem> Events);

public record WebcamEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);

// Settings of a monitor_webcam policy (all optional; defaults in
// WebcamSecuritySettings.From). The incident settings (raise_incidents,
// incident_severity, incident_window_minutes) are applied by the manager and
// are not read here.
public record WebcamConfig(
    // log_only (default) or blackout. Anything else turns the module off.
    [property: JsonPropertyName("mode")] string? Mode = null,
    [property: JsonPropertyName("camera_id")] int? CameraId = null,
    [property: JsonPropertyName("capture_fps")] int? CaptureFps = null,
    [property: JsonPropertyName("detection_interval_seconds")] int? DetectionIntervalSeconds = null,
    [property: JsonPropertyName("confidence_threshold")] double? ConfidenceThreshold = null,
    [property: JsonPropertyName("throttle_seconds")] int? ThrottleSeconds = null,
    [property: JsonPropertyName("monitored_users")] List<string>? MonitoredUsers = null,
    [property: JsonPropertyName("excluded_users")] List<string>? ExcludedUsers = null,
    // blackout mode: the longest one blackout lasts (5-600 s, default 30). It
    // ends sooner once nothing is seen; manual / emergency restore always works.
    [property: JsonPropertyName("blackout_seconds")] int? BlackoutSeconds = null);
