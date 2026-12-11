using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// Screenshot security settings (monitor_screenshots / block_screenshots,
// migration 0056). Every key is optional; see ScreenshotSettings.From for
// defaults and docs/SCREENSHOT_SECURITY_IMPLEMENTATION.md for meaning.
public record ScreenshotConfig(
    [property: JsonPropertyName("detect_shortcuts")] List<string>? DetectShortcuts = null,
    // block_screenshots only: shortcuts whose keystroke the helper suppresses.
    [property: JsonPropertyName("block_shortcuts")] List<string>? BlockShortcuts = null,
    [property: JsonPropertyName("monitor_applications")] bool? MonitorApplications = null,
    // Rules: "app:<catalogue key>", "sha256:<64 hex>", "signer:<name>", "file:<original file name>".
    [property: JsonPropertyName("allowed_applications")] List<string>? AllowedApplications = null,
    [property: JsonPropertyName("blocked_applications")] List<string>? BlockedApplications = null,
    [property: JsonPropertyName("clipboard_image_detection")] bool? ClipboardImageDetection = null,
    // log | clear ("clear" only on block_screenshots; never the default).
    [property: JsonPropertyName("clipboard_image_action")] string? ClipboardImageAction = null,
    [property: JsonPropertyName("correlation_window_seconds")] int? CorrelationWindowSeconds = null,
    [property: JsonPropertyName("sensitive_screen_detection")] bool? SensitiveScreenDetection = null,
    [property: JsonPropertyName("confidential_keywords")] List<string>? ConfidentialKeywords = null,
    [property: JsonPropertyName("alerts_enabled")] bool? AlertsEnabled = null,
    // low | medium | high: screenshot detections at/above raise an alert.
    [property: JsonPropertyName("alert_min_confidence")] string? AlertMinConfidence = null,
    [property: JsonPropertyName("alert_on_application_launch")] bool? AlertOnApplicationLaunch = null,
    [property: JsonPropertyName("alert_on_shortcut")] bool? AlertOnShortcut = null,
    // Windows user names (domain ignored): no events, no enforcement.
    [property: JsonPropertyName("excluded_users")] List<string>? ExcludedUsers = null);

// One screenshot security event, queued encrypted and uploaded to
// POST /api/agents/screenshot-events. Metadata only: there is no field that
// could carry pixels, clipboard bytes, clipboard text, OCR text, window
// titles or full paths. Nullable fields are omitted when not applicable.
public sealed record ScreenshotEventItem
{
    [JsonPropertyName("event_id")] public required string EventId { get; init; }
    [JsonPropertyName("event_type")] public required string EventType { get; init; }
    [JsonPropertyName("occurred_at")] public required string OccurredAt { get; init; }
    [JsonPropertyName("session_id")] public required int SessionId { get; init; }
    [JsonPropertyName("user_name")] public string? UserName { get; init; }
    [JsonPropertyName("detection_source")] public required string DetectionSource { get; init; }
    [JsonPropertyName("detection_status")] public required string DetectionStatus { get; init; }
    [JsonPropertyName("confidence")] public required string Confidence { get; init; }
    [JsonPropertyName("correlation_id")] public required string CorrelationId { get; init; }
    [JsonPropertyName("signals")] public required List<string> Signals { get; init; }
    [JsonPropertyName("correlation_window_seconds")] public int? CorrelationWindowSeconds { get; init; }

    [JsonPropertyName("shortcut")] public string? Shortcut { get; init; }
    [JsonPropertyName("input_injected")] public bool? InputInjected { get; init; }
    [JsonPropertyName("foreground_process")] public string? ForegroundProcess { get; init; }

    [JsonPropertyName("app_key")] public string? AppKey { get; init; }
    [JsonPropertyName("app_name")] public string? AppName { get; init; }
    [JsonPropertyName("app_match_basis")] public string? AppMatchBasis { get; init; }
    [JsonPropertyName("process_name")] public string? ProcessName { get; init; }
    [JsonPropertyName("original_filename")] public string? OriginalFilename { get; init; }
    [JsonPropertyName("product_name")] public string? ProductName { get; init; }
    [JsonPropertyName("company_name")] public string? CompanyName { get; init; }
    [JsonPropertyName("file_version")] public string? FileVersion { get; init; }
    [JsonPropertyName("sha256")] public string? Sha256 { get; init; }
    [JsonPropertyName("signature_status")] public string? SignatureStatus { get; init; }
    [JsonPropertyName("signer")] public string? Signer { get; init; }
    [JsonPropertyName("already_running")] public bool? AlreadyRunning { get; init; }

    [JsonPropertyName("image_format")] public string? ImageFormat { get; init; }
    [JsonPropertyName("image_width")] public int? ImageWidth { get; init; }
    [JsonPropertyName("image_height")] public int? ImageHeight { get; init; }
    [JsonPropertyName("image_bits_per_pixel")] public int? ImageBitsPerPixel { get; init; }
    [JsonPropertyName("clipboard_owner_process")] public string? ClipboardOwnerProcess { get; init; }

    [JsonPropertyName("sensitive_status")] public string? SensitiveStatus { get; init; }
    [JsonPropertyName("sensitive_categories")] public List<string>? SensitiveCategories { get; init; }
    [JsonPropertyName("sensitive_confidence")] public double? SensitiveConfidence { get; init; }
    [JsonPropertyName("sensitive_source")] public string? SensitiveSource { get; init; }

    [JsonPropertyName("policy_id")] public string? PolicyId { get; init; }
    [JsonPropertyName("policy_type")] public string? PolicyType { get; init; }
    [JsonPropertyName("policy_hash")] public string? PolicyHash { get; init; }
    [JsonPropertyName("decision")] public required string Decision { get; init; }
    [JsonPropertyName("decision_reason")] public required string DecisionReason { get; init; }
    [JsonPropertyName("enforcement_mode")] public required string EnforcementMode { get; init; }
    [JsonPropertyName("enforcement_action")] public required string EnforcementAction { get; init; }
    [JsonPropertyName("enforcement_status")] public required string EnforcementStatus { get; init; }
    [JsonPropertyName("failure_reason")] public string? FailureReason { get; init; }
    [JsonPropertyName("alert")] public required bool Alert { get; init; }
}

public sealed record ScreenshotEventBatchRequest([property: JsonPropertyName("events")] List<ScreenshotEventItem> Events);

public sealed record ScreenshotEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
