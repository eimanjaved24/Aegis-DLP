using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.WebcamPrivacy.Enforcement;

public enum EnforcementStatus
{
    // Configuration has enabled = false.
    Disabled,
    // Configuration failed validation; nothing is enforced (fail open).
    ConfigurationInvalid,
    // Ready; no blackout.
    Idle,
    // Blackout overlay is up.
    Active,
    // A blackout recently ended; new detections are ignored until CooldownUntil.
    Cooldown,
    // Controller has been shut down.
    Stopped,
}

// What the controller decided for one call.
public enum EnforcementAction
{
    Ignored,
    Rejected,
    Counted,
    LogOnly,
    BlackoutActivated,
    AlreadyActive,
    SuppressedByCooldown,
    ActivationFailed,
    Restored,
    RestoreFailed,
    RestoreDenied,
}

public enum RestoreReason
{
    Timeout,
    Manual,
    Emergency,
    DetectionCleared,
    Disabled,
    Shutdown,
    OverlayClosedByUser,
    OverlaySelfExpired,
}

public static class EnforcementWire
{
    public static string ToWire(EnforcementAction action) => action switch
    {
        EnforcementAction.Ignored => "ignored",
        EnforcementAction.Rejected => "rejected",
        EnforcementAction.Counted => "counted",
        EnforcementAction.LogOnly => "log_only",
        EnforcementAction.BlackoutActivated => "blackout_activated",
        EnforcementAction.AlreadyActive => "already_active",
        EnforcementAction.SuppressedByCooldown => "suppressed_by_cooldown",
        EnforcementAction.ActivationFailed => "activation_failed",
        EnforcementAction.Restored => "restored",
        EnforcementAction.RestoreFailed => "restore_failed",
        EnforcementAction.RestoreDenied => "restore_denied",
        _ => throw new ArgumentOutOfRangeException(nameof(action)),
    };

    public static string ToWire(RestoreReason reason) => reason switch
    {
        RestoreReason.Timeout => "timeout",
        RestoreReason.Manual => "manual_restore",
        RestoreReason.Emergency => "emergency_restore",
        RestoreReason.DetectionCleared => "detection_cleared",
        RestoreReason.Disabled => "enforcement_disabled",
        RestoreReason.Shutdown => "shutdown",
        RestoreReason.OverlayClosedByUser => "overlay_closed_by_user",
        RestoreReason.OverlaySelfExpired => "overlay_self_expired",
        _ => throw new ArgumentOutOfRangeException(nameof(reason)),
    };
}

public sealed record PrivacyEnforcementDecision(EnforcementAction Action, string Reason)
{
    public string ActionWire => EnforcementWire.ToWire(Action);

    public override string ToString() => $"{ActionWire}: {Reason}";
}

// One entry for the audit trail, in exactly the shared Privacy Event
// Contract's shape: event_id, detection_type, confidence, detected_at,
// camera_id, action, reason. Metadata only, nothing else. This is what a
// future integration would log or send to the server.
public sealed record PrivacyEnforcementRecord(
    string EventId,
    string DetectionType,
    double Confidence,
    DateTimeOffset DetectedAt,
    string CameraId,
    string Action,
    string Reason)
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    };

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);
}

// A point-in-time snapshot of the controller, safe to read from any thread.
public sealed record PrivacyEnforcementState(
    EnforcementStatus Status,
    string? ActiveEventId,
    string? ActiveDetectionType,
    DateTimeOffset? ActivatedAt,
    DateTimeOffset? RestoreDeadline,
    DateTimeOffset? CooldownUntil,
    int DisplaysCovered,
    string? LastAction,
    string? LastReason,
    string? LastError,
    IReadOnlyList<string> ConfigurationErrors)
{
    [JsonIgnore] public bool IsBlackoutActive => Status == EnforcementStatus.Active;
}
