using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.WebcamPrivacy.Enforcement;

// Enforcement configuration. Snake_case on the wire. See README.md for how
// these names map onto the shared contract's policy names.
//
// Invalid configuration never enforces: the controller treats it as
// disabled (fail open) and reports the errors in its state.
public sealed record PrivacyEnforcementOptions
{
    // Hard ceilings that no configuration can exceed. They are what
    // guarantees a blackout is always temporary.
    public const int MaxBlackoutDurationSeconds = 600;
    public const int MaxCooldownSeconds = 3600;
    public const int MaxRequiredConsecutiveDetections = 100;
    public const int MaxConsecutiveWindowSeconds = 60;
    public const int MaxEventAgeLimitSeconds = 300;

    public bool Enabled { get; init; } = true;

    // False = confirmed detections are recorded (action "log_only") but the
    // screen is never blacked out.
    public bool BlackoutEnabled { get; init; } = true;

    public IReadOnlyList<string> TargetDetectionClasses { get; init; } = DetectionTypes.All;

    // Detections below this confidence never trigger a blackout.
    public double MinimumConfidence { get; init; } = 0.6;

    // How many qualifying detections in a row are needed before a blackout,
    // unless the event arrives already confirmed. 1 = act on the first one.
    public int RequiredConsecutiveDetections { get; init; } = 3;

    // Two detections more than this many seconds apart are not
    // "consecutive": the count starts again.
    public int ConsecutiveWindowSeconds { get; init; } = 3;

    // How long a blackout lasts before automatic restoration.
    public int BlackoutDurationSeconds { get; init; } = 30;

    // After any restoration, new detections are ignored for this long, so
    // a phone that stays in view cannot black the screen out again and
    // again with no break.
    public int CooldownSeconds { get; init; } = 10;

    // Restore early when the detection layer reports the object is gone.
    public bool RestoreOnDetectionClear { get; init; } = true;

    // Allow the user to restore with the on-screen button / Esc. The
    // emergency restore (Ctrl+Shift+R), Alt+F4, Task Manager and the
    // automatic timeout are always available and cannot be turned off.
    public bool ManualOverrideEnabled { get; init; } = true;

    // False = cover the primary monitor only; true = every monitor.
    public bool MonitorAllDisplays { get; init; }

    // Show the minimal "Aegis Privacy Protection Active" text.
    public bool ShowStatusMessage { get; init; } = true;

    // Events whose detected_at is older than this are stale and ignored.
    public int MaxEventAgeSeconds { get; init; } = 30;

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    public static PrivacyEnforcementOptions FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        try
        {
            return JsonSerializer.Deserialize<PrivacyEnforcementOptions>(json, JsonOptions)
                ?? throw new FormatException("enforcement options JSON is null");
        }
        catch (JsonException ex)
        {
            throw new FormatException($"invalid enforcement options JSON: {ex.Message}", ex);
        }
    }

    // Empty when valid.
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (double.IsNaN(MinimumConfidence) || MinimumConfidence < 0 || MinimumConfidence > 1)
            errors.Add("minimum_confidence must be between 0 and 1");
        if (RequiredConsecutiveDetections is < 1 or > MaxRequiredConsecutiveDetections)
            errors.Add($"required_consecutive_detections must be between 1 and {MaxRequiredConsecutiveDetections}");
        if (ConsecutiveWindowSeconds is < 1 or > MaxConsecutiveWindowSeconds)
            errors.Add($"consecutive_window_seconds must be between 1 and {MaxConsecutiveWindowSeconds}");
        if (BlackoutDurationSeconds is < 1 or > MaxBlackoutDurationSeconds)
            errors.Add($"blackout_duration_seconds must be between 1 and {MaxBlackoutDurationSeconds}");
        if (CooldownSeconds is < 0 or > MaxCooldownSeconds)
            errors.Add($"cooldown_seconds must be between 0 and {MaxCooldownSeconds}");
        if (MaxEventAgeSeconds is < 1 or > MaxEventAgeLimitSeconds)
            errors.Add($"max_event_age_seconds must be between 1 and {MaxEventAgeLimitSeconds}");
        if (TargetDetectionClasses is null || TargetDetectionClasses.Count == 0)
            errors.Add("target_detection_classes must list at least one class");
        else if (TargetDetectionClasses.Any(c => !DetectionTypes.TryParse(c, out _)))
            errors.Add("target_detection_classes may only contain 'phone' and 'camera'");
        return errors;
    }

    public bool Targets(DetectionType type) =>
        TargetDetectionClasses.Any(c => DetectionTypes.TryParse(c, out var t) && t == type);
}
