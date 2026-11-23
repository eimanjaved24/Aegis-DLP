using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.WebcamPrivacy.Enforcement;

// The detection classes in docs/webcam-privacy-contract.md.
public enum DetectionType
{
    Phone,
    Camera,
}

public static class DetectionTypes
{
    public const string Phone = "phone";
    public const string Camera = "camera";

    public static IReadOnlyList<string> All { get; } = [Phone, Camera];

    public static bool TryParse(string? value, out DetectionType type)
    {
        switch (value?.Trim().ToLowerInvariant())
        {
            case Phone: type = DetectionType.Phone; return true;
            case Camera: type = DetectionType.Camera; return true;
            default: type = default; return false;
        }
    }

    public static string ToWire(DetectionType type) => type switch
    {
        DetectionType.Phone => Phone,
        DetectionType.Camera => Camera,
        _ => throw new ArgumentOutOfRangeException(nameof(type)),
    };
}

// What the future detection / privacy-decision layer hands to enforcement.
// Field names follow the shared Privacy Event Contract (snake_case on the
// wire). Metadata only: there is deliberately no field that could carry a
// frame, an image, a crop or a bounding box. Enforcement never needs them,
// and the contract forbids moving raw images around.
public sealed record PrivacyDetectionEvent
{
    public const int MaxIdChars = 128;
    public const int MaxReasonChars = 256;

    public required string EventId { get; init; }

    // "phone" or "camera" (case-insensitive).
    public required string DetectionType { get; init; }

    // Detector confidence, 0.0 - 1.0.
    public required double Confidence { get; init; }

    public required DateTimeOffset DetectedAt { get; init; }

    public string CameraId { get; init; } = "camera-0";

    public string? Reason { get; init; }

    // Detection persistence: how many consecutive frames upstream has
    // already seen this object for. Optional; when it meets
    // required_consecutive_detections the event counts as persistent even
    // if enforcement has not seen the earlier frames itself.
    public int? ConsecutiveDetections { get; init; }

    // True when upstream has already confirmed the detection (its own
    // consecutive-frame / policy check passed). Skips enforcement's own
    // consecutive-detection counting; the confidence threshold still applies.
    public bool Confirmed { get; init; }

    // The action upstream proposes. Informational only: enforcement makes
    // its own decision from its own configuration.
    public string? Action { get; init; }

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        // Unknown fields are ignored so a teammate adding a field upstream
        // does not break enforcement; missing required fields still fail.
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Skip,
    };

    public bool TryGetDetectionType(out DetectionType type) =>
        DetectionTypes.TryParse(DetectionType, out type);

    // Throws FormatException for malformed JSON or missing required fields.
    // Does not validate values; call Validate() for that.
    public static PrivacyDetectionEvent FromJson(string json)
    {
        ArgumentNullException.ThrowIfNull(json);
        try
        {
            return JsonSerializer.Deserialize<PrivacyDetectionEvent>(json, JsonOptions)
                ?? throw new FormatException("detection event JSON is null");
        }
        catch (JsonException ex)
        {
            throw new FormatException($"invalid detection event JSON: {ex.Message}", ex);
        }
    }

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    // Null when valid, otherwise a fixed description of the first problem.
    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(EventId)) return "event_id is required";
        if (EventId.Length > MaxIdChars) return "event_id is too long";
        if (!TryGetDetectionType(out _)) return "detection_type must be 'phone' or 'camera'";
        if (double.IsNaN(Confidence) || double.IsInfinity(Confidence) || Confidence < 0 || Confidence > 1)
            return "confidence must be between 0 and 1";
        if (DetectedAt == default) return "detected_at is required";
        if (string.IsNullOrWhiteSpace(CameraId)) return "camera_id is required";
        if (CameraId.Length > MaxIdChars) return "camera_id is too long";
        if (Reason is { Length: > MaxReasonChars }) return "reason is too long";
        if (ConsecutiveDetections is < 1) return "consecutive_detections must be at least 1";
        return null;
    }
}
