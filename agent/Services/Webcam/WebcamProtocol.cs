using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Services;

// What the helper needs to run the webcam worker (service -> helper, and
// helper -> worker). Users are not sent: the service decides who is covered.
// Blackout: cover the screen while a detection is in view (blackout mode),
// for BlackoutSeconds after the last sighting.
public sealed record HelperWebcamPolicy(int CameraId, int CaptureFps, int DetectionIntervalSeconds, double? ConfidenceThreshold,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool Blackout = false,
    int BlackoutSeconds = WebcamSecuritySettings.DefaultBlackoutSeconds)
{
    public string? Validate() =>
        CameraId is < 0 or > 15 ? "camera id out of range"
        : CaptureFps is < 2 or > 5 ? "capture rate out of range"
        : DetectionIntervalSeconds is < 1 or > 10 ? "detection interval out of range"
        : ConfidenceThreshold is not null and not (>= 0.1 and <= 0.95) ? "confidence threshold out of range"
        : BlackoutSeconds is < 5 or > 600 ? "blackout duration out of range"
        : null;
}

// Webcam worker -> helper -> service. Metadata only; it has no field that
// could hold an image.
public sealed record WebcamReport(
    string Kind,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DetectionClass = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] double? Confidence = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Reason = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] int? CameraId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ModelName = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ModelVersion = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] List<string>? SupportedClasses = null,
    // Set by the helper on a detection in blackout mode: whether the screen
    // was covered when it was reported (never set by the worker).
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] bool? Blackout = null) : HelperMessage
{
    public const string TypeName = "webcam_report";
    public const string Started = "started";         // camera open, model loaded
    public const string Stopped = "stopped";         // camera released
    public const string Unavailable = "unavailable"; // camera cannot be used; being retried
    public const string Error = "error";
    public const string Detection = "detection";     // confirmed over several frames

    [JsonIgnore] public override string Type => TypeName;

    public override string? Validate() =>
        CameraId is < 0 or > 15 ? "camera id out of range"
        : !IsModelText(ModelName) || !IsModelText(ModelVersion) ? "invalid model name or version"
        : Kind switch
        {
            Detection => !WebcamDetectionClasses.IsKnown(DetectionClass) ? "unknown detection class"
                : Confidence is not (>= 0 and <= 1) ? "confidence out of range"
                : Reason is not null || SupportedClasses is not null ? "field not allowed on a detection"
                : null,
            _ when DetectionClass is not null || Confidence is not null || Blackout is not null => "a status carries no detection",
            Started => SupportedClasses is not { Count: > 0 and <= 2 } || !SupportedClasses.All(WebcamDetectionClasses.IsKnown)
                ? "supported classes are required" : Reason is not null ? "field not allowed" : null,
            _ when SupportedClasses is not null => "field not allowed",
            Stopped => Reason is not null ? "field not allowed" : null,
            Unavailable => Reason is not null && WebcamReasons.Unavailability.Contains(Reason) ? null : "unknown reason",
            Error => Reason is not null && WebcamReasons.Errors.Contains(Reason) ? null : "unknown reason",
            _ => "unknown kind",
        };

    private static bool IsModelText(string? s) =>
        s is null || (s.Length is > 0 and <= 64 && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'));
}
