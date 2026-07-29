using System.Text.Json.Serialization;
using EndpointDlp.Agent.Services;

namespace EndpointDlp.Agent.Models;

// Mirrors HeartbeatRequest/PolicyModels' shape: snake_case over the wire
// via JsonPropertyName, PascalCase in code. masked_value is exactly what
// PiiDetector produced -- the agent never has the raw matched text in a
// form that reaches this record, masking happens before a DetectionMatch
// is even constructed (see PiiDetector.cs).
public record ReportDetectionRequest(
    [property: JsonPropertyName("detection_type")] string DetectionType,
    [property: JsonPropertyName("masked_value")] string MaskedValue,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("risk_score")] int RiskScore,
    // Optional and additive -- ScreenIntelligenceWorker's existing calls
    // don't pass this and keep working unchanged. Carries "what kind of
    // event was this and where did it happen", separate from
    // detection_type (which stays about *what* was detected, e.g. "email"
    // whether it came from a screen OCR pass or a clipboard copy).
    [property: JsonPropertyName("context")] DetectionContext? Context = null,
    // Explainability fields (see DetectionMatch in PiiDetector.cs) -- all
    // additive/nullable so this stays a non-breaking change for anything
    // still constructing a request without them.
    [property: JsonPropertyName("score_source")] string? ScoreSource = null,
    [property: JsonPropertyName("ml_probability")] double? MlProbability = null,
    [property: JsonPropertyName("has_checksum")] bool? HasChecksum = null,
    [property: JsonPropertyName("checksum_valid")] bool? ChecksumValid = null,
    [property: JsonPropertyName("positive_keyword_hits")] int? PositiveKeywordHits = null,
    [property: JsonPropertyName("negative_keyword_hits")] int? NegativeKeywordHits = null);

// source is one of: "screen", "clipboard_text", "clipboard_file",
// "clipboard_paste". FileName is only set for clipboard_file. DestinationApp
// / DestinationWindowTitle are only set for clipboard_paste (the app/window
// that was in the foreground when a previously-flagged sensitive clipboard
// item got pasted).
public record DetectionContext(
    [property: JsonPropertyName("source")] string Source,
    [property: JsonPropertyName("file_name")] string? FileName = null,
    [property: JsonPropertyName("destination_app")] string? DestinationApp = null,
    [property: JsonPropertyName("destination_window_title")] string? DestinationWindowTitle = null);

public record ReportDetectionResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("detection_id")] string DetectionId);

public static class DetectionMatchExtensions
{
    // Single place that maps a PiiDetector.DetectionMatch onto the wire
    // request -- used by every call site (ScreenIntelligenceWorker,
    // ClipboardMonitorWorker's several report points) so adding a field to
    // DetectionMatch only ever needs updating here, not at each call site.
    public static ReportDetectionRequest ToRequest(this DetectionMatch match, DetectionContext? context = null) =>
        new(
            match.DetectionType,
            match.MaskedValue,
            match.Confidence,
            match.RiskScore,
            context,
            match.ScoreSource,
            match.MlProbability,
            match.HasChecksum,
            match.ChecksumValid,
            match.PositiveKeywordHits,
            match.NegativeKeywordHits);
}