using System.Text.Json.Serialization;
using EndpointDlp.Agent.Services;

namespace EndpointDlp.Agent.Models;

// Findings from text the agent never stores: clipboard content and OCR of
// the screen. Mirrors migration 0031's clipboard_events / screen_text_events
// field-for-field. One finding per event -- a PII match or a flagged URL
// host -- and the only way to build one is from detector output
// (PiiDiscoveryDetector.DetectionMatch, already masked, or a
// PhishingHostVerdict, host only). There is no field for raw text, a full
// URL, a window title or an image, and the manager rejects unknown fields.

public static class TextFindingKind
{
    public const string Pii = "pii";
    public const string PhishingUrl = "phishing_url";
    // Clipboard security's own detector (migration 0037): one event per
    // clipboard operation with its masked findings, risk and decision.
    public const string Clipboard = "clipboard";
}

public static class ClipboardEventType
{
    public const string Copy = "copy";
    public const string Paste = "paste";
    public const string PasteBlocked = "paste_blocked";
}

public static class ClipboardContentKind
{
    public const string Text = "text";
    public const string Files = "files";
}

// Who/where/when for an event -- not serialized on its own.
public sealed record TextFindingProvenance(int? WindowsSessionId, string? UserName, string? PolicyId, DateTimeOffset OccurredAt);

// The finding columns shared by both event types.
public sealed record TextFinding(
    string FindingKind,
    string? DetectionType,
    string? RuleName,
    string? MaskedValue,
    double? Confidence,
    int? RiskScore,
    bool HasChecksum,
    bool ChecksumValid,
    string? Host,
    PhishingUrlMatchType? MatchType,
    string? BlocklistSource,
    string? MatchedBrand)
{
    // Column limits from migration 0031. A detector value is truncated to
    // fit (masking already happened); a host that doesn't fit is not a
    // valid DNS name and is never a finding in the first place.
    public const int MaxMaskedValue = 512;
    public const int MaxRuleName = 200;
    public const int MaxHost = 253;

    public static TextFinding FromPii(PiiDiscoveryDetector.DetectionMatch match) => new(
        TextFindingKind.Pii,
        match.DetectionType,
        TextLimits.Cap(match.RuleName, MaxRuleName),
        TextLimits.Cap(match.MaskedValue, MaxMaskedValue),
        Math.Round(Math.Clamp(match.Confidence, 0, 1), 2),
        Math.Clamp(match.RiskScore, 0, 100),
        match.HasChecksum,
        match.ChecksumValid,
        Host: null, MatchType: null, BlocklistSource: null, MatchedBrand: null);

    public static TextFinding FromPhishing(PhishingHostVerdict verdict)
    {
        if (verdict.Host.Length > MaxHost)
        {
            throw new ArgumentException("Host exceeds the DNS name length limit.", nameof(verdict));
        }
        return new(
            TextFindingKind.PhishingUrl,
            DetectionType: null, RuleName: null, MaskedValue: null,
            // Analyzer scores (manager migration 0035 allows them on URL
            // findings); null only from a verdict built without analysis.
            Confidence: verdict.Confidence is { } c ? Math.Round(Math.Clamp(c, 0, 1), 2) : null,
            RiskScore: verdict.RiskScore is { } r ? Math.Clamp(r, 0, 100) : null,
            HasChecksum: false, ChecksumValid: false,
            verdict.Host, verdict.MatchType, verdict.BlocklistSource, verdict.MatchedBrand);
    }
}

// Rows in clipboard_events. Two shapes:
//   * finding_kind "clipboard" (this agent): one event per clipboard
//     operation, built only by ClipboardEventItem.ForOperation from
//     ClipboardSensitiveDetector output -- masked values, detector reasons,
//     the risk breakdown and the decision. The old single-finding columns
//     stay null.
//   * finding_kind "pii" / "phishing_url": the earlier one-finding-per-row
//     shape (still accepted by the manager from older agents).
public record ClipboardEventItem(
    [property: JsonPropertyName("event_type")] string EventType,
    [property: JsonPropertyName("content_kind")] string ContentKind,
    [property: JsonPropertyName("finding_kind")] string FindingKind,
    [property: JsonPropertyName("detection_type")] string? DetectionType,
    [property: JsonPropertyName("rule_name")] string? RuleName,
    [property: JsonPropertyName("masked_value")] string? MaskedValue,
    [property: JsonPropertyName("confidence")] double? Confidence,
    [property: JsonPropertyName("risk_score")] int? RiskScore,
    [property: JsonPropertyName("has_checksum")] bool HasChecksum,
    [property: JsonPropertyName("checksum_valid")] bool ChecksumValid,
    [property: JsonPropertyName("host")] string? Host,
    [property: JsonPropertyName("match_type")] PhishingUrlMatchType? MatchType,
    [property: JsonPropertyName("blocklist_source")] string? BlocklistSource,
    [property: JsonPropertyName("matched_brand")] string? MatchedBrand,
    [property: JsonPropertyName("file_name")] string? FileName,
    [property: JsonPropertyName("destination_process")] string? DestinationProcess,
    [property: JsonPropertyName("destination_label")] string? DestinationLabel,
    [property: JsonPropertyName("windows_session_id")] int? WindowsSessionId,
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("policy_id")] string? PolicyId,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    [property: JsonPropertyName("event_id")] string? EventId = null,
    [property: JsonPropertyName("text_type")] string? TextType = null,
    [property: JsonPropertyName("sensitivity")] string? Sensitivity = null,
    [property: JsonPropertyName("primary_detector")] string? PrimaryDetector = null,
    [property: JsonPropertyName("findings")] List<ClipboardFindingItem>? Findings = null,
    [property: JsonPropertyName("risk_band")] string? RiskBand = null,
    [property: JsonPropertyName("risk_reasons")] List<ClipboardRiskReasonItem>? RiskReasons = null,
    [property: JsonPropertyName("decision")] string? Decision = null,
    [property: JsonPropertyName("decision_reason")] string? DecisionReason = null,
    [property: JsonPropertyName("destination_category")] string? DestinationCategory = null,
    [property: JsonPropertyName("paste_method")] string? PasteMethod = null,
    [property: JsonPropertyName("policy_hash")] string? PolicyHash = null,
    [property: JsonPropertyName("content_meta")] ClipboardContentMeta? ContentMeta = null)
{
    public const int MaxFindings = 50;

    // A clipboard-security event. findings must be non-empty (only
    // sensitive operations are reported); everything in it is already
    // masked by the detector.
    public static ClipboardEventItem ForOperation(
        string operation,
        ClipboardClassification classification,
        IReadOnlyList<ClipboardFinding> findings,
        ClipboardRiskResult risk,
        string decision,
        string decisionReason,
        string? destinationProcess,
        string? pasteMethod,
        ClipboardContentMeta meta,
        TextFindingProvenance p,
        string? policyHash)
    {
        if (findings.Count == 0)
        {
            throw new ArgumentException("A clipboard event needs at least one finding.", nameof(findings));
        }
        var paste = operation != ClipboardOperations.Copy;
        if (paste)
        {
            ArgumentException.ThrowIfNullOrEmpty(destinationProcess);
        }
        var ordered = findings.OrderByDescending(f => ClipboardRiskScorer.ContentBase(f.Detector) * (0.5 + 0.5 * f.Confidence)).ToList();
        return new ClipboardEventItem(
            operation, classification.ContentKind, TextFindingKind.Clipboard,
            DetectionType: null, RuleName: null, MaskedValue: null,
            Confidence: risk.Confidence, RiskScore: risk.Score,
            HasChecksum: false, ChecksumValid: false, Host: null, MatchType: null, BlocklistSource: null, MatchedBrand: null,
            FileName: null,
            DestinationProcess: paste ? TextLimits.Cap(destinationProcess, TextLimits.MaxProcessName) : null,
            DestinationLabel: paste ? TextLimits.Cap(PasteDestinationLabels.ForProcess(destinationProcess), TextLimits.MaxLabel) : null,
            p.WindowsSessionId,
            TextLimits.Cap(p.UserName, TextLimits.MaxUserName),
            p.PolicyId,
            p.OccurredAt.ToString("O"),
            EventId: Guid.NewGuid().ToString(),
            TextType: classification.TextType,
            Sensitivity: ClipboardSensitivityLevels.Of(findings),
            PrimaryDetector: ordered[0].Detector,
            Findings: ordered.Take(MaxFindings).Select(ClipboardFindingItem.From).ToList(),
            RiskBand: risk.Band,
            RiskReasons: risk.Reasons.Select(r => new ClipboardRiskReasonItem(r.Code, r.Points)).ToList(),
            Decision: decision,
            DecisionReason: decisionReason,
            DestinationCategory: paste ? ClipboardApplications.CategoryOf(destinationProcess) : null,
            PasteMethod: paste ? pasteMethod : null,
            PolicyHash: TextLimits.Cap(policyHash, 128),
            ContentMeta: meta);
    }

    public static ClipboardEventItem Copy(TextFinding f, TextFindingProvenance p, string? fileName = null) =>
        Build(ClipboardEventType.Copy, f, p, fileName, destinationProcess: null, destinationLabel: null);

    // blocked: the paste was intercepted (paste_blocked); otherwise it went
    // through (paste). Only PII findings describe a sensitive paste.
    public static ClipboardEventItem Paste(TextFinding f, TextFindingProvenance p, bool blocked, string destinationProcess, string? destinationLabel)
    {
        if (f.FindingKind != TextFindingKind.Pii)
        {
            throw new ArgumentException("Paste events carry PII findings only.", nameof(f));
        }
        ArgumentException.ThrowIfNullOrEmpty(destinationProcess);
        return Build(blocked ? ClipboardEventType.PasteBlocked : ClipboardEventType.Paste, f, p, fileName: null,
            destinationProcess, destinationLabel);
    }

    private static ClipboardEventItem Build(
        string eventType, TextFinding f, TextFindingProvenance p, string? fileName, string? destinationProcess, string? destinationLabel)
    {
        string contentKind = ClipboardContentKind.Text;
        if (fileName is not null)
        {
            if (f.FindingKind != TextFindingKind.Pii)
            {
                throw new ArgumentException("File findings are PII findings.", nameof(f));
            }
            // Base name only -- the path never leaves the endpoint.
            fileName = TextLimits.Cap(Path.GetFileName(fileName), TextLimits.MaxFileName);
            contentKind = ClipboardContentKind.Files;
        }

        return new ClipboardEventItem(
            eventType, contentKind, f.FindingKind, f.DetectionType, f.RuleName, f.MaskedValue, f.Confidence, f.RiskScore,
            f.HasChecksum, f.ChecksumValid, f.Host, f.MatchType, f.BlocklistSource, f.MatchedBrand,
            fileName,
            TextLimits.Cap(destinationProcess, TextLimits.MaxProcessName),
            TextLimits.Cap(destinationLabel, TextLimits.MaxLabel),
            p.WindowsSessionId,
            TextLimits.Cap(p.UserName, TextLimits.MaxUserName),
            p.PolicyId,
            p.OccurredAt.ToString("O"));
    }
}

public static class ClipboardDecisions
{
    public const string Logged = "logged";   // copy reported
    public const string Allowed = "allowed"; // paste went through, reported
    public const string Blocked = "blocked"; // paste intercepted
}

// restricted: secrets, credentials, payment data, authentication codes.
// confidential: identity data, sensitive files. internal: anything else
// reported (suspicious URLs, images).
public static class ClipboardSensitivityLevels
{
    public const string Restricted = "restricted";
    public const string Confidential = "confidential";
    public const string Internal = "internal";

    public static string Of(IEnumerable<ClipboardFinding> findings)
    {
        var categories = findings.Select(f => f.Category).ToHashSet(StringComparer.Ordinal);
        if (categories.Overlaps(new[] { ClipboardCategories.Secrets, ClipboardCategories.Credentials, ClipboardCategories.Financial, ClipboardCategories.Authentication }))
            return Restricted;
        if (categories.Overlaps(new[] { ClipboardCategories.Identity, ClipboardCategories.Files }))
            return Confidential;
        return Internal;
    }
}

public record ClipboardFindingItem(
    [property: JsonPropertyName("detector")] string Detector,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("masked_value")] string MaskedValue,
    [property: JsonPropertyName("reason")] string Reason)
{
    public const int MaxMaskedValue = 128;
    public const int MaxReason = 160;

    public static ClipboardFindingItem From(ClipboardFinding f) => new(
        f.Detector, f.Category, Math.Round(Math.Clamp(f.Confidence, 0, 1), 2),
        TextLimits.Cap(f.MaskedValue, MaxMaskedValue) ?? "****",
        TextLimits.Cap(f.Reason, MaxReason) ?? "match");
}

public record ClipboardRiskReasonItem(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("points")] int Points);

// What was on the clipboard, without content.
public record ClipboardContentMeta(
    [property: JsonPropertyName("size_chars")] int SizeChars,
    [property: JsonPropertyName("truncated")] bool Truncated,
    [property: JsonPropertyName("text_source")] string? TextSource,
    [property: JsonPropertyName("extraction_status")] string ExtractionStatus,
    [property: JsonPropertyName("format_count")] int FormatCount,
    [property: JsonPropertyName("has_html")] bool HasHtml,
    [property: JsonPropertyName("has_rtf")] bool HasRtf,
    [property: JsonPropertyName("file_count")] int FileCount,
    [property: JsonPropertyName("file_extensions")] List<string>? FileExtensions,
    [property: JsonPropertyName("file_names")] List<string>? FileNames,
    [property: JsonPropertyName("image_format")] string? ImageFormat,
    [property: JsonPropertyName("image_width")] int? ImageWidth,
    [property: JsonPropertyName("image_height")] int? ImageHeight,
    [property: JsonPropertyName("image_bytes")] long? ImageBytes)
{
    public const int MaxFileEntries = 32;

    public static ClipboardContentMeta From(ClipboardChanged message, bool includeFileNames)
    {
        var f = message.Formats ?? new ClipboardFormatInfo(HasUnicodeText: message.Text is not null, HasFiles: message.Files is not null,
            TextSource: message.Text is not null ? "unicode" : null);
        var files = message.Files ?? new List<string>();
        var extensions = files
            .Select(n => Path.GetExtension(n).TrimStart('.').ToLowerInvariant())
            .Select(e => e.Length is > 0 and <= 16 && e.All(char.IsAsciiLetterOrDigit) ? e : "(none)")
            .Distinct(StringComparer.Ordinal).OrderBy(e => e, StringComparer.Ordinal).Take(MaxFileEntries).ToList();
        return new ClipboardContentMeta(
            message.Text?.Length ?? 0,
            message.TextTruncated,
            f.TextSource,
            f.ExtractionStatus,
            f.FormatCount,
            f.HasHtml,
            f.HasRtf,
            files.Count,
            files.Count > 0 ? extensions : null,
            includeFileNames && files.Count > 0 ? files.Take(MaxFileEntries).Select(n => TextLimits.Cap(n, TextLimits.MaxFileName)!).ToList() : null,
            f.ImageFormat,
            f.ImageWidth,
            f.ImageHeight,
            f.ImageBytes);
    }
}

public record ScreenTextEventItem(
    [property: JsonPropertyName("finding_kind")] string FindingKind,
    [property: JsonPropertyName("detection_type")] string? DetectionType,
    [property: JsonPropertyName("rule_name")] string? RuleName,
    [property: JsonPropertyName("masked_value")] string? MaskedValue,
    [property: JsonPropertyName("confidence")] double? Confidence,
    [property: JsonPropertyName("risk_score")] int? RiskScore,
    [property: JsonPropertyName("has_checksum")] bool HasChecksum,
    [property: JsonPropertyName("checksum_valid")] bool ChecksumValid,
    [property: JsonPropertyName("host")] string? Host,
    [property: JsonPropertyName("match_type")] PhishingUrlMatchType? MatchType,
    [property: JsonPropertyName("blocklist_source")] string? BlocklistSource,
    [property: JsonPropertyName("matched_brand")] string? MatchedBrand,
    [property: JsonPropertyName("foreground_process")] string? ForegroundProcess,
    [property: JsonPropertyName("windows_session_id")] int? WindowsSessionId,
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("policy_id")] string? PolicyId,
    [property: JsonPropertyName("occurred_at")] string OccurredAt)
{
    public static ScreenTextEventItem Create(TextFinding f, TextFindingProvenance p, string? foregroundProcess) => new(
        f.FindingKind, f.DetectionType, f.RuleName, f.MaskedValue, f.Confidence, f.RiskScore,
        f.HasChecksum, f.ChecksumValid, f.Host, f.MatchType, f.BlocklistSource, f.MatchedBrand,
        TextLimits.Cap(foregroundProcess, TextLimits.MaxProcessName),
        p.WindowsSessionId,
        TextLimits.Cap(p.UserName, TextLimits.MaxUserName),
        p.PolicyId,
        p.OccurredAt.ToString("O"));
}

public record ClipboardEventBatchRequest(
    [property: JsonPropertyName("events")] List<ClipboardEventItem> Events);

public record ScreenTextEventBatchRequest(
    [property: JsonPropertyName("events")] List<ScreenTextEventItem> Events);

public record TextFindingEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);

public static class TextLimits
{
    public const int MaxFileName = 260;
    public const int MaxProcessName = 260;
    public const int MaxLabel = 100;
    public const int MaxUserName = 256;

    // Empty becomes null (the manager rejects empty strings); never splits a
    // surrogate pair.
    public static string? Cap(string? value, int max)
    {
        if (string.IsNullOrEmpty(value))
        {
            return null;
        }
        if (value.Length <= max)
        {
            return value;
        }
        var keep = char.IsHighSurrogate(value[max - 1]) ? max - 1 : max;
        return value[..keep];
    }
}
