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
    [property: JsonPropertyName("occurred_at")] string OccurredAt)
{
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
