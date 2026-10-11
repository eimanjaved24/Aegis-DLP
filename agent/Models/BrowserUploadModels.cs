using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// How sure BrowserUploadDetector is that a given event represents a real
// upload -- see BrowserUploadDetector.cs for what each tier actually means
// and how it's derived. Serialized as lowercase text ("low"/"medium"/
// "high"), same convention as event_type/location_type on FileEventItem,
// so the manager side can use a plain Postgres check constraint (see
// migration 0009) instead of a Postgres enum type.
[JsonConverter(typeof(BrowserUploadConfidenceJsonConverter))]
public enum BrowserUploadConfidence
{
    Low,
    Medium,
    High,
}

// A hand-written converter rather than the built-in JsonStringEnumConverter
// with a naming policy: JsonConverterAttribute only ever invokes a
// converter's parameterless constructor, so there's no way to pass a
// JsonNamingPolicy through the attribute -- this is the simplest way to get
// a stable, explicit "low"/"medium"/"high" wire format without also having
// to remember to configure a naming policy on every JsonSerializerOptions
// instance that touches this type (ManagerApiClient's, and any future one).
public sealed class BrowserUploadConfidenceJsonConverter : JsonConverter<BrowserUploadConfidence>
{
    public override BrowserUploadConfidence Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.GetString()?.ToLowerInvariant() switch
        {
            "low" => BrowserUploadConfidence.Low,
            "medium" => BrowserUploadConfidence.Medium,
            "high" => BrowserUploadConfidence.High,
            var other => throw new JsonException($"Unrecognized BrowserUploadConfidence value: '{other}'."),
        };

    public override void Write(Utf8JsonWriter writer, BrowserUploadConfidence value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value switch
        {
            BrowserUploadConfidence.Low => "low",
            BrowserUploadConfidence.Medium => "medium",
            BrowserUploadConfidence.High => "high",
            _ => throw new JsonException($"Unrecognized BrowserUploadConfidence value: '{value}'."),
        });
}

// One normalized browser-upload detection event, as both queued locally
// (see BrowserUploadEventQueue, %ProgramData%\EndpointDLP\
// browser-upload-events-queue.jsonl) and sent to the manager. This is
// DETECTION/LOGGING ONLY -- see BrowserUploadDetector.cs and the root
// README's "8. Browser upload detection" section before treating any of
// this as confirmed fact. Notes is required (not optional) on purpose: a
// bare confidence tier without a reason is exactly the kind of
// overclaiming this milestone is trying to avoid.
public record BrowserUploadEventItem(
    [property: JsonPropertyName("browser_process_name")] string BrowserProcessName,
    [property: JsonPropertyName("browser_process_id")] int BrowserProcessId,
    [property: JsonPropertyName("selected_file_path")] string? SelectedFilePath,
    [property: JsonPropertyName("selected_file_name")] string? SelectedFileName,
    [property: JsonPropertyName("selected_file_extension")] string? SelectedFileExtension,
    [property: JsonPropertyName("confidence")] BrowserUploadConfidence Confidence,
    [property: JsonPropertyName("notes")] string Notes,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    // Destination host (e.g. "drive.google.com") read from the browser's
    // address bar (see BrowserAddressBarReader) at the moment the dialog
    // closed, when that host matched UploadDomainMatchlist -- null
    // whenever no address bar could be read or its host didn't match (see
    // UploadDomainMatchlist's remarks on staying narrow). Only ever set
    // together with Confidence being High -- see
    // BrowserUploadDetector.OnDetection. Previously sourced from
    // DnsQueryMonitor's ETW-based DNS correlation; see that file's header
    // for why it was replaced.
    [property: JsonPropertyName("corroborating_domain")] string? CorroboratingDomain = null)
{
    // ---- Phase 1 browser upload security (manager migration 0041) ----
    // Everything below is null on events queued by an agent from before
    // Phase 1 (the queue file survives upgrades), and the manager accepts
    // those as legacy rows. A Phase 1 event always sets EventId and
    // SchemaVersion and every field below -- see BrowserUploadSecurity.cs.

    [JsonPropertyName("event_id")] public string? EventId { get; init; }
    [JsonPropertyName("schema_version")] public int? SchemaVersion { get; init; }
    [JsonPropertyName("browser_family")] public string? BrowserFamily { get; init; }

    // What was actually observed (BrowserUploadEvidence). Never contains
    // "upload_confirmed": nothing in this agent observes an upload complete.
    [JsonPropertyName("evidence")] public List<string>? Evidence { get; init; }
    [JsonPropertyName("upload_status")] public string? UploadStatus { get; init; }

    // Host only (scheme, path, query and fragment are never sent).
    [JsonPropertyName("destination_host")] public string? DestinationHost { get; init; }
    [JsonPropertyName("destination_source")] public string? DestinationSource { get; init; }
    [JsonPropertyName("destination_confidence")] public string? DestinationConfidence { get; init; }
    [JsonPropertyName("destination_category")] public string? DestinationCategory { get; init; }

    // File metadata. The full path stays on the endpoint unless
    // AgentOptions.BrowserUploadReportFullPath is set; path_hash lets the
    // same file be correlated across events without it.
    [JsonPropertyName("path_hash")] public string? PathHash { get; init; }
    [JsonPropertyName("file_location")] public string? FileLocation { get; init; }
    [JsonPropertyName("file_size")] public long? FileSize { get; init; }
    [JsonPropertyName("file_modified_at")] public string? FileModifiedAt { get; init; }
    [JsonPropertyName("detected_format")] public string? DetectedFormat { get; init; }
    [JsonPropertyName("file_category")] public string? FileCategory { get; init; }
    [JsonPropertyName("file_category_source")] public string? FileCategorySource { get; init; }
    [JsonPropertyName("extension_mismatch")] public bool? ExtensionMismatch { get; init; }
    [JsonPropertyName("monitored_extension")] public bool? MonitoredExtension { get; init; }
    [JsonPropertyName("is_link")] public bool? IsLink { get; init; }
    [JsonPropertyName("metadata_status")] public string? MetadataStatus { get; init; }

    [JsonPropertyName("hash_algorithm")] public string? HashAlgorithm { get; init; }
    [JsonPropertyName("sha256")] public string? Sha256 { get; init; }
    [JsonPropertyName("hash_status")] public string? HashStatus { get; init; }
    [JsonPropertyName("hash_skip_reason")] public string? HashSkipReason { get; init; }

    [JsonPropertyName("content_scan_status")] public string? ContentScanStatus { get; init; }
    [JsonPropertyName("content_scan_detail")] public string? ContentScanDetail { get; init; }
    [JsonPropertyName("content_source")] public string? ContentSource { get; init; }
    [JsonPropertyName("scan_attempts")] public int? ScanAttempts { get; init; }
    [JsonPropertyName("scanned_at")] public string? ScannedAt { get; init; }

    [JsonPropertyName("classification")] public string? Classification { get; init; }
    [JsonPropertyName("classification_basis")] public string? ClassificationBasis { get; init; }
    [JsonPropertyName("classification_evidence")] public List<string>? ClassificationEvidence { get; init; }

    // Categories and counts only -- never a value, masked or not.
    [JsonPropertyName("pii_scan_status")] public string? PiiScanStatus { get; init; }
    [JsonPropertyName("pii_findings")] public List<BrowserUploadPiiFinding>? PiiFindings { get; init; }
    [JsonPropertyName("pii_total")] public int? PiiTotal { get; init; }

    [JsonPropertyName("policy_source")] public string? PolicySource { get; init; }
    [JsonPropertyName("policy_id")] public string? PolicyId { get; init; }
    [JsonPropertyName("policy_version")] public string? PolicyVersion { get; init; }
    [JsonPropertyName("policy_hash")] public string? PolicyHash { get; init; }
    [JsonPropertyName("configured_action")] public string? ConfiguredAction { get; init; }
    // What the policy recommends (allow / warn / block) ...
    [JsonPropertyName("policy_decision")] public string? PolicyDecision { get; init; }
    [JsonPropertyName("decision_reason")] public string? DecisionReason { get; init; }
    [JsonPropertyName("matched_rule")] public string? MatchedRule { get; init; }
    // ... what Phase 1 actually did (monitor / warn -- never block) ...
    [JsonPropertyName("effective_action")] public string? EffectiveAction { get; init; }
    // ... and whether anything was enforced: not_requested, or
    // block_not_supported when the policy decision was block.
    [JsonPropertyName("enforcement_status")] public string? EnforcementStatus { get; init; }
    [JsonPropertyName("evaluated_at")] public string? EvaluatedAt { get; init; }

    [JsonPropertyName("risk_score")] public int? RiskScore { get; init; }
    [JsonPropertyName("risk_band")] public string? RiskBand { get; init; }
    [JsonPropertyName("risk_factors")] public List<BrowserUploadRiskFactor>? RiskFactors { get; init; }
    [JsonPropertyName("alert")] public bool? Alert { get; init; }
}

public record BrowserUploadPiiFinding(
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("count")] int Count,
    [property: JsonPropertyName("max_confidence")] double MaxConfidence);

public record BrowserUploadRiskFactor(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("points")] int Points,
    [property: JsonPropertyName("description")] string Description);

public record BrowserUploadEventBatchRequest(
    [property: JsonPropertyName("events")] List<BrowserUploadEventItem> Events);

public record BrowserUploadEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);