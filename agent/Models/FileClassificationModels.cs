using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One completed PII discovery scan of one file, summarized as a sensitivity
// level (see FileClassifier) -- sent to POST /api/agents/file-classifications
// (manager migration 0033) whether or not anything was found, which is what
// lets the console tell "scanned, clean" from "never scanned". Metadata
// only: no matched values, no content.
//
// ScanTrigger: "on_change" (a file create/modify/rename into a scanned
// extension) or "on_demand" (an admin's force_scan, see OnDemandFileScanner).
public record FileClassificationItem(
    [property: JsonPropertyName("file_path")] string FilePath,
    [property: JsonPropertyName("file_name")] string FileName,
    [property: JsonPropertyName("extension")] string? Extension,
    [property: JsonPropertyName("location_type")] string LocationType,
    [property: JsonPropertyName("classification")] string Classification,
    [property: JsonPropertyName("finding_count")] int FindingCount,
    [property: JsonPropertyName("max_risk_score")] int? MaxRiskScore,
    [property: JsonPropertyName("bulk")] bool Bulk,
    [property: JsonPropertyName("policy_id")] string? PolicyId,
    [property: JsonPropertyName("scan_trigger")] string ScanTrigger,
    [property: JsonPropertyName("content_source")] string? ContentSource,
    [property: JsonPropertyName("classified_at")] string ClassifiedAt);

public record FileClassificationBatchRequest(
    [property: JsonPropertyName("classifications")] List<FileClassificationItem> Classifications);

public record FileClassificationBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
