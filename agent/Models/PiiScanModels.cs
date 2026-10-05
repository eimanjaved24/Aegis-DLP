using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One PII/sensitive-data detection result from a policy-gated file scan --
// queued locally (see PiiScanEventQueue,
// %ProgramData%\EndpointDLP\pii-scan-events-queue.jsonl) and sent to the
// manager. masked_value is exactly what PiiDiscoveryDetector produced --
// this record is only ever built from a DetectionMatch, so there is no
// code path where raw sensitive text reaches this type. Mirrors
// pii_scan_events' columns (migration 0022) field-for-field.
public record PiiScanEventItem(
    [property: JsonPropertyName("detection_type")] string DetectionType,
    // Set only for custom_regex/custom_keyword matches -- which
    // admin-defined rule fired. Null for every built-in detector type.
    [property: JsonPropertyName("rule_name")] string? RuleName,
    [property: JsonPropertyName("masked_value")] string MaskedValue,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("risk_score")] int RiskScore,
    [property: JsonPropertyName("has_checksum")] bool HasChecksum,
    [property: JsonPropertyName("checksum_valid")] bool ChecksumValid,
    [property: JsonPropertyName("file_path")] string FilePath,
    [property: JsonPropertyName("file_name")] string FileName,
    [property: JsonPropertyName("extension")] string? Extension,
    [property: JsonPropertyName("location_type")] string LocationType,
    // Which policy's discovery_config enabled the scan that produced this
    // result -- lets the manager stamp incidents.policy_id (migration
    // 0022's trigger reads this straight through), matching how other
    // sources could in principle do the same but currently don't (see
    // migration 0013's note on policy_id being reserved/unused there).
    [property: JsonPropertyName("policy_id")] string PolicyId,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    // Where the scanned text came from: "text" (read as-is) or the document
    // extractor -- "docx", "xlsx", "pdf" (migration 0030). Trailing and
    // optional so detections queued by an older agent still deserialize.
    [property: JsonPropertyName("content_source")] string? ContentSource = null,
    // "on_change" or "on_demand" (manager migration 0033) -- see
    // FileClassificationItem.ScanTrigger. Null only from older agent builds.
    [property: JsonPropertyName("scan_trigger")] string? ScanTrigger = null,
    // Idempotency key, generated once when the event is queued (manager
    // migration 0034: unique on pii_scan_events.event_id). A batch the
    // manager stored but whose response never arrived is re-sent by the
    // next flush; the manager skips the rows it already has, so a retry
    // can never create a second incident/alert. Null only for events
    // queued by an older agent build.
    [property: JsonPropertyName("event_id")] string? EventId = null);

public record PiiScanEventBatchRequest(
    [property: JsonPropertyName("events")] List<PiiScanEventItem> Events);

public record PiiScanEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);