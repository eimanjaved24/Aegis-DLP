using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// One normalized file activity event, as both queued locally (see
// FileEventQueue, %ProgramData%\EndpointDLP\file-events-queue.jsonl) and
// sent to the manager. EventType is one of "create"/"delete"/"rename"/
// "modify"/"move" -- see FileActivityWatcher for how each is derived from
// the underlying FileSystemWatcher events, and the root README for which
// of these are reliably distinguishable vs. approximated.
//
// OldPath: the file's path before a rename/move -- only ever set from a
// real Windows rename notification (RenamedEventArgs.OldFullPath), null
// for every other event type and never inferred.
//
// UserName: the Windows console user ("DOMAIN\user", same
// LoggedInUserResolver value the endpoint's logged_in_user comes from)
// the watcher attributes the activity to -- see FileActivityWatcher for
// exactly how, and why that is attribution, not proof of who acted.
//
// FileHash: SHA-256 of the file's bytes, as 64 lowercase hex characters
// (see FileContentHasher), taken when the event is recorded -- for a
// modify, when the debounced event is emitted. Null for a delete, and
// whenever the file couldn't be hashed (gone, locked, over
// AgentOptions.FileHashMaxFileSizeBytes, changed while being read) --
// never a partial or guessed value. Metadata only, never file content.
//
// DetectedFileType: the file's type as identified from its bytes (see
// FileTypeDetector -- e.g. "exe" for a renamed executable whose Extension
// says "txt"), taken alongside FileHash. Extension is unchanged and still
// recorded. "unknown" = inspected but unrecognized; null = not inspected
// (a delete, an older agent, or the file couldn't be read).
//
// These, and FileCreatedAt / HashSkipReason below, are trailing and
// optional so events queued on disk by an older
// agent build (which lack them) still deserialize, as null.
public record FileEventItem(
    [property: JsonPropertyName("event_type")] string EventType,
    [property: JsonPropertyName("file_path")] string FilePath,
    [property: JsonPropertyName("file_name")] string FileName,
    [property: JsonPropertyName("extension")] string? Extension,
    [property: JsonPropertyName("location_type")] string LocationType,
    [property: JsonPropertyName("file_size_bytes")] long? FileSizeBytes,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    [property: JsonPropertyName("old_path")] string? OldPath = null,
    [property: JsonPropertyName("user_name")] string? UserName = null,
    [property: JsonPropertyName("file_hash")] string? FileHash = null,
    [property: JsonPropertyName("detected_file_type")] string? DetectedFileType = null,
    // The file's own creation time (NTFS), on create events only -- move
    // evidence for the manager (migration 0032): a file moved within a
    // volume keeps it, a newly written or copied file gets a fresh one.
    [property: JsonPropertyName("file_created_at")] string? FileCreatedAt = null,
    // Why FileHash is null on a non-delete event (HashSkipCodes); null when
    // hashed, and always on deletes (nothing left to hash).
    [property: JsonPropertyName("hash_skip_reason")] string? HashSkipReason = null);

// One print job, reported once (see PrintJobProcessor). The first six
// fields are the original (pre-0038) shape; everything after them is print
// security (migration 0038) and is null only in events queued by an older
// agent build. Findings carry masked values only -- never document text.
public record PrintEventItem(
    [property: JsonPropertyName("outcome")] string Outcome,
    [property: JsonPropertyName("document_name")] string? DocumentName,
    [property: JsonPropertyName("printer_name")] string PrinterName,
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("page_count")] int? PageCount,
    [property: JsonPropertyName("occurred_at")] string OccurredAt,
    [property: JsonPropertyName("event_id")] string? EventId = null,
    [property: JsonPropertyName("job_key")] string? JobKey = null,
    [property: JsonPropertyName("job_id")] long? JobId = null,
    [property: JsonPropertyName("lifecycle")] string? Lifecycle = null,
    [property: JsonPropertyName("decision")] string? Decision = null,
    [property: JsonPropertyName("decision_reason")] string? DecisionReason = null,
    [property: JsonPropertyName("matched_rule")] string? MatchedRule = null,
    [property: JsonPropertyName("would_block")] bool? WouldBlock = null,
    [property: JsonPropertyName("policy_source")] string? PolicySource = null,
    [property: JsonPropertyName("policy_hash")] string? PolicyHash = null,
    [property: JsonPropertyName("policy_id")] string? PolicyId = null,
    [property: JsonPropertyName("enforcement_result")] string? EnforcementResult = null,
    [property: JsonPropertyName("enforcement_detail")] string? EnforcementDetail = null,
    [property: JsonPropertyName("possible_leakage")] bool? PossibleLeakage = null,
    [property: JsonPropertyName("hold_result")] string? HoldResult = null,
    [property: JsonPropertyName("destination_type")] string? DestinationType = null,
    [property: JsonPropertyName("destination_confidence")] string? DestinationConfidence = null,
    [property: JsonPropertyName("destination_evidence")] string? DestinationEvidence = null,
    [property: JsonPropertyName("printer_meta")] PrintPrinterMeta? PrinterMeta = null,
    [property: JsonPropertyName("document_meta")] PrintDocumentMeta? DocumentMeta = null,
    [property: JsonPropertyName("user_context")] PrintUserContext? UserContext = null,
    [property: JsonPropertyName("inspection_status")] string? InspectionStatus = null,
    [property: JsonPropertyName("inspection_detail")] string? InspectionDetail = null,
    [property: JsonPropertyName("findings")] List<PrintFindingItem>? Findings = null,
    [property: JsonPropertyName("verdict")] string? Verdict = null,
    [property: JsonPropertyName("confidence")] double? Confidence = null,
    [property: JsonPropertyName("risk_score")] int? RiskScore = null,
    [property: JsonPropertyName("risk_band")] string? RiskBand = null,
    [property: JsonPropertyName("risk_reasons")] List<PrintRiskReasonItem>? RiskReasons = null,
    [property: JsonPropertyName("submitted_at")] string? SubmittedAt = null,
    [property: JsonPropertyName("observed_at")] string? ObservedAt = null)
{
    // Decision provenance (manager migration 0060; docs/CENTRAL_POLICY_EVALUATOR.md).
    // Only sent when the manager supplied a policy version.
    [JsonPropertyName("policy_version"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? PolicyVersion { get; init; }
    [JsonPropertyName("policy_content_hash"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyContentHash { get; init; }
    [JsonPropertyName("policy_decision_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? PolicyDecisionId { get; init; }
}

public record PrintPrinterMeta(
    [property: JsonPropertyName("printer_id")] string PrinterId,
    [property: JsonPropertyName("server_name")] string? ServerName,
    [property: JsonPropertyName("share_name")] string? ShareName,
    [property: JsonPropertyName("port_name")] string? PortName,
    [property: JsonPropertyName("port_monitor")] string? PortMonitor,
    [property: JsonPropertyName("driver_name")] string? DriverName,
    [property: JsonPropertyName("datatype")] string? Datatype,
    [property: JsonPropertyName("is_network")] bool IsNetwork,
    [property: JsonPropertyName("is_shared")] bool IsShared,
    [property: JsonPropertyName("is_local")] bool IsLocal,
    // PRINTER_ATTRIBUTE_QUEUED: printing starts only after the last page is
    // spooled -- the setting that gives enforcement the widest window.
    [property: JsonPropertyName("starts_after_last_page")] bool StartsAfterLastPage,
    [property: JsonPropertyName("metadata_status")] string MetadataStatus,
    [property: JsonPropertyName("metadata_error")] string? MetadataError);

public record PrintDocumentMeta(
    [property: JsonPropertyName("size_bytes")] long? SizeBytes,
    [property: JsonPropertyName("total_pages")] int? TotalPages,
    [property: JsonPropertyName("pages_printed")] int? PagesPrinted,
    [property: JsonPropertyName("copies")] int? Copies,
    [property: JsonPropertyName("datatype")] string? Datatype,
    [property: JsonPropertyName("spool_format")] string? SpoolFormat,
    // The spooler never reports the source file; it is not guessed from the title.
    [property: JsonPropertyName("source_path_status")] string SourcePathStatus,
    [property: JsonPropertyName("title_available")] bool TitleAvailable);

public record PrintUserContext(
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("submitting_machine")] string? SubmittingMachine,
    [property: JsonPropertyName("session_id")] int? SessionId,
    [property: JsonPropertyName("session_attribution")] string SessionAttribution,
    [property: JsonPropertyName("application")] string? Application,
    [property: JsonPropertyName("application_attribution")] string ApplicationAttribution);

public record PrintFindingItem(
    [property: JsonPropertyName("detector")] string Detector,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("confidence")] double Confidence,
    [property: JsonPropertyName("masked_value")] string MaskedValue,
    [property: JsonPropertyName("count")] int Count,
    [property: JsonPropertyName("reason")] string Reason);

public record PrintRiskReasonItem(
    [property: JsonPropertyName("code")] string Code,
    [property: JsonPropertyName("points")] int Points,
    [property: JsonPropertyName("description")] string Description);

public record PrintEventBatchRequest(
    [property: JsonPropertyName("events")] List<PrintEventItem> Events);

public record PrintEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);

public record FileEventBatchRequest(
    [property: JsonPropertyName("events")] List<FileEventItem> Events);

public record FileEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
