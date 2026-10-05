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

public record PrintEventItem(
    [property: JsonPropertyName("outcome")] string Outcome,
    [property: JsonPropertyName("document_name")] string? DocumentName,
    [property: JsonPropertyName("printer_name")] string PrinterName,
    [property: JsonPropertyName("user_name")] string? UserName,
    [property: JsonPropertyName("page_count")] int? PageCount,
    [property: JsonPropertyName("occurred_at")] string OccurredAt);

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
