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
// Both are trailing and optional so events queued on disk by an older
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
    [property: JsonPropertyName("user_name")] string? UserName = null);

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
