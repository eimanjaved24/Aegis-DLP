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
    [property: JsonPropertyName("corroborating_domain")] string? CorroboratingDomain = null);

public record BrowserUploadEventBatchRequest(
    [property: JsonPropertyName("events")] List<BrowserUploadEventItem> Events);

public record BrowserUploadEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);