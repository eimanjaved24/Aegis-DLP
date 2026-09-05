using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointDlp.Agent.Models;

// How a URL was flagged -- see PhishingUrlReputationChecker. Serialized as
// lowercase text, same "plain string over enum-in-Postgres" convention as
// BrowserUploadConfidence/file_events.event_type, so the manager side is a
// plain check constraint (see migration 0021) rather than a Postgres enum.
[JsonConverter(typeof(PhishingUrlMatchTypeJsonConverter))]
public enum PhishingUrlMatchType
{
    Blocklist,
    Typosquat,
}

public sealed class PhishingUrlMatchTypeJsonConverter : JsonConverter<PhishingUrlMatchType>
{
    public override PhishingUrlMatchType Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.GetString()?.ToLowerInvariant() switch
        {
            "blocklist" => PhishingUrlMatchType.Blocklist,
            "typosquat" => PhishingUrlMatchType.Typosquat,
            var other => throw new JsonException($"Unrecognized PhishingUrlMatchType value: '{other}'."),
        };

    public override void Write(Utf8JsonWriter writer, PhishingUrlMatchType value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value switch
        {
            PhishingUrlMatchType.Blocklist => "blocklist",
            PhishingUrlMatchType.Typosquat => "typosquat",
            _ => throw new JsonException($"Unrecognized PhishingUrlMatchType value: '{value}'."),
        });
}

// One flagged-URL detection event, as both queued locally (see
// PhishingUrlEventQueue, %ProgramData%\EndpointDLP\phishing-url-events-
// queue.jsonl) and sent to the manager. Unlike BrowserUploadEventItem,
// every row here already passed a positive reputation/heuristic check
// client-side (see PhishingUrlDetector) -- there is no "low confidence,
// log anyway" tier; if it's queued at all, it was flagged. This is
// detection/logging only and is never used to block navigation -- see the
// root README's phishing-detection section before treating a match here
// as a confirmed-malicious verdict rather than a heuristic/blocklist hit.
public record PhishingUrlEventItem(
    [property: JsonPropertyName("url")] string Url,
    [property: JsonPropertyName("host")] string Host,
    [property: JsonPropertyName("browser_process_name")] string BrowserProcessName,
    [property: JsonPropertyName("browser_process_id")] int BrowserProcessId,
    [property: JsonPropertyName("match_type")] PhishingUrlMatchType MatchType,
    // Populated only for MatchType.Blocklist -- which feed produced the
    // hit (currently always "urlhaus"; kept as a field rather than a fixed
    // string so a second feed source can be added later without a wire
    // format change).
    [property: JsonPropertyName("blocklist_source")] string? BlocklistSource,
    // Populated only for MatchType.Typosquat -- which known brand domain
    // TyposquatHeuristic matched this host against.
    [property: JsonPropertyName("matched_brand")] string? MatchedBrand,
    [property: JsonPropertyName("notes")] string Notes,
    [property: JsonPropertyName("occurred_at")] string OccurredAt);

public record PhishingUrlEventBatchRequest(
    [property: JsonPropertyName("events")] List<PhishingUrlEventItem> Events);

public record PhishingUrlEventBatchResponse(
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("inserted")] int Inserted);
