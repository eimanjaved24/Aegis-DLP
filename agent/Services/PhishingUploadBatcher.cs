using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Turns the oldest queued phishing events into an upload batch that the
// manager can always accept.
//
// Why this exists: the manager parses request bodies with express.json()'s
// default 100 KB limit (manager/server/src/index.js), and a queued event's
// URL is whatever was in the browser's address bar -- unbounded, and
// JSON-escaped on the way out ('&' becomes \u0026). Measured with the same
// serializer the upload uses, 200 events already exceed 100 KB at ~150-char
// URLs, and one event with a very long URL exceeds it on its own. The server
// answers 413, the flush retries the same oldest batch forever, and the
// queue never drains. So the agent, not a raised server limit, keeps every
// request small:
//   * each uploaded event's free-text fields are capped (URL, host, notes),
//     with the truncation recorded in notes, so one event can never be
//     larger than a fraction of the budget -- even with worst-case escaping;
//   * a batch is filled with the oldest events only while the serialized
//     request stays within MaxRequestBytes, well under the server's limit.
// The batch is always the first N queued events, in order, so the caller's
// RemoveFlushed(batch.Count) still drops exactly what was sent. Only the
// upload copy is capped -- the encrypted local queue keeps what was queued.
internal static class PhishingUploadBatcher
{
    // Headroom under express.json()'s 100 KB (102,400-byte) default.
    public const int MaxRequestBytes = 64 * 1024;

    public const int MaxUrlChars = 2048;
    public const int MaxHostChars = 1024;
    public const int MaxNotesChars = 1024;

    // Same options JsonContent.Create uses (ManagerApiClient's upload), so
    // the sizes measured here are the sizes actually sent.
    private static readonly JsonSerializerOptions UploadJsonOptions = new(JsonSerializerDefaults.Web);

    // {"events":[ ... ]}
    private static readonly int EnvelopeBytes =
        JsonSerializer.SerializeToUtf8Bytes(new PhishingUrlEventBatchRequest(new List<PhishingUrlEventItem>()), UploadJsonOptions).Length;

    public static PhishingUrlEventItem ForUpload(PhishingUrlEventItem item)
    {
        var truncated = new List<string>();
        var url = item.Url is null ? null : Cap(item.Url, MaxUrlChars, "URL", truncated);
        var host = Cap(item.Host, MaxHostChars, "host", truncated);
        if (truncated.Count == 0 && item.Notes.Length <= MaxNotesChars)
        {
            return item;
        }

        // The marker must survive the notes cap, so the original notes give
        // way to it -- a long host (e.g. a deep subdomain chain) is quoted
        // in full by the detector's notes and can push them past the cap.
        var marker = Marker(truncated);
        var notes = item.Notes;
        if (notes.Length + marker.Length > MaxNotesChars)
        {
            // Measured with the widest possible count first; the real count
            // has no more digits, so the final marker is never longer.
            truncated.Add($"notes {MaxNotesChars} of {notes.Length} chars kept");
            var keep = SafeLength(notes, MaxNotesChars - Marker(truncated).Length);
            truncated[^1] = $"notes {keep} of {notes.Length} chars kept";
            marker = Marker(truncated);
            notes = notes[..keep];
        }

        return item with { Url = url, Host = host, Notes = notes + marker };
    }

    private static string Marker(List<string> truncated) =>
        truncated.Count == 0 ? "" : $" [{string.Join("; ", truncated)} truncated for upload]";

    // Never split a surrogate pair: a lone high surrogate is invalid UTF-16.
    private static int SafeLength(string value, int max) =>
        char.IsHighSurrogate(value[max - 1]) ? max - 1 : max;

    private static string Cap(string value, int max, string label, List<string> truncated)
    {
        if (value.Length <= max)
        {
            return value;
        }
        var keep = SafeLength(value, max);
        truncated.Add($"{label} {keep} of {value.Length} chars kept");
        return value[..keep];
    }

    // Returns upload-ready copies of the longest prefix of `oldestFirst` whose
    // serialized request fits in maxRequestBytes. Always includes the first
    // event when there is one (ForUpload keeps any single event far below the
    // budget), so a non-empty queue always makes progress.
    public static List<PhishingUrlEventItem> TakeBatch(IReadOnlyList<PhishingUrlEventItem> oldestFirst, int maxRequestBytes = MaxRequestBytes)
    {
        var batch = new List<PhishingUrlEventItem>(oldestFirst.Count);
        var size = EnvelopeBytes;

        foreach (var queued in oldestFirst)
        {
            var item = ForUpload(queued);
            var itemBytes = JsonSerializer.SerializeToUtf8Bytes(item, UploadJsonOptions).Length + (batch.Count > 0 ? 1 : 0); // + ','
            if (batch.Count > 0 && size + itemBytes > maxRequestBytes)
            {
                break;
            }
            batch.Add(item);
            size += itemBytes;
        }

        return batch;
    }
}
