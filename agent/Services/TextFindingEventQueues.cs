using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services;

// Offline-safe local queues for clipboard and screen-text findings, at
// %ProgramData%\EndpointDLP\clipboard-events-queue.jsonl and
// screen-text-events-queue.jsonl. Same append / peek / remove-on-success
// design and the same one-DPAPI-envelope-per-line encryption as
// PiiScanEventQueue. What sits in them is only what is uploaded anyway --
// masked detector values and URL hosts -- never clipboard or OCR text.
//
// One shared base rather than two copies of PiiScanEventQueue: these two
// are new, have identical semantics, and never existed in plaintext, so
// they need none of the legacy-plaintext migration the older queues carry.
public abstract class EncryptedEventQueue<T> where T : class
{
    private readonly object _lock = new();
    private readonly ISecureFileStore _store;
    private readonly string _queuePath;

    protected EncryptedEventQueue(string fileName, string? configDir, ISecureFileStore? secureFileStore)
    {
        var dir = configDir ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "EndpointDLP");
        _queuePath = Path.Combine(dir, fileName);
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
    }

    // Throws (SecureStorageException/IOException) and writes nothing when
    // encryption or the disk fails -- never a plaintext fallback.
    public void Enqueue(T item)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(item);
        lock (_lock)
        {
            _store.AppendEncryptedLine(_queuePath, bytes);
        }
    }

    public List<T> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<T>(Math.Max(0, maxCount));
            foreach (var bytes in _store.ReadDecryptedLines(_queuePath, maxCount))
            {
                if (result.Count >= maxCount)
                {
                    break;
                }
                try
                {
                    if (JsonSerializer.Deserialize<T>(bytes) is { } item)
                    {
                        result.Add(item);
                    }
                }
                catch (JsonException)
                {
                    // One corrupt line must not poison the queue.
                }
            }
            return result;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock)
        {
            _store.RemoveLines(_queuePath, count);
        }
    }

    public int Count()
    {
        lock (_lock)
        {
            return _store.CountLines(_queuePath);
        }
    }
}

public sealed class ClipboardEventQueue : EncryptedEventQueue<ClipboardEventItem>
{
    public const string FileName = "clipboard-events-queue.jsonl";

    // configDir is for tests; DI supplies the real ISecureFileStore.
    public ClipboardEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null)
        : base(FileName, configDir, secureFileStore) { }
}

public sealed class ScreenTextEventQueue : EncryptedEventQueue<ScreenTextEventItem>
{
    public const string FileName = "screen-text-events-queue.jsonl";

    public ScreenTextEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null)
        : base(FileName, configDir, secureFileStore) { }
}

// Size-bounded upload batch: the longest prefix of the oldest queued events
// whose serialized request stays under MaxRequestBytes, well below the
// manager's 100 KB express.json() limit (see PhishingUploadBatcher for the
// failure this prevents). Every field of these events is already capped at
// construction (TextFindingModels), so one event is always far below the
// budget and a non-empty queue always makes progress.
public static class TextFindingUploadBatcher
{
    public const int MaxRequestBytes = 64 * 1024;

    // The options JsonContent.Create uses, so measured size == sent size.
    private static readonly JsonSerializerOptions UploadJsonOptions = new(JsonSerializerDefaults.Web);

    private const int EnvelopeBytes = 13; // {"events":[]}

    public static List<T> TakeBatch<T>(IReadOnlyList<T> oldestFirst, int maxRequestBytes = MaxRequestBytes)
    {
        var batch = new List<T>(oldestFirst.Count);
        var size = EnvelopeBytes;
        foreach (var item in oldestFirst)
        {
            var itemBytes = JsonSerializer.SerializeToUtf8Bytes(item, UploadJsonOptions).Length + (batch.Count > 0 ? 1 : 0);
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
