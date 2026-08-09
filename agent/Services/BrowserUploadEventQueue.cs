using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at
// %ProgramData%\EndpointDLP\browser-upload-events-queue.jsonl (one JSON
// object per line) -- same shape and same reasoning as FileEventQueue, kept
// as its own file/class rather than a shared generic queue so a bug in one
// detector's flush loop can't corrupt or block the other's backlog. See
// FileEventQueue.cs for the full "why a file and not an in-memory buffer"
// rationale; it applies unchanged here.
//
// Not safe for concurrent use from multiple threads calling Enqueue and
// PeekBatch/RemoveFlushed at the same time without external locking beyond
// what's here -- BrowserUploadDetector only ever touches this from its own
// single background loop plus the UI Automation event handlers it owns,
// which this class's internal lock serializes against each other.
public class BrowserUploadEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP");

    private string QueuePath => Path.Combine(_configDir, "browser-upload-events-queue.jsonl");

    public void Enqueue(BrowserUploadEventItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            File.AppendAllText(QueuePath, JsonSerializer.Serialize(item) + Environment.NewLine);
        }
    }

    // Returns up to `maxCount` of the oldest queued events without removing
    // them -- the caller only calls RemoveFlushed after a successful POST,
    // so a failed/interrupted flush leaves everything queued for retry next
    // cycle instead of losing it.
    public List<BrowserUploadEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            if (!File.Exists(QueuePath))
            {
                return new List<BrowserUploadEventItem>();
            }

            var result = new List<BrowserUploadEventItem>(maxCount);
            foreach (var line in File.ReadLines(QueuePath))
            {
                if (result.Count >= maxCount)
                {
                    break;
                }
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    var item = JsonSerializer.Deserialize<BrowserUploadEventItem>(line);
                    if (item is not null)
                    {
                        result.Add(item);
                    }
                }
                catch (JsonException)
                {
                    // A single corrupt line (e.g. truncated by a crash
                    // mid-write) shouldn't poison the whole queue -- skip it
                    // and keep reading; RemoveFlushed below drops it along
                    // with everything else in this batch once it succeeds.
                }
            }

            return result;
        }
    }

    // Drops the first `count` lines from the queue file -- called only
    // after those events were successfully accepted by the manager.
    // Rewrites the file via a temp-file-then-replace so a crash mid-write
    // can't leave the queue file half-written; worst case on a crash
    // between POST success and this call, a few events get resent and
    // duplicated server-side, which browser_upload_events tolerates (no
    // uniqueness constraint -- see migration 0009) -- the alternative
    // (removing before the POST is confirmed) risks silently losing events
    // instead, which is worse.
    public void RemoveFlushed(int count)
    {
        lock (_lock)
        {
            if (count <= 0 || !File.Exists(QueuePath))
            {
                return;
            }

            var remaining = File.ReadLines(QueuePath).Skip(count).ToList();
            if (remaining.Count == 0)
            {
                File.Delete(QueuePath);
                return;
            }

            var tempPath = QueuePath + ".tmp";
            File.WriteAllLines(tempPath, remaining);
            File.Move(tempPath, QueuePath, overwrite: true);
        }
    }

    public int Count()
    {
        lock (_lock)
        {
            if (!File.Exists(QueuePath))
            {
                return 0;
            }
            return File.ReadLines(QueuePath).Count(line => !string.IsNullOrWhiteSpace(line));
        }
    }
}
