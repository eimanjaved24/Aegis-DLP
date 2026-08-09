using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at %ProgramData%\EndpointDLP\file-events-queue.jsonl
// (one JSON object per line) -- the offline-safe buffer FileActivityWatcher
// enqueues every detected file event into and periodically flushes in
// batches to POST /api/agents/file-events. Unlike PolicyStore/ConfigStore
// (which hold a single current snapshot), this is an append/drain log: the
// file itself is the source of truth, so an in-memory-only buffer would
// lose everything queued since the last flush if the service crashes or
// the machine loses power -- the same "never silently drop data while
// offline" principle used by heartbeat backoff and cached-policy
// enforcement elsewhere in this agent, applied to telemetry instead of
// enforcement state.
//
// Not safe for concurrent use from multiple threads calling Enqueue and
// TakeBatch/RemoveFlushed at the same time without external locking beyond
// what's here -- FileActivityWatcher only ever touches this from its own
// single background loop plus its FileSystemWatcher event handlers, which
// this class's internal lock serializes against each other.
public class FileEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP");

    private string QueuePath => Path.Combine(_configDir, "file-events-queue.jsonl");

    public void Enqueue(FileEventItem item)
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
    public List<FileEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            if (!File.Exists(QueuePath))
            {
                return new List<FileEventItem>();
            }

            var result = new List<FileEventItem>(maxCount);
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
                    var item = JsonSerializer.Deserialize<FileEventItem>(line);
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
    // duplicated server-side, which file_events tolerates (see migration
    // 0007) -- the alternative (removing before the POST is confirmed)
    // risks silently losing events instead, which is worse.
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
