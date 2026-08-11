using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at %ProgramData%\EndpointDLP\print-events-queue.jsonl
// (one JSON object per line) -- same offline-safe buffering pattern as
// FileEventQueue (see that class's doc comment for the full rationale):
// the file itself is the source of truth, so a crash or power loss between
// enqueue and flush never silently drops a print detection event.
//
// Not safe for concurrent use from multiple threads calling Enqueue and
// PeekBatch/RemoveFlushed at the same time without external locking beyond
// what's here -- WindowsPrintEnforcer only ever enqueues from its per-
// printer watch threads (which this class's internal lock serializes
// against each other) and flushes from its own periodic timer callback.
public class PrintEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP");

    private string QueuePath => Path.Combine(_configDir, "print-events-queue.jsonl");

    public void Enqueue(PrintEventItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            File.AppendAllText(QueuePath, JsonSerializer.Serialize(item) + Environment.NewLine);
        }
    }

    public List<PrintEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            if (!File.Exists(QueuePath))
            {
                return new List<PrintEventItem>();
            }

            var result = new List<PrintEventItem>(maxCount);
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
                    var item = JsonSerializer.Deserialize<PrintEventItem>(line);
                    if (item is not null)
                    {
                        result.Add(item);
                    }
                }
                catch (JsonException)
                {
                    // A single corrupt line shouldn't poison the whole
                    // queue -- skip it and keep reading, same as
                    // FileEventQueue.
                }
            }

            return result;
        }
    }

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