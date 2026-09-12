using System.Text.Json;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// File-backed FIFO queue at
// %ProgramData%\EndpointDLP\pii-scan-events-queue.jsonl -- same
// offline-safe append/drain design as FileEventQueue, applied to PII scan
// results instead of raw file events. Kept as its own file/class rather
// than reusing FileEventQueue<T> generically: this project's other
// per-source queues (FileEventQueue, and BrowserUploadDetector's own
// queue) are each concrete, non-generic classes too, so this matches the
// existing convention rather than introducing a new generic-queue pattern
// this milestone doesn't need.
public class PiiScanEventQueue
{
    private readonly object _lock = new();

    private readonly string _configDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "EndpointDLP");

    private string QueuePath => Path.Combine(_configDir, "pii-scan-events-queue.jsonl");

    public void Enqueue(PiiScanEventItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            File.AppendAllText(QueuePath, JsonSerializer.Serialize(item) + Environment.NewLine);
        }
    }

    public List<PiiScanEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            if (!File.Exists(QueuePath))
            {
                return new List<PiiScanEventItem>();
            }

            var result = new List<PiiScanEventItem>(maxCount);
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
                    var item = JsonSerializer.Deserialize<PiiScanEventItem>(line);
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