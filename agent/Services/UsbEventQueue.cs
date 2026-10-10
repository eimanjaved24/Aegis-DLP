using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Security;

namespace EndpointDlp.Agent.Services;

// File-backed, encrypted FIFO queue at %ProgramData%\EndpointDLP\
// usb-events-queue.jsonl -- same design as PrintEventQueue (one DPAPI
// envelope per line, bounded, corrupt lines skipped). Device events carry
// hashed identifiers only, but device names and classes are still endpoint
// inventory worth protecting at rest.
public class UsbEventQueue : IUsbEventSink
{
    public const int MaxQueuedEvents = 20_000;

    private readonly object _lock = new();
    private readonly string _configDir;
    private readonly ISecureFileStore _store;
    private readonly ILogger<UsbEventQueue>? _logger;

    public UsbEventQueue(string? configDir = null, ISecureFileStore? secureFileStore = null, ILogger<UsbEventQueue>? logger = null)
    {
        _configDir = configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP");
        _store = secureFileStore ?? new DpapiSecureFileStore(new DpapiEncryptionService());
        _logger = logger;
    }

    private string QueuePath => Path.Combine(_configDir, "usb-events-queue.jsonl");

    public void Enqueue(UsbDeviceEventItem item)
    {
        lock (_lock)
        {
            Directory.CreateDirectory(_configDir);
            if (_store.CountLines(QueuePath) >= MaxQueuedEvents)
            {
                _logger?.LogError("USB event queue is full ({Max} events waiting for the manager); dropping the {Type} event for {Device}.",
                    MaxQueuedEvents, item.EventType, item.DeviceKey);
                return;
            }
            _store.AppendEncryptedLine(QueuePath, JsonSerializer.SerializeToUtf8Bytes(item));
        }
    }

    public List<UsbDeviceEventItem> PeekBatch(int maxCount)
    {
        lock (_lock)
        {
            var result = new List<UsbDeviceEventItem>(maxCount);
            foreach (var bytes in _store.ReadDecryptedLines(QueuePath, maxCount))
            {
                if (result.Count >= maxCount) break;
                try
                {
                    if (JsonSerializer.Deserialize<UsbDeviceEventItem>(bytes) is { } item) result.Add(item);
                }
                catch (JsonException)
                {
                    // Skip a corrupt line, keep reading.
                }
            }
            return result;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock) _store.RemoveLines(QueuePath, count);
    }

    public int Count()
    {
        lock (_lock) return _store.CountLines(QueuePath);
    }
}

// Flushes queued USB device events to POST /api/agents/usb-events. Same
// peek / send / remove-on-success shape as PrintEventUploader; re-sent
// events are ignored by the manager (event_id).
public sealed class UsbEventUploader : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private const int BatchSize = 100;

    private readonly ILogger<UsbEventUploader> _logger;
    private readonly UsbEventQueue _queue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;

    public UsbEventUploader(ILogger<UsbEventUploader> logger, UsbEventQueue queue, ManagerApiClient api, ConfigStore configStore)
    {
        _logger = logger;
        _queue = queue;
        _api = api;
        _configStore = configStore;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(Interval, stoppingToken);
                if (_queue.Count() == 0) continue;
                var identity = _configStore.Load();
                if (identity is null) continue;
                while (!stoppingToken.IsCancellationRequested)
                {
                    var batch = _queue.PeekBatch(BatchSize);
                    if (batch.Count == 0) break;
                    var response = await _api.UploadUsbEventsAsync(identity.ApiToken, new UsbEventBatchRequest(batch), stoppingToken);
                    _queue.RemoveFlushed(batch.Count);
                    _logger.LogInformation("Flushed {Sent} USB device event(s) to the manager ({Accepted} accepted).", batch.Count, response.Inserted);
                    if (batch.Count < BatchSize) break;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to flush queued USB device events -- still buffered locally; retrying next cycle.");
            }
        }
    }
}
