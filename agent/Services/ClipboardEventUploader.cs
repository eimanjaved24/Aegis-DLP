using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Drains ClipboardEventQueue to POST /api/agents/clipboard-events. Same
// offline-safe pattern as the other event queues: peek, upload, remove only
// what the manager accepted; on any failure everything stays queued
// (encrypted) for the next attempt. Batches are size-bounded by
// TextFindingUploadBatcher. Does nothing at all while the queue is empty.
public sealed class ClipboardEventUploader : BackgroundService
{
    private const int MaxEventsPerBatch = 200;

    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly ClipboardEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly ILogger<ClipboardEventUploader> _logger;

    public ClipboardEventUploader(
        ManagerApiClient api,
        ConfigStore configStore,
        ClipboardEventQueue queue,
        IOptionsMonitor<AgentOptions> options,
        ILogger<ClipboardEventUploader> logger)
    {
        _api = api;
        _configStore = configStore;
        _queue = queue;
        _options = options;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await FlushOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning("[CLIPBOARD] Upload cycle failed ({Error}); events stay queued.", ex.GetType().Name);
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.ClipboardEventFlushIntervalSeconds)), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    internal async Task FlushOnceAsync(CancellationToken ct)
    {
        if (_queue.Count() == 0)
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            return; // not registered yet -- keep everything queued
        }

        var batch = TextFindingUploadBatcher.TakeBatch(_queue.PeekBatch(MaxEventsPerBatch));
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            var response = await _api.UploadClipboardEventsAsync(identity.ApiToken, new ClipboardEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _logger.LogInformation(
                "[CLIPBOARD] Uploaded {Sent} clipboard event(s) ({Accepted} accepted, {Remaining} still queued).",
                batch.Count, response.Inserted, _queue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning("[CLIPBOARD] Upload failed ({Error}); {Remaining} event(s) stay queued for the next attempt.",
                ex.GetType().Name, _queue.Count());
        }
    }
}
