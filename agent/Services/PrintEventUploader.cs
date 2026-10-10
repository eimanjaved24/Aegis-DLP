namespace EndpointDlp.Agent.Services;

// Flushes queued print events to POST /api/agents/print-events, whether or
// not print monitoring is currently on (events queued before a policy was
// turned off still reach the manager). Same peek / send / remove-only-on-
// success shape as the other queues: a failed POST leaves the queue
// untouched for the next cycle, so nothing is dropped. Re-sent events are
// harmless -- the manager ingests each event_id once.
public sealed class PrintEventUploader : BackgroundService
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);
    private const int BatchSize = 100;

    private readonly ILogger<PrintEventUploader> _logger;
    private readonly PrintEventQueue _queue;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;

    public PrintEventUploader(ILogger<PrintEventUploader> logger, PrintEventQueue queue, ManagerApiClient api, ConfigStore configStore)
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
                await FlushAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to flush queued print events -- still buffered locally ({Remaining}); retrying next cycle.", SafeCount());
            }
        }
    }

    private async Task FlushAsync(CancellationToken ct)
    {
        if (_queue.Count() == 0) return;
        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("Not registered with the manager yet -- print events remain queued locally.");
            return;
        }
        // Drain in batches while each succeeds.
        while (!ct.IsCancellationRequested)
        {
            var batch = _queue.PeekBatch(BatchSize);
            if (batch.Count == 0) return;
            var response = await _api.UploadPrintEventsAsync(identity.ApiToken, new Models.PrintEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _logger.LogInformation("Flushed {Sent} print event(s) to the manager ({Accepted} accepted, {Remaining} still queued).",
                batch.Count, response.Inserted, _queue.Count());
            if (batch.Count < BatchSize) return;
        }
    }

    private int SafeCount()
    {
        try
        {
            return _queue.Count();
        }
        catch (Exception)
        {
            return -1;
        }
    }
}
