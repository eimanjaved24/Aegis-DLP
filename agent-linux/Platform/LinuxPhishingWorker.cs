using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Platform;

// What the Windows PhishingUrlDetector does besides reading browsers, which
// is not compiled here: refresh the threat feeds and upload the detections
// that EmailPhishingWorker queued. Uses the same options and limits.
public sealed class LinuxPhishingWorker(
    ILogger<LinuxPhishingWorker> logger, ManagerApiClient api, ConfigStore configStore, PhishingDetectionState state,
    PhishingThreatFeeds feeds, PhishingUrlEventQueue queue, IOptionsMonitor<AgentOptions> options) : BackgroundService
{
    private DateTime _urlhaus = DateTime.MinValue, _phishTank = DateTime.MinValue, _attempted = DateTime.MinValue;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try
        {
            for (; ; await Task.Delay(TimeSpan.FromSeconds(10), ct))
            {
                try
                {
                    // Upload first and also with the policy off: a slow feed
                    // or a changed policy must not hold back a detection.
                    await FlushAsync(ct);
                    if (state.Enabled) await RefreshFeedsAsync(ct);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested)
                {
                    logger.LogError(ex, "[PHISHING] Worker cycle failed; will retry.");
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    internal async Task RefreshFeedsAsync(CancellationToken ct)
    {
        var o = options.CurrentValue;
        if (DateTime.UtcNow - _urlhaus >= TimeSpan.FromSeconds(Math.Max(300, o.PhishingBlocklistRefreshIntervalSeconds)))
        {
            _urlhaus = DateTime.UtcNow;
            await feeds.Urlhaus.RefreshAsync(string.IsNullOrWhiteSpace(o.PhishingBlocklistFeedUrl) ? PhishingBlocklistFeed.DefaultFeedUrl : o.PhishingBlocklistFeedUrl, ct);
        }
        if (state.Settings.PhishTankEnabled && DateTime.UtcNow - _phishTank >= TimeSpan.FromSeconds(Math.Max(3600, o.PhishTankRefreshIntervalSeconds)))
        {
            _phishTank = DateTime.UtcNow;
            await feeds.PhishTank.RefreshAsync(PhishTankFeed.FeedUrlFor(o.PhishTankFeedUrl, o.PhishTankAppKey), ct);
        }
    }

    internal async Task FlushAsync(CancellationToken ct)
    {
        var o = options.CurrentValue;
        var size = Math.Max(1, o.PhishingUrlBatchSize);
        var queued = queue.Count();
        if (queued == 0 || (queued < size && DateTime.UtcNow - _attempted < TimeSpan.FromSeconds(Math.Max(5, o.PhishingUrlFlushIntervalSeconds)))) return;
        if (configStore.Load() is not { } identity) return; // not registered yet: stays queued
        _attempted = DateTime.UtcNow;

        var batch = PhishingUploadBatcher.TakeBatch(queue.PeekBatch(size, out var linesThrough, out var linesRead));
        if (batch.Count == 0)
        {
            if (linesRead > 0) queue.RemoveFlushed(linesRead); // unreadable lines only
            return;
        }
        try
        {
            var response = await api.UploadPhishingUrlEventsAsync(identity.ApiToken, new PhishingUrlEventBatchRequest(batch), ct);
            queue.RemoveFlushed(linesThrough[batch.Count - 1]);
            logger.LogInformation("[PHISHING] Uploaded {Sent} event(s) ({Accepted} accepted).", batch.Count, response.Inserted);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested)
        {
            logger.LogWarning("[PHISHING] Upload failed ({Error}); {Remaining} event(s) stay queued.", ex.GetType().Name, queue.Count());
        }
    }
}
