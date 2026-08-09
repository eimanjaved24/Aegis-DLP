using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Browser upload detection -- detection/logging only, never blocks
// anything (see root README's "8. Browser upload detection" section).
// Owns a FileDialogWatcher (the actual UI Automation signal source),
// translates each raw detection into a BrowserUploadEventItem, and queues
// + periodically flushes it to the manager -- the same offline-safe
// buffering shape as FileActivityWatcher, applied to a different signal
// source. Always active, not policy-gated: this is visibility, the same as
// heartbeat/inventory/file activity, not an enforcement channel like
// IUsbEnforcer/IFileCopyEnforcer.
//
// Unlike FileActivityWatcher, this doesn't need a per-tick reconciliation
// step (no per-drive or per-user watcher set to rebuild) -- FileDialogWatcher
// subscribes once, globally, via UI Automation's subtree-scoped
// WindowOpenedEvent, and stays subscribed for the agent's whole lifetime.
// The tick loop here exists only to decide when to flush the queue.
//
// Layer 2 (corroboration): reads the monitored browser's address bar via
// BrowserAddressBarReader at the moment the dialog is detected -- if its
// host matches UploadDomainMatchlist, the event is promoted from Medium
// (file-dialog signal alone) to High, with the matched host attached as
// corroborating_domain (see OnDetection below). This REPLACES an earlier
// DnsQueryMonitor (ETW-based Microsoft-Windows-DNS-Client correlation) --
// see DnsQueryMonitor.cs's header for why that was retired (needed
// elevated/Administrator privileges that broke ad-hoc testing, DNS caching
// made the correlation window unreliable, and the domain an upload POST
// actually targets is often not the domain the page itself is on). The
// address-bar approach avoids all three since it reuses the same
// unelevated UI Automation FileDialogWatcher already relies on, reads
// current state directly instead of racing a network event, and reports
// the page the user was actually looking at.
public class BrowserUploadDetector : BackgroundService
{
    private readonly ILogger<BrowserUploadDetector> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyStore _policyStore;
    private readonly BrowserUploadEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly FileDialogWatcher _watcher;

    private DateTime _lastFlush = DateTime.MinValue;

    public BrowserUploadDetector(
        ILogger<BrowserUploadDetector> logger,
        ILogger<FileDialogWatcher> watcherLogger,
        ManagerApiClient api,
        ConfigStore configStore,
        PolicyStore policyStore,
        BrowserUploadEventQueue queue,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _policyStore = policyStore;
        _queue = queue;
        _options = options;

        _watcher = new FileDialogWatcher(
            watcherLogger,
            onDetection: OnDetection,
            getMonitoredExtensions: () => BrowserUploadMonitoredExtensions.Resolve(_policyStore));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Browser upload detection starting (heuristic detection/logging only -- no upload is ever blocked, and no event here is confirmed fact; see root README).");

        _watcher.Start();

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await MaybeFlushAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Browser upload detector tick failed; will retry next cycle.");
                }

                try
                {
                    // Same 5s floor as FileActivityWatcher's tick -- this
                    // loop only decides when to flush, so there's no
                    // reason for it to be as tight as the UI Automation
                    // event handlers themselves (which react immediately,
                    // not on this timer).
                    await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            _watcher.Stop();
        }

        _logger.LogInformation("Browser upload detection stopping. Any events still queued locally will resume flushing on next start.");
    }

    private void OnDetection(BrowserFileDialogDetection detection)
    {
        try
        {
            // Layer 2: read the browser's address bar right now and check
            // whether its host matches a known upload destination. If so,
            // this promotes the event from Medium (file-dialog signal
            // alone) to High -- see BrowserAddressBarReader and
            // UploadDomainMatchlist. detection.Confidence / detection.Notes
            // from FileDialogWatcher are left untouched here; this only
            // ever raises them, never lowers them, and FileDialogWatcher
            // stays solely responsible for the raw dialog signal.
            var addressBarText = BrowserAddressBarReader.TryGetAddressBarText(
                detection.BrowserProcessId, detection.BrowserProcessName, detection.DialogOwnerWindowHandle, _logger);
            var addressBarHost = addressBarText is null
                ? null
                : BrowserAddressBarReader.TryExtractHost(addressBarText);

            var confidence = detection.Confidence;
            var notes = detection.Notes;
            string? corroboratingDomain = null;

            if (addressBarHost is not null && UploadDomainMatchlist.IsUploadDomain(addressBarHost))
            {
                confidence = BrowserUploadConfidence.High;
                corroboratingDomain = addressBarHost;
                notes +=
                    $" Corroborated by the browser's address bar showing '{addressBarHost}' " +
                    $"(read as '{addressBarText}') when the dialog closed -- still not proof an upload " +
                    "completed, just a second independent signal pointing the same way; see the root " +
                    "README's \"8. Browser upload detection\" section.";
            }
            else if (_logger.IsEnabled(LogLevel.Debug))
            {
                // Diagnostic only -- helps tell apart "couldn't read an
                // address bar at all" (window/control-matching problem)
                // from "read one, but its host isn't in
                // UploadDomainMatchlist" (matchlist-coverage problem).
                _logger.LogDebug(
                    "No address-bar corroboration for {Browser} (pid {Pid}). Address bar read: {AddressBar}, extracted host: {Host}",
                    detection.BrowserProcessName, detection.BrowserProcessId,
                    addressBarText ?? "(none)", addressBarHost ?? "(none)");
            }

            var item = new BrowserUploadEventItem(
                BrowserProcessName: detection.BrowserProcessName,
                BrowserProcessId: detection.BrowserProcessId,
                SelectedFilePath: detection.SelectedFilePath,
                SelectedFileName: detection.SelectedFilePath is null ? null : Path.GetFileName(detection.SelectedFilePath),
                SelectedFileExtension: detection.SelectedFileExtension,
                Confidence: confidence,
                Notes: notes,
                OccurredAt: detection.TimestampUtc.ToString("O"),
                CorroboratingDomain: corroboratingDomain);

            _queue.Enqueue(item);

            _logger.LogInformation(
                "Browser upload detection ({Confidence}): {Browser} (pid {Pid}) selected '{File}'{Domain}.",
                item.Confidence, item.BrowserProcessName, item.BrowserProcessId, item.SelectedFileName ?? "(unknown)",
                corroboratingDomain is null ? "" : $" -- corroborated by address bar host '{corroboratingDomain}'");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a browser upload detection event.");
        }
    }

    // Batches up to BrowserUploadBatchSize queued events and POSTs them,
    // but only once either BrowserUploadFlushIntervalSeconds has elapsed
    // since the last attempt or the queue has grown past that same
    // batch-size threshold -- see AgentOptions. A failed POST leaves the
    // queue untouched (PeekBatch doesn't remove anything) so the next tick
    // retries the same events; nothing is dropped, matching the
    // offline-buffering principle used by heartbeat backoff, cached-policy
    // enforcement, and FileActivityWatcher elsewhere in this agent.
    private async Task MaybeFlushAsync(CancellationToken ct)
    {
        var queued = _queue.Count();
        if (queued == 0)
        {
            return;
        }

        var opts = _options.CurrentValue;
        var flushInterval = TimeSpan.FromSeconds(Math.Max(5, opts.BrowserUploadFlushIntervalSeconds));
        var batchSize = Math.Max(1, opts.BrowserUploadBatchSize);
        var thresholdHit = queued >= batchSize;
        var intervalElapsed = DateTime.UtcNow - _lastFlush >= flushInterval;

        if (!thresholdHit && !intervalElapsed)
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("Not registered with the manager yet -- {Count} browser upload detection event(s) remain queued locally.", queued);
            return;
        }

        var batch = _queue.PeekBatch(batchSize);
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            var response = await _api.UploadBrowserUploadEventsAsync(identity.ApiToken, new BrowserUploadEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _lastFlush = DateTime.UtcNow;
            _logger.LogInformation(
                "Flushed {Sent} browser upload detection event(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
                batch.Count,
                response.Inserted,
                _queue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _lastFlush = DateTime.UtcNow;
            _logger.LogWarning(
                ex,
                "Failed to flush queued browser upload detection events to the manager -- still buffered locally ({Remaining} events), will retry next cycle.",
                _queue.Count());
        }
    }
}