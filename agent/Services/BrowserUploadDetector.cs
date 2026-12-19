using System.Threading.Channels;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Browser upload security (Phase 1) -- detection, file analysis, policy
// evaluation and logging. Never blocks anything: see
// docs/browser-upload-security.md and BrowserUploadSecurity.cs.
//
// Pipeline for one file-picker observation:
//   1. FileDialogWatcher (UI Automation) sees a browser's file-open dialog
//      close with a file name in it that is in scope
//      (BrowserUploadPolicySnapshot.IsInScope). That is a file SELECTION;
//      the dialog may have been cancelled, and nothing here sees an upload.
//   2. OnDetection, still on the UI Automation thread, reads the browser's
//      address bar right away (BrowserAddressBarReader -- the page can
//      change a moment later) and reduces it to a host
//      (BrowserUploadDestination.FromAddressBar). The full URL is never
//      stored or logged.
//   3. The observation is handed to a bounded in-memory channel; a single
//      background worker does the slow part off the UI Automation thread:
//      metadata, SHA-256, format, content scan with the existing PII engine,
//      classification, policy decision and risk
//      (BrowserUploadObservationProcessor), then the durable, encrypted
//      queue. If the channel is full the observation is still recorded,
//      marked as not analyzed -- never silently dropped, never "clean".
//   4. The flush loop below sends queued events to the manager in batches
//      (event_id makes a resend harmless).
//
// Steps 1 and 2 need the user's desktop, which the installed service
// (Session 0) doesn't have: there the per-session helper does them
// (BrowserHelperSensors) while a monitor_browser_uploads policy applies, and
// OnHelperFiles continues at step 3. The in-process watcher only runs in an
// agent started by hand in a user session -- see AgentDesktop.
//
// Without a monitor_browser_uploads policy that in-process watcher keeps its
// pre-Phase 1 behavior: the same files are observed (block_file_copy's
// extension list or the baseline), events are logged and hashed, but file
// content is never read for scanning (scan status "not_enabled").
public class BrowserUploadDetector : BackgroundService
{
    private readonly ILogger<BrowserUploadDetector> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PolicyStore _policyStore;
    private readonly BrowserUploadEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;
    private readonly FileDialogWatcher _watcher;
    private readonly BrowserUploadObservationProcessor _processor;
    private readonly Channel<PendingObservation> _pending;

    internal bool SenseLocally { get; set; } = AgentDesktop.Available;
    internal Func<int, string, int, bool?> BrowserInSession { get; set; } = BrowserProcessMonitor.IsBrowserInSession;

    private DateTime _lastFlush = DateTime.MinValue;

    private sealed record PendingObservation(BrowserFileDialogDetection Detection, BrowserUploadDestinationInfo Destination);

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

        var opts = options.CurrentValue;
        _processor = new BrowserUploadObservationProcessor(new BrowserUploadFileAnalyzer(BrowserUploadObservationProcessor.LimitsFrom(opts)));
        _pending = Channel.CreateBounded<PendingObservation>(new BoundedChannelOptions(Math.Clamp(opts.BrowserUploadAnalysisQueueCapacity, 1, 1024))
        {
            FullMode = BoundedChannelFullMode.Wait, // TryWrite fails instead of dropping; see OnDetection
            SingleReader = true,
        });

        _watcher = new FileDialogWatcher(
            watcherLogger,
            onDetection: OnDetection,
            isInScope: extension => CurrentSnapshot().IsInScope(extension, _policyStore));
    }

    private BrowserUploadPolicySnapshot CurrentSnapshot()
    {
        try
        {
            var policy = _policyStore.Load();
            return BrowserUploadPolicySnapshot.FromPolicies(policy?.Policies, policy?.ResolvedHash);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Could not read the cached policy; treating browser upload security as having no policy for this observation.");
            return BrowserUploadPolicySnapshot.None;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Browser upload security starting (Phase 1: file-selection detection, hashing, content classification and warn-only policy " +
            "evaluation; uploads are never blocked and never confirmed).");

        var worker = Task.Run(() => RunAnalysisWorkerAsync(stoppingToken), CancellationToken.None);
        if (SenseLocally)
        {
            _watcher.Start();
        }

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
            _pending.Writer.TryComplete();
            try
            {
                await worker.WaitAsync(TimeSpan.FromSeconds(10));
            }
            catch (Exception)
            {
                // Shutting down; anything not yet analyzed is lost with the process (it was never queued).
            }
        }

        _logger.LogInformation("Browser upload detection stopping. Any events still queued locally will resume flushing on next start.");
    }

    // Runs on the UI Automation thread: only the address-bar read (which
    // has to happen now) and a non-blocking hand-off.
    private void OnDetection(BrowserFileDialogDetection detection)
    {
        try
        {
            var addressBarText = BrowserAddressBarReader.TryGetAddressBarText(
                detection.BrowserProcessId, detection.BrowserProcessName, detection.DialogOwnerWindowHandle, _logger);
            var destination = BrowserUploadDestination.FromAddressBar(addressBarText);
            if (destination.Host is null && _logger.IsEnabled(LogLevel.Debug))
            {
                _logger.LogDebug("No page host for {Browser} (pid {Pid}): the address bar {State}.",
                    detection.BrowserProcessName, detection.BrowserProcessId, addressBarText is null ? "could not be read" : "did not hold an http(s) address");
            }

            Submit(detection, destination);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a browser file-selection observation.");
        }
    }

    private void Submit(BrowserFileDialogDetection detection, BrowserUploadDestinationInfo destination)
    {
        if (!_pending.Writer.TryWrite(new PendingObservation(detection, destination)))
        {
            // Backlog full (or shutting down): record the observation without analysis.
            _logger.LogWarning("Browser upload analysis backlog is full; recording the observation without file analysis.");
            Record(_processor.ProcessUnanalyzed(detection, destination, CurrentSnapshot(), LegacyMonitored(detection),
                "not analyzed: the analysis backlog was full", _options.CurrentValue.BrowserUploadReportFullPath, DateTime.UtcNow));
        }
    }

    // Files a session helper saw in a browser's file dialog. The service
    // applies its own policy: nothing without monitor_browser_uploads, and
    // only files in its scope. The browser process may have exited by now
    // (file dialogs can have their own), but a live one must be that browser
    // in the helper's own session.
    internal void OnHelperFiles(InteractiveSessionInfo session, BrowserFilesSelected message)
    {
        var snapshot = CurrentSnapshot();
        if (!snapshot.Active)
        {
            return;
        }
        if (BrowserInSession(message.BrowserProcessId, message.Browser, session.SessionId) == false)
        {
            _logger.LogDebug("[HELPER] Session {Session}: file selection ignored -- pid {Pid} is not that browser in this session.",
                session.SessionId, message.BrowserProcessId);
            return;
        }

        var destination = BrowserUploadDestination.FromAddressBar(message.Host);
        foreach (var path in message.Paths)
        {
            var extension = FileDialogWatcher.SafeGetExtension(path)?.TrimStart('.');
            if (string.IsNullOrEmpty(extension))
            {
                extension = null;
            }
            if (!snapshot.IsInScope(extension, _policyStore))
            {
                _logger.LogDebug("[HELPER] Session {Session}: a selected file is out of the policy's scope (extension '{Extension}').",
                    session.SessionId, extension ?? "none");
                continue;
            }
            Submit(new BrowserFileDialogDetection
            {
                TimestampUtc = DateTime.UtcNow,
                BrowserProcessName = message.Browser,
                BrowserProcessId = message.BrowserProcessId,
                SelectedFilePath = path,
                SelectedFileExtension = extension,
                Confidence = BrowserUploadConfidence.Medium,
                Notes = FileDialogWatcher.DetectionNotes,
            }, destination);
        }
    }

    private async Task RunAnalysisWorkerAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var obs in _pending.Reader.ReadAllAsync(ct))
            {
                try
                {
                    Record(_processor.Process(obs.Detection, obs.Destination, CurrentSnapshot(), LegacyMonitored(obs.Detection),
                        _options.CurrentValue.BrowserUploadReportFullPath, DateTime.UtcNow));
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Browser upload analysis failed for one observation; recording it without analysis.");
                    try
                    {
                        Record(_processor.ProcessUnanalyzed(obs.Detection, obs.Destination, CurrentSnapshot(), LegacyMonitored(obs.Detection),
                            $"not analyzed: analysis failed ({ex.GetType().Name})", _options.CurrentValue.BrowserUploadReportFullPath, DateTime.UtcNow));
                    }
                    catch (Exception inner)
                    {
                        _logger.LogError(inner, "Could not record a browser file-selection observation.");
                    }
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private bool LegacyMonitored(BrowserFileDialogDetection d) =>
        BrowserUploadMonitoredExtensions.IsMonitored(d.SelectedFileExtension, BrowserUploadMonitoredExtensions.Resolve(_policyStore));

    private void Record(BrowserUploadEventItem item)
    {
        if (!_queue.Enqueue(item))
        {
            return; // the queue logged it
        }
        _logger.LogInformation(
            "Browser file selection ({Browser}): '{File}' page {Host}; classification {Classification} (scan {Scan}, PII {Pii}); " +
            "hash {Hash}; decision {Decision} ({Reason}), effective {Effective}, enforcement {Enforcement}; risk {Risk} {Band}. Upload status: unknown.",
            item.BrowserProcessName, item.SelectedFileName ?? "(unknown)", item.DestinationHost ?? "(unknown)", item.Classification,
            item.ContentScanStatus, item.PiiTotal, item.HashStatus, item.PolicyDecision, item.DecisionReason, item.EffectiveAction,
            item.EnforcementStatus, item.RiskScore, item.RiskBand);
    }

    // Batches up to BrowserUploadBatchSize queued events and POSTs them,
    // but only once either BrowserUploadFlushIntervalSeconds has elapsed
    // since the last attempt or the queue has grown past that same
    // batch-size threshold -- see AgentOptions. A failed POST leaves the
    // queue untouched (PeekBatch doesn't remove anything) so the next tick
    // retries the same events; the manager ignores an event_id it already
    // has, so a resend after a crash is not a duplicate.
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
            _logger.LogDebug("Not registered with the manager yet -- {Count} browser upload event(s) remain queued locally.", queued);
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
                "Flushed {Sent} browser upload event(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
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
                "Failed to flush queued browser upload events to the manager -- still buffered locally ({Remaining} events), will retry next cycle.",
                _queue.Count());
        }
    }
}

// Observation -> event: analysis, decision, risk. No I/O besides reading
// the selected file; no UI Automation; no network.
public sealed class BrowserUploadObservationProcessor
{
    private readonly BrowserUploadFileAnalyzer _analyzer;

    public BrowserUploadObservationProcessor(BrowserUploadFileAnalyzer analyzer) => _analyzer = analyzer;

    public static BrowserUploadScanLimits LimitsFrom(AgentOptions o) => new()
    {
        HashMaxBytes = o.BrowserUploadHashMaxBytes,
        TextMaxChars = (int)Math.Clamp(o.BrowserUploadTextScanMaxChars, 1, 64L * 1024 * 1024),
        DocumentMaxBytes = o.BrowserUploadDocumentScanMaxBytes,
        ScanTimeout = TimeSpan.FromSeconds(Math.Clamp(o.BrowserUploadScanTimeoutSeconds, 1, 600)),
    };

    // legacyMonitored: whether the extension is on the pre-Phase 1 list
    // (used for "extension suspicion" when no policy applies).
    public BrowserUploadEventItem Process(
        BrowserFileDialogDetection detection, BrowserUploadDestinationInfo destination, BrowserUploadPolicySnapshot snapshot,
        bool legacyMonitored, bool reportFullPath, DateTime nowUtc)
    {
        var ext = detection.SelectedFileExtension?.ToLowerInvariant();
        var monitored = snapshot.Active ? ext is not null && snapshot.Settings.MonitoredExtensions.Contains(ext) : legacyMonitored;
        var detectorConfig = snapshot.Active ? snapshot.Settings.DetectorConfig() : null;
        var configKey = snapshot.Active ? $"{snapshot.PolicyId}|{snapshot.PolicyVersion}|{snapshot.ResolvedHash}" : "none";

        var file = _analyzer.Analyze(detection.SelectedFilePath, ext, detectorConfig, configKey, monitored);
        return Finish(detection, destination, snapshot, file, reportFullPath, nowUtc);
    }

    public BrowserUploadEventItem ProcessUnanalyzed(
        BrowserFileDialogDetection detection, BrowserUploadDestinationInfo destination, BrowserUploadPolicySnapshot snapshot,
        bool legacyMonitored, string reason, bool reportFullPath, DateTime nowUtc)
    {
        var ext = detection.SelectedFileExtension?.ToLowerInvariant();
        var monitored = snapshot.Active ? ext is not null && snapshot.Settings.MonitoredExtensions.Contains(ext) : legacyMonitored;
        var file = _analyzer.NotAnalyzed(detection.SelectedFilePath, ext, monitored, snapshot.Active, reason);
        return Finish(detection, destination, snapshot, file, reportFullPath, nowUtc);
    }

    private static BrowserUploadEventItem Finish(
        BrowserFileDialogDetection detection, BrowserUploadDestinationInfo destination, BrowserUploadPolicySnapshot snapshot,
        BrowserUploadFileAnalysis file, bool reportFullPath, DateTime nowUtc)
    {
        var decision = BrowserUploadPolicyEvaluator.Evaluate(snapshot, file, destination);
        var risk = BrowserUploadRiskScorer.Score(file, destination, decision);
        return BrowserUploadEventBuilder.Build(detection, destination, file, decision, risk, snapshot, reportFullPath, nowUtc);
    }
}
