using System.Net;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent;

// Covers both halves of clipboard monitoring:
//
//   1. "Sensitive text/file copied" -- polls GetClipboardSequenceNumber()
//      on its own interval (same reasoning as ScreenIntelligenceWorker
//      having its own interval separate from heartbeats/policy: a
//      clipboard read should never delay or be delayed by those). On a
//      change, reads the clipboard once and scans it: text through
//      PiiDetector (already built for the OCR pipeline, reused as-is),
//      files through SensitiveFileInspector.
//
//   2. "Where a sensitive item gets pasted" -- PasteWatcher runs a global
//      keyboard hook on its own dedicated thread (see PasteWatcher for why
//      that can't be this class's async loop) and raises an event on
//      every Ctrl+V, system-wide. This worker checks
//      ClipboardSensitivityTracker for a still-live sensitive copy and, if
//      there is one, reports the paste with the destination app attached.
//
// Both halves report through the same ManagerApiClient.ReportDetectionAsync
// used by the screen pipeline -- clipboard events are just a different
// DetectionContext.Source on the same wire shape.
//
// Gated by ClipboardMonitoringState.MonitoringEnabled (monitor_clipboard
// policy, OR'd with block_sensitive_clipboard -- see that class's doc
// comment): CheckForClipboardChangeAsync returns before touching
// NativeClipboard at all when it's false, so clipboard content is never
// read for an endpoint with no applicable monitoring policy, not merely
// "read but not reported". PasteWatcher's hook itself always installs
// (that part is unaffected -- see PasteWatcher/ClipboardEnforcementState),
// but with monitoring off, ClipboardSensitivityTracker is never populated,
// so OnPasteDetected/OnPasteBlocked below naturally have nothing to report.
public class ClipboardMonitorWorker : BackgroundService
{
    private readonly ILogger<ClipboardMonitorWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly ClipboardSensitivityTracker _sensitivityTracker;
    private readonly ClipboardMonitoringState _monitoringState;
    private readonly PasteWatcher _pasteWatcher;
    private readonly IOptionsMonitor<AgentOptions> _options;

    private uint _lastSeenSequence;

    public ClipboardMonitorWorker(
        ILogger<ClipboardMonitorWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        ClipboardSensitivityTracker sensitivityTracker,
        ClipboardMonitoringState monitoringState,
        PasteWatcher pasteWatcher,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _sensitivityTracker = sensitivityTracker;
        _monitoringState = monitoringState;
        _pasteWatcher = pasteWatcher;
        _options = options;
    }

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        // Baseline the sequence number at startup so an already-populated
        // clipboard from before the agent started isn't reported as a
        // fresh "copy" the first time this loop runs.
        _lastSeenSequence = NativeClipboard.GetSequenceNumber();

        _pasteWatcher.PasteDetected += OnPasteDetected;
        _pasteWatcher.PasteBlocked += OnPasteBlocked;
        _pasteWatcher.Start();

        return base.StartAsync(cancellationToken);
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        _pasteWatcher.PasteDetected -= OnPasteDetected;
        _pasteWatcher.PasteBlocked -= OnPasteBlocked;
        _pasteWatcher.Stop();
        await base.StopAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Clipboard monitor worker starting.");

        while (!stoppingToken.IsCancellationRequested)
        {
            var scanInterval = TimeSpan.FromSeconds(
                Math.Max(1, _options.CurrentValue.ClipboardScanIntervalSeconds));

            try
            {
                await CheckForClipboardChangeAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Clipboard scan cycle failed.");
            }

            try
            {
                await Task.Delay(scanInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        _logger.LogInformation("Clipboard monitor worker stopping.");
    }

    private async Task CheckForClipboardChangeAsync(CancellationToken ct)
    {
        if (!_monitoringState.MonitoringEnabled)
        {
            // No monitor_clipboard (or implying block_sensitive_clipboard)
            // policy currently applies to this endpoint -- do not touch
            // NativeClipboard at all, not even the cheap sequence-number
            // check, so "monitoring off" actually means no clipboard
            // content is read, not just "nothing gets reported". See
            // ClipboardMonitoringState's doc comment.
            return;
        }

        var currentSequence = NativeClipboard.GetSequenceNumber();
        if (currentSequence == _lastSeenSequence)
        {
            return; // nothing copied since last cycle
        }

        _lastSeenSequence = currentSequence;

        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("Not registered with the manager yet -- skipping this clipboard cycle.");
            return;
        }

        var snapshot = NativeClipboard.TryReadCurrent();
        switch (snapshot.Kind)
        {
            case ClipboardKind.Text:
                await HandleTextCopyAsync(identity.ApiToken, snapshot.Text!, ct);
                break;
            case ClipboardKind.Files:
                await HandleFileCopyAsync(identity.ApiToken, snapshot.FilePaths, ct);
                break;
            case ClipboardKind.Empty:
            default:
                break;
        }
    }

    private async Task HandleTextCopyAsync(string apiToken, string text, CancellationToken ct)
    {
        var matches = PiiDetector.Scan(text);
        if (matches.Count > 0)
        {
            foreach (var match in matches)
            {
                await ReportAsync(apiToken, match.ToRequest(new DetectionContext(Source: "clipboard_text")), ct);
            }

            // Only the highest-risk match anchors the pending-paste
            // correlation -- if several PII types were copied at once, the
            // most serious one is what matters for "did this leak somewhere".
            var topMatch = matches.OrderByDescending(m => m.RiskScore).First();
            _sensitivityTracker.SetPending(
                topMatch.DetectionType,
                topMatch.MaskedValue,
                TimeSpan.FromMinutes(_options.CurrentValue.ClipboardSensitivityWindowMinutes));
        }

        // Independent of the PII scan above -- a copied URL isn't a PII
        // type and doesn't touch ClipboardSensitivityTracker at all;
        // classification and detection-row creation happen entirely
        // server-side (see phishingUrls.js), this just forwards candidates.
        await ScanUrlsAsync(apiToken, text, source: "clipboard_text", ct);
    }

    // Shared by both clipboard copy and (via ScreenIntelligenceWorker's own
    // copy of this pattern) OCR text -- extracts candidate URLs and hands
    // each one to the manager's phishing endpoint. One failed/negative scan
    // must never stop the rest of the batch, same reasoning as PII's
    // per-match try/catch in ReportAsync.
    private async Task ScanUrlsAsync(string apiToken, string text, string source, CancellationToken ct)
    {
        var urls = PhishingUrlExtractor.Extract(text);
        if (urls.Count == 0)
        {
            return;
        }

        foreach (var url in urls)
        {
            try
            {
                var response = await _api.ScanUrlAsync(
                    apiToken,
                    new PhishingScanRequest(url, new DetectionContext(Source: source)),
                    ct);

                if (response.IsPhishing)
                {
                    _logger.LogWarning(
                        "[PHISHING] URL flagged (source={Source}, confidence={Confidence}) -- reported as {DetectionId}.",
                        source, response.Confidence, response.DetectionId);
                }
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
            {
                _logger.LogWarning("Manager rejected our API token (401) scanning a clipboard URL.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to scan a clipboard URL for phishing.");
            }
        }
    }

    private async Task HandleFileCopyAsync(string apiToken, IReadOnlyList<string> filePaths, CancellationToken ct)
    {
        var matches = SensitiveFileInspector.InspectFiles(filePaths);
        if (matches.Count == 0)
        {
            return;
        }

        foreach (var match in matches)
        {
            await ReportAsync(
                apiToken,
                new ReportDetectionRequest(
                    match.DetectionType, match.MaskedValue, match.Confidence, match.RiskScore,
                    new DetectionContext(Source: "clipboard_file", FileName: match.FileName)),
                ct);
        }

        var topMatch = matches.OrderByDescending(m => m.RiskScore).First();
        _sensitivityTracker.SetPending(
            topMatch.DetectionType,
            topMatch.MaskedValue,
            TimeSpan.FromMinutes(_options.CurrentValue.ClipboardSensitivityWindowMinutes));
    }

    // Runs on PasteWatcher's dedicated hook thread, not this worker's async
    // loop -- kept intentionally small and fire-and-forget so it never
    // blocks the keyboard hook (a slow HTTP call here would stall Ctrl+V
    // handling system-wide, which is a much worse outcome than an
    // occasional missed report).
    private void OnPasteDetected(PasteDestination destination)
    {
        var pending = _sensitivityTracker.TryGetActive();
        if (pending is null)
        {
            return; // nothing sensitive currently "live" on the clipboard
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            return;
        }

        var destinationLabel = PasteDestinationClassifier.Classify(destination);

        _ = Task.Run(async () =>
        {
            try
            {
                await ReportAsync(
                    identity.ApiToken,
                    new ReportDetectionRequest(
                        pending.DetectionType, pending.MaskedValue, Confidence: 0.9, RiskScore: 80,
                        Context: new DetectionContext(
                            Source: "clipboard_paste",
                            DestinationApp: destinationLabel,
                            DestinationWindowTitle: destination.WindowTitle)),
                    CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to report a clipboard paste-destination event.");
            }
        });
    }

    // Runs on PasteWatcher's dedicated hook thread, same constraints as
    // OnPasteDetected above (small, fire-and-forget, never blocks the
    // keyboard hook). Reported with Source: "clipboard_blocked_paste" so
    // this reads in the UI as "this leak was stopped", not as another
    // instance of the paste succeeding -- it's the opposite outcome from
    // "clipboard_paste".
    private void OnPasteBlocked(PasteDestination destination, PendingSensitiveClip pending)
    {
        var identity = _configStore.Load();
        if (identity is null)
        {
            return;
        }

        var destinationLabel = PasteDestinationClassifier.Classify(destination);

        _ = Task.Run(async () =>
        {
            try
            {
                await ReportAsync(
                    identity.ApiToken,
                    new ReportDetectionRequest(
                        pending.DetectionType, pending.MaskedValue, Confidence: 0.9, RiskScore: 80,
                        Context: new DetectionContext(
                            Source: "clipboard_blocked_paste",
                            DestinationApp: destinationLabel,
                            DestinationWindowTitle: destination.WindowTitle)),
                    CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to report a blocked clipboard paste event.");
            }
        });
    }

    private async Task ReportAsync(string apiToken, ReportDetectionRequest request, CancellationToken ct)
    {
        try
        {
            var response = await _api.ReportDetectionAsync(apiToken, request, ct);
            _logger.LogWarning(
                "[CLIPBOARD] {Type} flagged (source={Source}, masked={Masked}) -- reported as {DetectionId}.",
                request.DetectionType, request.Context?.Source, request.MaskedValue, response.DetectionId);
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
        {
            _logger.LogWarning("Manager rejected our API token (401) reporting a clipboard detection.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to report a {Type} clipboard detection.", request.DetectionType);
        }
    }
}