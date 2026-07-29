using System.Net;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent;

// Polls on its own interval, same reasoning as PolicyWorker vs Worker: a
// slow OCR pass (image capture + Tesseract can take real time on a large
// screen) should never delay heartbeats or policy enforcement, and vice
// versa. Reads the current API token from ConfigStore on every cycle
// rather than holding its own copy, same as PolicyWorker, so it picks up
// a fresh token automatically after Worker re-registers post-401.
//
// Pipeline per cycle: capture screen -> OCR (IScreenTextExtractor) ->
// PII scan (PiiDetector, regex + Luhn) -> report each match
// (ManagerApiClient.ReportDetectionAsync). Nothing here enforces
// anything (no blocking/blackout) -- this milestone is detection and
// reporting only, same as how block_usb_storage's targeting/resolution
// pipeline shipped before real enforcement did.
public class ScreenIntelligenceWorker : BackgroundService
{
    private static readonly TimeSpan InitialBackoff = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan MaxBackoff = TimeSpan.FromMinutes(5);

    private readonly ILogger<ScreenIntelligenceWorker> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly ScreenCaptureService _capture;
    private readonly IScreenTextExtractor _textExtractor;
    private readonly PhishingNotifier _phishingNotifier;
    private readonly IOptionsMonitor<AgentOptions> _options;

    public ScreenIntelligenceWorker(
        ILogger<ScreenIntelligenceWorker> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        ScreenCaptureService capture,
        IScreenTextExtractor textExtractor,
        PhishingNotifier phishingNotifier,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _capture = capture;
        _textExtractor = textExtractor;
        _phishingNotifier = phishingNotifier;
        _options = options;
        // PiiDetector is a static shared pipeline used by both this worker
        // and ClipboardMonitorWorker -- whichever starts first "wins" and
        // that's fine, both loggers write to the same agent.log anyway.
        PiiDetector.Logger ??= logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Screen intelligence worker starting.");
        _logger.LogInformation(
            "[PII] ML classifier model loaded: {Loaded}. {Detail}",
            PiiClassifierService.IsModelLoaded,
            PiiClassifierService.IsModelLoaded
                ? "Detections will use ML-scored confidence."
                : "Models/pii_classifier.zip not found or failed to load -- falling back to flat heuristic confidence.");
        var backoff = InitialBackoff;

        while (!stoppingToken.IsCancellationRequested)
        {
            var scanInterval = TimeSpan.FromSeconds(
                Math.Max(1, _options.CurrentValue.ScreenScanIntervalSeconds));

            var identity = _configStore.Load();
            if (identity is null)
            {
                _logger.LogDebug("Not registered with the manager yet -- skipping this scan cycle.");
            }
            else
            {
                try
                {
                    await RunScanCycleAsync(identity.ApiToken, stoppingToken);
                    backoff = InitialBackoff;
                    
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
                {
                    _logger.LogWarning(
                        "Manager rejected our API token (401) reporting a detection -- waiting for the heartbeat loop to re-register.");
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Screen scan cycle failed. Retrying in {Seconds}s.", scanInterval.TotalSeconds);
                }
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

        _logger.LogInformation("Screen intelligence worker stopping.");
    }

    private async Task RunScanCycleAsync(string apiToken, CancellationToken ct)
    {
        var pngBytes = _capture.CaptureScreenPng();
        var text = _textExtractor.ExtractText(pngBytes);
        _logger.LogDebug("OCR extracted text length={Length}.", text.Length);

        if (string.IsNullOrWhiteSpace(text))
        {
            return; // OCR found no text this cycle (or the engine isn't available) -- nothing to scan
        }

        var matches = PiiDetector.Scan(text);
        foreach (var match in matches)
        {
            try
            {
                var response = await _api.ReportDetectionAsync(apiToken, match.ToRequest(), ct);

                _logger.LogWarning(
                    "[DETECTION] {Type} flagged (masked={Masked}, confidence={Confidence}, risk={Risk}) -- reported as {DetectionId}.",
                    match.DetectionType,
                    match.MaskedValue,
                    match.Confidence,
                    match.RiskScore,
                    response.DetectionId);
            }
            catch (Exception ex)
            {
                // One failed report shouldn't stop the rest of this
                // cycle's matches from being reported.
                _logger.LogWarning(ex, "Failed to report a {Type} detection -- will not retry this specific match.", match.DetectionType);
            }
        }

        // Independent of the PII scan above -- same reasoning as
        // ClipboardMonitorWorker's ScanUrlsAsync (classification and
        // detection-row creation happen server-side; this cycle just
        // forwards whatever URL-shaped text OCR picked up this pass).
        await ScanUrlsAsync(apiToken, text, ct);

        // Email phishing scanning is screen-only (not wired into
        // ClipboardMonitorWorker) -- this is specifically meant to
        // recognize an email visibly open on screen via OCR, which
        // clipboard text doesn't represent the same way. See
        // EmailContentExtractor for why this is OCR-based at all rather
        // than reading real email objects.
        await ScanEmailAsync(apiToken, text, ct);
    }

    // Mirrors ClipboardMonitorWorker.ScanUrlsAsync -- kept as its own copy
    // rather than a shared helper since the two workers don't otherwise
    // share a base class and each already has its own independent
    // PII-reporting loop above.
    private async Task ScanUrlsAsync(string apiToken, string text, CancellationToken ct)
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
                    new PhishingScanRequest(url, new DetectionContext(Source: "screen")),
                    ct);

                if (response.IsPhishing)
                {
                    _logger.LogWarning(
                        "[PHISHING] URL flagged (source=screen, confidence={Confidence}) -- reported as {DetectionId}.",
                        response.Confidence, response.DetectionId);

                    _phishingNotifier.NotifyPhishingUrl(url, response.Confidence);
                }
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
            {
                // Let the outer RunScanCycleAsync catch handle this the
                // same way it already does for PII 401s (see ExecuteAsync's
                // catch block) -- rethrow rather than swallowing here.
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to scan a screen-OCR URL for phishing.");
            }
        }
    }

    // Only fires when EmailContentExtractor recognizes this cycle's OCR
    // text as email-shaped at all (see that class's gating logic) --
    // most scan cycles won't have an email on screen, so this is a no-op
    // most of the time. Same server-classifies/agent-just-forwards
    // division of labor as ScanUrlsAsync above.
    private async Task ScanEmailAsync(string apiToken, string text, CancellationToken ct)
    {
        var candidate = EmailContentExtractor.TryExtract(text);
        if (candidate is null)
        {
            return;
        }

        try
        {
            var response = await _api.ScanEmailAsync(
                apiToken,
                new PhishingEmailScanRequest(
                    Subject: candidate.Subject,
                    Body: candidate.Body,
                    Sender: candidate.Sender,
                    Urls: candidate.UrlCount,
                    Context: new DetectionContext(Source: "screen")),
                ct);

            if (response.IsPhishing)
            {
                _logger.LogWarning(
                    "[PHISHING] Email flagged (source=screen, confidence={Confidence}) -- reported as {DetectionId}.",
                    response.Confidence, response.DetectionId);

                // Notification is a local nudge on top of the detection
                // that was just reported to the manager above -- it's a
                // no-op if warn_on_phishing isn't enabled for this
                // endpoint (see PhishingWarningState) and never throws
                // back into this scan cycle (see PhishingNotifier.Show).
                _phishingNotifier.NotifyPhishingEmail(candidate.Subject, candidate.Sender, response.Confidence);
            }
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to scan screen-OCR content for email phishing.");
        }
    }
}