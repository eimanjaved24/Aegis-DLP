using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// URL phishing detection -- detection/logging only, never blocks
// navigation (see root README's phishing-detection section). Policy-gated
// via PhishingDetectionState: when the policy is off, this does nothing
// at all on each tick beyond checking the flag -- no foreground-window
// lookup, no address-bar read, no network call.
//
// Data source: the browser's current address bar, read via the same
// BrowserAddressBarReader/BrowserProcessMonitor infrastructure
// BrowserUploadDetector already uses -- but sampled on a timer against
// whatever browser window is currently in the foreground, not triggered
// by a file-dialog event. Passing dialogOwnerWindowHandle=0 makes
// BrowserAddressBarReader fall back to its process-id-based window search
// (see that method's remarks) instead of the dialog-owner-handle path,
// which has no meaning outside the upload-detection flow.
//
// The installed service runs in Session 0 and can't see a browser, so there
// the address comes from the per-session helper (BrowserHelperSensors ->
// OnHelperAddress); reading it in-process is only for an agent started by
// hand in a user session. See AgentDesktop.
//
// Each observed URL goes through PhishingAnalyzer -- the same pipeline
// clipboard/on-screen URLs use: threat feeds (URLhaus, PhishTank), the
// typosquat heuristic, lexical features and the local ML classifier,
// combined into a confidence (0-1), a risk score (0-100) and structured
// evidence. Any rule match is a detection, as before; the classifier adds
// ML-only detections above its high-precision threshold, and below it a
// low-risk "suspicious" warning that raises no incident. Nothing is a
// hardened guarantee; see the root README before treating a match as
// confirmed-malicious.
//
// Explicitly NOT implemented in this milestone, and not simulated here:
//   - Email phishing (subject/sender/attachment patterns) -- no real
//     mail-client integration exists on this agent yet.
//   - "Mismatched display-text vs actual link" -- reading the address bar
//     only reveals the URL actually navigated to, never an anchor tag's
//     visible text vs its href on an arbitrary page; that would need real
//     page-DOM visibility this agent doesn't have. See root README.
[SupportedOSPlatform("windows")]
public class PhishingUrlDetector : BackgroundService
{
    // How long a host that was already flagged stays "recently reported"
    // before it can be flagged again -- without this, sitting on the same
    // phishing page would queue a fresh event every single tick. Not
    // persisted across restarts (in-memory only): a restart re-flagging
    // an already-open phishing tab once more is a acceptable cost against
    // the complexity of persisting this across process lifetime.
    internal static readonly TimeSpan ReDetectionCooldown = TimeSpan.FromMinutes(30);

    // When a detection can't be queued (the encrypted queue refused the
    // write -- e.g. DPAPI or disk failure), the host is NOT given the full
    // cooldown: nothing was recorded, so it must be detected again. It is
    // retried after this short delay instead of on every 10s tick, so a
    // broken store doesn't produce an error storm while the page stays open.
    internal static readonly TimeSpan FailedEnqueueRetryDelay = TimeSpan.FromMinutes(1);

    private readonly ILogger<PhishingUrlDetector> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PhishingDetectionState _state;
    private readonly PhishingThreatFeeds _feeds;
    private readonly PhishingAnalyzer _analyzer;
    private readonly PhishingUrlEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;

    // Host -> time until which it is not re-detected: now + ReDetectionCooldown
    // after a successful enqueue, now + FailedEnqueueRetryDelay after a failed one.
    private readonly Dictionary<string, DateTime> _suppressedUntil = new(StringComparer.OrdinalIgnoreCase);

    // Same, for suspicious warnings. Kept apart so a warning never hides a
    // later real detection on the same host and never counts as a repeat.
    private readonly Dictionary<string, DateTime> _warningSuppressedUntil = new(StringComparer.OrdinalIgnoreCase);

    // Test seam for the cooldown/flush clock; always DateTime.UtcNow in production.
    internal Func<DateTime> UtcNow { get; set; } = () => DateTime.UtcNow;

    // Whether this process can see a desktop itself (test seam).
    internal bool SenseLocally { get; set; } = AgentDesktop.Available;
    // (pid, browser, session) -> see BrowserProcessMonitor.IsBrowserInSession.
    internal Func<int, string, int, bool?> BrowserInSession { get; set; } = BrowserProcessMonitor.IsBrowserInSession;
    // Addresses arrive from the tick and from each session's helper connection.
    private readonly object _analysisLock = new();

    private DateTime _lastFlush = DateTime.MinValue;
    private DateTime _lastBlocklistRefresh = DateTime.MinValue;
    private DateTime _lastPhishTankRefresh = DateTime.MinValue;

    // The last address seen and when it was analyzed: the same benign page
    // sitting in the foreground isn't re-analyzed every tick.
    private string? _lastAnalyzedText;
    private DateTime _lastAnalyzedAt = DateTime.MinValue;
    internal static readonly TimeSpan ReanalyzeSameAddressAfter = TimeSpan.FromMinutes(5);

    // Registrable domain -> detection times in the last day (risk: repeats).
    private readonly Dictionary<string, List<DateTime>> _recentDetections = new(StringComparer.Ordinal);

    public PhishingUrlDetector(
        ILogger<PhishingUrlDetector> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PhishingDetectionState state,
        PhishingThreatFeeds feeds,
        PhishingAnalyzer analyzer,
        PhishingUrlEventQueue queue,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _state = state;
        _feeds = feeds;
        _analyzer = analyzer;
        _queue = queue;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "URL phishing detection worker starting (policy-gated -- does nothing until detect_phishing_url is enabled; detection/logging only, never blocks navigation).");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await TickAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[PHISHING] Detector tick failed; will retry next cycle.");
            }

            try
            {
                var pollInterval = TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.PhishingUrlPollIntervalSeconds));
                await Task.Delay(pollInterval, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        _logger.LogInformation("URL phishing detection worker stopping.");
    }

    internal async Task TickAsync(CancellationToken ct)
    {
        if (!_state.Enabled)
        {
            return;
        }

        await MaybeRefreshBlocklistAsync(ct);
        if (SenseLocally)
        {
            CheckForegroundBrowser();
        }
        await MaybeFlushAsync(ct);
    }

    // Feeds refresh on their own timers, never per URL. A failed refresh
    // waits for the next interval (the cached list keeps being used).
    private async Task MaybeRefreshBlocklistAsync(CancellationToken ct)
    {
        var opts = _options.CurrentValue;
        var interval = TimeSpan.FromSeconds(Math.Max(300, opts.PhishingBlocklistRefreshIntervalSeconds));
        if (DateTime.UtcNow - _lastBlocklistRefresh >= interval)
        {
            _lastBlocklistRefresh = DateTime.UtcNow;
            var feedUrl = string.IsNullOrWhiteSpace(opts.PhishingBlocklistFeedUrl)
                ? PhishingBlocklistFeed.DefaultFeedUrl
                : opts.PhishingBlocklistFeedUrl;
            await _feeds.Urlhaus.RefreshAsync(feedUrl, ct);
        }

        var phishTankInterval = TimeSpan.FromSeconds(Math.Max(3600, opts.PhishTankRefreshIntervalSeconds));
        if (_state.Settings.PhishTankEnabled && DateTime.UtcNow - _lastPhishTankRefresh >= phishTankInterval)
        {
            _lastPhishTankRefresh = DateTime.UtcNow;
            await _feeds.PhishTank.RefreshAsync(PhishTankFeed.FeedUrlFor(opts.PhishTankFeedUrl, opts.PhishTankAppKey), ct);
        }
    }

    // An address a session helper read. The process it names must be that
    // browser in that helper's own session, so one session can't report (or
    // be attributed) as another.
    internal void OnHelperAddress(InteractiveSessionInfo session, BrowserAddressObserved message)
    {
        if (!_state.Enabled)
        {
            return;
        }
        if (BrowserInSession(message.BrowserProcessId, message.Browser, session.SessionId) != true)
        {
            _logger.LogDebug("[PHISHING] Session {Session}: address ignored -- pid {Pid} is not that browser in this session.",
                session.SessionId, message.BrowserProcessId);
            return;
        }
        AnalyzeAddress(message.Address, message.Browser, message.BrowserProcessId);
    }

    private void CheckForegroundBrowser()
    {
        var foregroundWindow = GetForegroundWindow();
        if (foregroundWindow == IntPtr.Zero)
        {
            return;
        }

        GetWindowThreadProcessId(foregroundWindow, out var pid);
        if (pid == 0)
        {
            return;
        }

        if (!BrowserProcessMonitor.IsBrowserProcess((int)pid, out var processName))
        {
            return;
        }

        var addressBarText = BrowserAddressBarReader.TryGetAddressBarText((int)pid, processName, dialogOwnerWindowHandle: 0, _logger);
        if (addressBarText is not null)
        {
            AnalyzeAddress(addressBarText, processName, (int)pid);
        }
    }

    // One observed address: analyze (unless it's the same address as last
    // time and recently analyzed, or its host is in cooldown) and record a
    // detection. Internal so tests can drive it without a real browser.
    internal PhishingAnalysis? AnalyzeAddress(string addressBarText, string browserProcessName, int browserProcessId)
    {
        lock (_analysisLock)
        {
            return AnalyzeAddressLocked(addressBarText, browserProcessName, browserProcessId);
        }
    }

    private PhishingAnalysis? AnalyzeAddressLocked(string addressBarText, string browserProcessName, int browserProcessId)
    {
        var url = PhishingUrlParser.TryParse(addressBarText);
        if (url is null || IsRecentlyFlagged(url.Host))
        {
            return null;
        }
        if (addressBarText == _lastAnalyzedText && UtcNow() - _lastAnalyzedAt < ReanalyzeSameAddressAfter)
        {
            return null;
        }
        _lastAnalyzedText = addressBarText;
        _lastAnalyzedAt = UtcNow();

        var analysis = _analyzer.Analyze(url, _state.Settings, PriorDetections(url.RegistrableDomain));
        if (analysis.IsSuspicious)
        {
            RecordWarning(BuildItem(url, analysis, browserProcessName, browserProcessId));
        }
        else if (analysis.IsDetection)
        {
            RecordDetection(BuildItem(url, analysis, browserProcessName, browserProcessId));
        }
        return analysis;
    }

    private PhishingUrlEventItem BuildItem(ParsedUrl url, PhishingAnalysis analysis, string browserProcessName, int browserProcessId) => new(
            Url: url.RedactedForStorage,
            Host: url.Host,
            BrowserProcessName: browserProcessName,
            BrowserProcessId: browserProcessId,
            MatchType: analysis.MatchType!.Value,
            BlocklistSource: analysis.BlocklistSource,
            MatchedBrand: analysis.MatchedBrand,
            Notes: analysis.Notes,
            OccurredAt: DateTimeOffset.UtcNow.ToString("O"),
            Confidence: analysis.Confidence,
            RiskScore: analysis.RiskScore,
            RiskBand: analysis.RiskBand,
            MlScore: analysis.MlScore,
            ModelVersion: analysis.ModelVersion,
            FeatureVersion: PhishingUrlFeatures.FeatureVersion,
            Evidence: analysis.Evidence.ToList(),
            PolicyId: _state.PolicyId,
            EventId: Guid.NewGuid().ToString());

    private int PriorDetections(string registrableDomain)
    {
        if (!_recentDetections.TryGetValue(registrableDomain, out var times))
        {
            return 0;
        }
        times.RemoveAll(t => UtcNow() - t > TimeSpan.FromDays(1));
        return times.Count;
    }

    internal bool IsRecentlyFlagged(string host) =>
        _suppressedUntil.TryGetValue(host, out var until) && UtcNow() < until;

    // The cooldown starts only once the detection is durably queued. Setting
    // it first (as before) meant a failed enqueue lost the detection AND
    // suppressed the host for the full 30 minutes. A queue failure is caught
    // here rather than escaping the tick, so this tick's flush still runs.
    internal void RecordDetection(PhishingUrlEventItem item)
    {
        try
        {
            _queue.Enqueue(item);
        }
        catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
        {
            _suppressedUntil[item.Host] = UtcNow() + FailedEnqueueRetryDelay;
            _logger.LogError(
                ex,
                "[PHISHING] Could not queue a detection for host='{Host}'; it will be re-checked in {Delay}.",
                item.Host, FailedEnqueueRetryDelay);
            return;
        }

        _suppressedUntil[item.Host] = UtcNow() + ReDetectionCooldown;
        var registrable = PhishingUrlParser.SplitRegistrable(item.Host).Registrable;
        if (_recentDetections.Count > 10_000)
        {
            _recentDetections.Clear(); // bounded memory; repeats are only a small risk bonus
        }
        if (!_recentDetections.TryGetValue(registrable, out var times))
        {
            _recentDetections[registrable] = times = new List<DateTime>();
        }
        times.Add(UtcNow());
        // Host only -- never the full URL, which can carry tokens.
        _logger.LogWarning(
            "[PHISHING] Suspicious URL detected ({MatchType}): host='{Host}' browser={Browser} (pid {Pid}). {Notes}",
            item.MatchType, item.Host, item.BrowserProcessName, item.BrowserProcessId, item.Notes);
    }

    // A suspicious address: recorded once per host and cooldown, low risk.
    private void RecordWarning(PhishingUrlEventItem item)
    {
        var now = UtcNow();
        if (_warningSuppressedUntil.TryGetValue(item.Host, out var until) && now < until)
        {
            return;
        }
        if (_warningSuppressedUntil.Count > 10_000)
        {
            _warningSuppressedUntil.Clear(); // bounded memory; at worst a warning repeats
        }
        try
        {
            _queue.Enqueue(item);
        }
        catch (Exception ex) when (ex is SecureStorageException or IOException or UnauthorizedAccessException)
        {
            _warningSuppressedUntil[item.Host] = now + FailedEnqueueRetryDelay;
            _logger.LogError(ex, "[PHISHING] Could not queue a warning for host='{Host}'.", item.Host);
            return;
        }
        _warningSuppressedUntil[item.Host] = now + ReDetectionCooldown;
        // Host only, as for a detection.
        _logger.LogInformation("[PHISHING] Suspicious address, not confirmed: host='{Host}' browser={Browser} (pid {Pid}). {Notes}",
            item.Host, item.BrowserProcessName, item.BrowserProcessId, item.Notes);
    }

    // Same peek-send-remove-only-on-success shape as every other queue in
    // this agent (BrowserUploadEventQueue, FileEventQueue, PrintEventQueue)
    // -- a failed POST leaves the queue untouched for retry next cycle.
    internal async Task MaybeFlushAsync(CancellationToken ct)
    {
        var queued = _queue.Count();
        if (queued == 0)
        {
            return;
        }

        var opts = _options.CurrentValue;
        var flushInterval = TimeSpan.FromSeconds(Math.Max(5, opts.PhishingUrlFlushIntervalSeconds));
        var batchSize = Math.Max(1, opts.PhishingUrlBatchSize);
        var thresholdHit = queued >= batchSize;
        var intervalElapsed = UtcNow() - _lastFlush >= flushInterval;

        if (!thresholdHit && !intervalElapsed)
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("[PHISHING] Not registered with the manager yet -- {Count} phishing URL event(s) remain queued locally.", queued);
            return;
        }

        // Size-bounded: never more than PhishingUploadBatcher.MaxRequestBytes
        // on the wire, however long the queued URLs are -- see that class.
        var peeked = _queue.PeekBatch(batchSize, out var linesThrough, out var linesRead);
        var batch = PhishingUploadBatcher.TakeBatch(peeked);
        if (batch.Count == 0)
        {
            // Only unreadable lines at the head: drop them so they can't
            // block the queue forever.
            if (linesRead > 0)
            {
                _queue.RemoveFlushed(linesRead);
            }
            return;
        }

        try
        {
            var response = await _api.UploadPhishingUrlEventsAsync(identity.ApiToken, new PhishingUrlEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(linesThrough[batch.Count - 1]);
            _lastFlush = UtcNow();
            _logger.LogInformation(
                "[PHISHING] Flushed {Sent} phishing URL event(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
                batch.Count, response.Inserted, _queue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _lastFlush = UtcNow();
            _logger.LogWarning(
                ex,
                "[PHISHING] Failed to flush queued phishing URL events to the manager -- still buffered locally ({Remaining} events), will retry next cycle.",
                _queue.Count());
        }
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
}
