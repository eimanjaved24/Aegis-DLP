using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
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
// Two independent checks per observed host (see PhishingBlocklistFeed /
// TyposquatHeuristic for what each one actually is and isn't):
//   1. A real, updatable blocklist (URLhaus) -- "known bad".
//   2. A simple, documented heuristic -- "looks like a typosquat".
// Either one qualifies as a detection. Neither is a hardened guarantee;
// see the root README before treating a match as confirmed-malicious.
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
    private static readonly TimeSpan ReDetectionCooldown = TimeSpan.FromMinutes(30);

    private readonly ILogger<PhishingUrlDetector> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly PhishingDetectionState _state;
    private readonly PhishingBlocklistFeed _blocklistFeed;
    private readonly PhishingUrlEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;

    private readonly Dictionary<string, DateTime> _recentlyFlaggedHosts = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _lastFlush = DateTime.MinValue;
    private DateTime _lastBlocklistRefresh = DateTime.MinValue;

    public PhishingUrlDetector(
        ILogger<PhishingUrlDetector> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        PhishingDetectionState state,
        PhishingBlocklistFeed blocklistFeed,
        PhishingUrlEventQueue queue,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _state = state;
        _blocklistFeed = blocklistFeed;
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

    private async Task TickAsync(CancellationToken ct)
    {
        if (!_state.Enabled)
        {
            return;
        }

        await MaybeRefreshBlocklistAsync(ct);
        CheckForegroundBrowser();
        await MaybeFlushAsync(ct);
    }

    private async Task MaybeRefreshBlocklistAsync(CancellationToken ct)
    {
        var interval = TimeSpan.FromSeconds(Math.Max(300, _options.CurrentValue.PhishingBlocklistRefreshIntervalSeconds));
        if (_blocklistFeed.HasEverLoaded && DateTime.UtcNow - _lastBlocklistRefresh < interval)
        {
            return;
        }

        _lastBlocklistRefresh = DateTime.UtcNow;
        var feedUrl = string.IsNullOrWhiteSpace(_options.CurrentValue.PhishingBlocklistFeedUrl)
            ? PhishingBlocklistFeed.DefaultFeedUrl
            : _options.CurrentValue.PhishingBlocklistFeedUrl;
        await _blocklistFeed.RefreshAsync(feedUrl, ct);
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
        var host = addressBarText is null ? null : BrowserAddressBarReader.TryExtractHost(addressBarText);
        if (host is null)
        {
            return;
        }

        if (IsRecentlyFlagged(host))
        {
            return;
        }

        if (_blocklistFeed.IsKnownBad(host))
        {
            RecordDetection(new PhishingUrlEventItem(
                Url: addressBarText!,
                Host: host,
                BrowserProcessName: processName,
                BrowserProcessId: (int)pid,
                MatchType: PhishingUrlMatchType.Blocklist,
                BlocklistSource: PhishingBlocklistFeed.SourceName,
                MatchedBrand: null,
                Notes: $"Host '{host}' matches the {PhishingBlocklistFeed.SourceName} live blocklist ({_blocklistFeed.HostCount} hosts, last refreshed {_blocklistFeed.LastSuccessfulRefreshUtc:O}).",
                OccurredAt: DateTimeOffset.UtcNow.ToString("O")));
            return;
        }

        var typosquat = TyposquatHeuristic.Check(host);
        if (typosquat.IsMatch)
        {
            RecordDetection(new PhishingUrlEventItem(
                Url: addressBarText!,
                Host: host,
                BrowserProcessName: processName,
                BrowserProcessId: (int)pid,
                MatchType: PhishingUrlMatchType.Typosquat,
                BlocklistSource: null,
                MatchedBrand: typosquat.MatchedBrand,
                Notes: typosquat.Reason!,
                OccurredAt: DateTimeOffset.UtcNow.ToString("O")));
        }
    }

    private bool IsRecentlyFlagged(string host)
    {
        if (_recentlyFlaggedHosts.TryGetValue(host, out var flaggedAt) &&
            DateTime.UtcNow - flaggedAt < ReDetectionCooldown)
        {
            return true;
        }
        return false;
    }

    private void RecordDetection(PhishingUrlEventItem item)
    {
        _recentlyFlaggedHosts[item.Host] = DateTime.UtcNow;
        _queue.Enqueue(item);
        _logger.LogWarning(
            "[PHISHING] Suspicious URL detected ({MatchType}): host='{Host}' browser={Browser} (pid {Pid}). {Notes}",
            item.MatchType, item.Host, item.BrowserProcessName, item.BrowserProcessId, item.Notes);
    }

    // Same peek-send-remove-only-on-success shape as every other queue in
    // this agent (BrowserUploadEventQueue, FileEventQueue, PrintEventQueue)
    // -- a failed POST leaves the queue untouched for retry next cycle.
    private async Task MaybeFlushAsync(CancellationToken ct)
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
        var intervalElapsed = DateTime.UtcNow - _lastFlush >= flushInterval;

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

        var batch = _queue.PeekBatch(batchSize);
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            var response = await _api.UploadPhishingUrlEventsAsync(identity.ApiToken, new PhishingUrlEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _lastFlush = DateTime.UtcNow;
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
            _lastFlush = DateTime.UtcNow;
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
