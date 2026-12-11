using System.Net;
using System.Text.Json;
using System.Threading.Channels;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Services;

// Network monitoring, Phase 1 -- the running service. Off unless a
// monitor_network policy is enabled for this endpoint. When on:
//   * every poll_interval_seconds (default 15) the connection tables are
//     read on a thread-pool thread and diffed by NetworkTracker;
//   * ETW (connections / DNS) is started if the policy asks and Windows
//     allows it; its records go through a bounded channel (drops counted);
//   * with flow_statistics, TCP extended statistics are enabled for up to
//     flow_max_connections connections and read once per poll; an open
//     connection whose bytes moved is reported (connection_flow) at most
//     once per flow_report_interval_seconds (NetworkFlowStats.cs);
//   * changes are analyzed (NetworkAnalyzer), rate-limited
//     (event_rate_limit_per_minute; alerts always kept), queued encrypted
//     and uploaded in batches; health is reported every minute.
// No failure here stops the agent or any other module.
public sealed class NetworkMonitor : BackgroundService
{
    private const int EtwChannelCapacity = 5000;

    private readonly ILogger<NetworkMonitor> _logger;
    private readonly PolicyStore _policyStore;
    private readonly ConfigStore _configStore;
    private readonly ManagerApiClient _api;
    private readonly NetworkEventQueue _queue;
    private readonly INetworkConnectionSource _table;
    private readonly INetworkEtwSource _etw;
    private readonly NetworkTracker _tracker;
    private readonly NetworkAnalyzer _analyzer;
    private readonly INetworkThreatLookup? _threats;
    private readonly NetworkFlowSampler _flows;
    private readonly Channel<EtwNetworkRecord> _etwRecords = Channel.CreateBounded<EtwNetworkRecord>(
        new BoundedChannelOptions(EtwChannelCapacity) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true });

    private NetworkPolicySnapshot _policy = NetworkPolicySnapshot.None;
    private DateTime _lastPoll = DateTime.MinValue;
    private DateTime? _lastSnapshotOk;
    private string? _tableError;
    private int _tableFailures;
    private long _emitted;
    private long _dropped;
    private long _etwDropped;
    private int _restarts;
    // ETW recovery: restarts since the last session that stayed up
    // EtwStableAfter, and when the last one was attempted / came up.
    private int _etwFailures;
    private DateTime? _lastEtwAttempt;
    private DateTime? _etwRunningSince;
    private DateTime? _lastUpload;
    private DateTime? _lastEvent;
    private readonly Queue<DateTime> _rateWindow = new();

    public NetworkMonitor(
        ILogger<NetworkMonitor> logger, PolicyStore policyStore, ConfigStore configStore, ManagerApiClient api, NetworkEventQueue queue,
        INetworkConnectionSource table, INetworkEtwSource etw, IProcessInfoResolver processes, INetworkThreatLookup? threats = null,
        ITcpFlowCounterSource? flowCounters = null)
    {
        _flows = new NetworkFlowSampler(flowCounters);
        _logger = logger;
        _policyStore = policyStore;
        _configStore = configStore;
        _api = api;
        _queue = queue;
        _table = table;
        _etw = etw;
        _threats = threats;
        _tracker = new NetworkTracker(processes);
        _analyzer = new NetworkAnalyzer(threats);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var lastFlush = DateTime.MinValue;
        var lastHealth = DateTime.MinValue;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    ApplyPolicy();
                    var now = DateTime.UtcNow;
                    if (_policy.Active)
                    {
                        RecoverEtw(now);
                        DrainEtw(now);
                        if (now - _lastPoll >= TimeSpan.FromSeconds(_policy.Settings.PollIntervalSeconds))
                        {
                            await PollAsync(now, ct);
                        }
                    }
                    if (now - lastFlush >= TimeSpan.FromSeconds(20))
                    {
                        lastFlush = now;
                        await FlushAsync(ct);
                    }
                    if (now - lastHealth >= TimeSpan.FromSeconds(60))
                    {
                        lastHealth = now;
                        await ReportHealthAsync(ct);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "[NETWORK] Monitoring cycle failed; continuing.");
                }
                await Task.Delay(TimeSpan.FromSeconds(1), ct).ContinueWith(_ => { });
            }
        }
        finally
        {
            _etw.Stop();
        }
    }

    // Starts / stops collection when the policy changes.
    internal void ApplyPolicy()
    {
        NetworkPolicySnapshot next;
        try
        {
            next = NetworkPolicySnapshot.FromPolicies(_policyStore.Load()?.Policies);
        }
        catch (Exception)
        {
            next = _policy;
        }
        // Same policy and version: nothing to do (settings hold lists, so
        // compare identity, not the records).
        if (next.Active == _policy.Active && next.PolicyId == _policy.PolicyId && next.PolicyVersion == _policy.PolicyVersion) return;
        var wasActive = _policy.Active;
        _policy = next;
        if (!next.Active)
        {
            _etw.Stop();
            _flows.DisableAll(_tracker.Active);
            _tracker.Reset();
            _logger.LogInformation("[NETWORK] Network monitoring off (no enabled monitor_network policy).");
            return;
        }
        if (!wasActive)
        {
            _tracker.Reset(); // the first snapshot is the baseline again
            _restarts++;
        }
        var s = next.Settings;
        _etwFailures = 0;
        _lastEtwAttempt = null;
        _etwRunningSince = null; // not timed: its first failure is retried at once
        var status = StartEtw(s);
        _logger.LogInformation("[NETWORK] Network monitoring on: poll every {Interval}s, tcp {Tcp}, udp {Udp}; ETW {Status}{Detail}.",
            s.PollIntervalSeconds, s.Tcp, s.Udp, status, _etw.Detail is null ? "" : $" ({_etw.Detail})");
    }

    private string StartEtw(NetworkSettings s) => _etw.Start(s.EtwConnections && s.Tcp, s.DnsMonitoring, r =>
    {
        if (!_etwRecords.Writer.TryWrite(r)) Interlocked.Increment(ref _etwDropped);
    });

    // A session that failed after starting (processing error, or stopped
    // from outside) is restarted: at once, then 1, 2, 4 ... 10 min after the
    // previous attempt. A restart only counts as recovered once the session
    // has stayed up EtwStableAfter: a session that keeps dying right after
    // it starts follows the backoff, never a restart every cycle.
    // access_denied / unsupported are conditions of the machine, not
    // transient failures, and are not retried in a loop.
    internal static readonly TimeSpan EtwStableAfter = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan EtwFirstBackoff = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan EtwMaxBackoff = TimeSpan.FromMinutes(10);

    internal static TimeSpan EtwRetryDelay(int failures) => failures <= 0 ? TimeSpan.Zero
        : TimeSpan.FromTicks(Math.Min(EtwFirstBackoff.Ticks << Math.Min(failures - 1, 10), EtwMaxBackoff.Ticks));

    internal void RecoverEtw(DateTime now)
    {
        var s = _policy.Settings;
        if (!_policy.Active || !(s.EtwConnections && s.Tcp || s.DnsMonitoring)) return;
        var status = _etw.Status;
        if (status == "running")
        {
            if (_etwFailures > 0 && _etwRunningSince is { } since && now - since >= EtwStableAfter)
            {
                _etwFailures = 0;
                _logger.LogInformation("[NETWORK] ETW session stable for {Minutes} min after a restart.", EtwStableAfter.TotalMinutes);
            }
            return;
        }
        if (status != "failed") return;
        var delay = EtwRetryDelay(_etwFailures);
        if (_lastEtwAttempt is { } last && now < last + delay) return;
        var detail = _etw.Detail;
        status = StartEtw(s);
        _restarts++;
        _etwFailures++;
        _lastEtwAttempt = now;
        if (status == "running")
        {
            _etwRunningSince = now;
            _logger.LogInformation("[NETWORK] ETW session restarted after a failure ({Detail}); restart {Count} in a row.", detail, _etwFailures);
            return;
        }
        _etwRunningSince = null;
        _logger.LogWarning("[NETWORK] ETW session restart failed ({Status}: {Detail}); next attempt in {Seconds}s.", status, _etw.Detail, EtwRetryDelay(_etwFailures).TotalSeconds);
    }

    internal async Task PollAsync(DateTime now, CancellationToken ct)
    {
        _lastPoll = now;
        var s = _policy.Settings;
        NetworkSnapshot snapshot;
        try
        {
            snapshot = await Task.Run(() => _table.Read(s.Tcp, s.Udp), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _tableFailures++;
            _tableError = ex.GetType().Name;
            return;
        }
        if (snapshot.Endpoints.Count == 0 && snapshot.Errors.Count > 0)
        {
            // Nothing read: never treat that as "every connection closed".
            _tableFailures++;
            _tableError = string.Join("; ", snapshot.Errors);
            return;
        }
        _tableFailures = snapshot.Errors.Count > 0 ? _tableFailures + 1 : 0;
        _tableError = snapshot.Errors.Count > 0 ? string.Join("; ", snapshot.Errors) : null;
        _lastSnapshotOk = now;
        var changes = _tracker.ApplySnapshot(snapshot, now, s);
        _flows.Sample(_tracker.Active, now, s, s.PollIntervalSeconds);
        // Periodic volume reports, except for connections that already have
        // an event in this batch (it carries the same counters).
        var inBatch = changes.Where(c => c.Connection is not null).Select(c => c.Connection!.Key).ToHashSet(StringComparer.Ordinal);
        foreach (var c in _tracker.Active)
        {
            if (!inBatch.Contains(c.Key) && NetworkFlowSampler.Due(c, now, s))
            {
                changes.Add(new TrackerChange(NetworkEventTypes.ConnectionFlow, NetworkSourceTypes.TcpEstats, c));
            }
        }
        Emit(changes, now);
    }

    private void DrainEtw(DateTime now)
    {
        var budget = 2000;
        var changes = new List<TrackerChange>();
        while (budget-- > 0 && _etwRecords.Reader.TryRead(out var r))
        {
            changes.AddRange(_tracker.ApplyEtw(r, now, _policy.Settings));
        }
        if (changes.Count > 0) Emit(changes, now);
    }

    private void Emit(List<TrackerChange> changes, DateTime now)
    {
        var limit = _policy.Settings.EventRateLimitPerMinute;
        foreach (var original in changes)
        {
            var change = original.Connection is { } conn
                ? original with { Flow = NetworkFlowSampler.ReportFor(conn, original.ClosedBasis is not null) }
                : original;
            var result = _analyzer.Analyze(change, _policy.Settings, now);
            while (_rateWindow.Count > 0 && now - _rateWindow.Peek() > TimeSpan.FromMinutes(1)) _rateWindow.Dequeue();
            if (_rateWindow.Count >= limit && !result.Alert)
            {
                _dropped++; // over the per-minute budget: counted, never silent
                continue;
            }
            _rateWindow.Enqueue(now);
            var item = NetworkEventBuilder.Build(change, result, _policy, now);
            if (_queue.Enqueue(item))
            {
                _emitted++;
                _lastEvent = now;
                // Only a queued event moves the delta reference.
                if (change.Connection is { } delivered && change.Flow is { } flow) NetworkFlowSampler.MarkDelivered(delivered, flow, now);
            }
            else
            {
                _dropped++;
            }
        }
    }

    internal async Task FlushAsync(CancellationToken ct)
    {
        var identity = _configStore.Load();
        if (identity is null) return;
        for (var round = 0; round < 5; round++)
        {
            var batch = _queue.PeekBatch(500);
            if (batch.Count == 0) return;
            try
            {
                await _api.UploadNetworkEventsAsync(identity.ApiToken, new NetworkEventBatchRequest(batch), ct);
                _queue.RemoveFlushed(batch.Count);
                _lastUpload = DateTime.UtcNow;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.BadRequest)
            {
                // The manager refused something in the batch. Resending it
                // unchanged would block the queue for good: split it in halves
                // until the refused event(s) are isolated, deliver the rest,
                // and drop only what is refused on its own (about 2 log2(n)
                // requests for one bad event). A failure other than 400 on the
                // way leaves the batch queued; event_id makes the resend of the
                // halves already delivered harmless.
                try
                {
                    var refused = await SendIsolatingRefusedAsync(identity.ApiToken, batch, ct);
                    _dropped += refused;
                    _queue.RemoveFlushed(batch.Count);
                    _logger.LogWarning("[NETWORK] Batch refused by the manager: {Refused} of {Count} event(s) dropped, the rest delivered.", refused, batch.Count);
                }
                catch (Exception inner) when (inner is not OperationCanceledException || !ct.IsCancellationRequested)
                {
                    _logger.LogDebug(inner, "[NETWORK] Upload failed; {Count} event(s) stay queued.", _queue.Count());
                    return;
                }
            }
            catch (Exception ex)
            {
                // Kept for the next flush (every 20 s); event_id makes a resend harmless.
                _logger.LogDebug(ex, "[NETWORK] Upload failed; {Count} event(s) stay queued.", _queue.Count());
                return;
            }
        }
    }

    // Uploads the items, splitting a refused (400) set in halves; returns how
    // many were refused on their own. Any other failure propagates.
    private async Task<int> SendIsolatingRefusedAsync(string apiToken, List<NetworkEventItem> items, CancellationToken ct)
    {
        if (items.Count == 0) return 0;
        try
        {
            await _api.UploadNetworkEventsAsync(apiToken, new NetworkEventBatchRequest(items), ct);
            _lastUpload = DateTime.UtcNow;
            return 0;
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.BadRequest)
        {
            if (items.Count == 1)
            {
                _logger.LogWarning("[NETWORK] Manager refused network event {EventId} ({Type}); dropped so the queue keeps moving.", items[0].EventId, items[0].EventType);
                return 1;
            }
            var half = items.Count / 2;
            return await SendIsolatingRefusedAsync(apiToken, items.GetRange(0, half), ct)
                + await SendIsolatingRefusedAsync(apiToken, items.GetRange(half, items.Count - half), ct);
        }
    }

    internal NetworkHealthReport Health(DateTime now)
    {
        var s = _policy.Settings;
        NetworkSourceHealth Off() => new("disabled", null, null, 0, null);
        var etwStatus = _etw.Status;
        var table = !_policy.Active ? Off()
            : _lastSnapshotOk is null && _tableFailures == 0 ? new NetworkSourceHealth("starting", null, null, 0, null)
            : new NetworkSourceHealth(_tableFailures == 0 ? "healthy" : "failed", _tableError, _lastSnapshotOk?.ToString("O"), _tableFailures, null);
        NetworkSourceHealth Etw(bool wanted) => !_policy.Active || !wanted ? Off()
            : new NetworkSourceHealth(etwStatus, etwStatus == "running" ? $"port byte order: {_tracker.EtwPortOrder}" : _etw.Detail, null, 0,
                _etw.EventsLost + Interlocked.Read(ref _etwDropped));
        var intel = !_policy.Active || !s.ThreatIntel ? Off()
            : _threats is null ? new NetworkSourceHealth("unsupported", "no threat feed in this build", null, 0, null)
            : new NetworkSourceHealth(_threats.Status == "available" ? "healthy" : _threats.Status,
                _threats.Status == "available" ? null : "URLhaus / PhishTank feeds are refreshed by the detect_phishing_url policy", null, 0, null);
        var flowStatus = _policy.Active ? _flows.HealthStatus(s) : "disabled";
        var flowHealth = new NetworkSourceHealth(flowStatus,
            flowStatus switch
            {
                "access_denied" => "TCP extended statistics need administrator / LocalSystem; no byte counts",
                "unsupported" => "no flow counter source in this build",
                _ => _flows.LastError is { } err ? $"last error: {err}" : $"{_flows.EnabledCount} connection(s) counted",
            }, null, 0, null);
        return new NetworkHealthReport(
            now.ToString("O"), _policy.Active, _policy.PolicyVersion, table, Etw(s.EtwConnections && s.Tcp), Etw(s.DnsMonitoring), intel,
            _tracker.Count, _tracker.TcpCount, _tracker.UdpCount, _queue.Count(), _emitted, _dropped + _tracker.Overflowed, _restarts,
            _lastUpload?.ToString("O"), _lastEvent?.ToString("O"), Environment.OSVersion.VersionString,
            flowHealth, _policy.Active ? _flows.EnabledCount : 0);
    }

    private async Task ReportHealthAsync(CancellationToken ct)
    {
        var identity = _configStore.Load();
        if (identity is null) return;
        try
        {
            await _api.UploadNetworkHealthAsync(identity.ApiToken, Health(DateTime.UtcNow), ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "[NETWORK] Health report failed.");
        }
    }

    public override void Dispose()
    {
        _etw.Dispose();
        base.Dispose();
    }
}

// Encrypted, bounded, file-backed queue (same design as the other event
// queues): %ProgramData%\EndpointDLP\network-events-queue.jsonl.
public sealed class NetworkEventQueue
{
    public const int MaxQueuedEvents = 20_000;
    private readonly object _lock = new();
    private readonly string _path;
    private readonly ISecureFileStore _store;

    public NetworkEventQueue(string? configDir = null, ISecureFileStore? store = null)
    {
        _path = Path.Combine(configDir ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointDLP"),
            "network-events-queue.jsonl");
        _store = store ?? new DpapiSecureFileStore(new DpapiEncryptionService());
    }

    public bool Enqueue(NetworkEventItem item)
    {
        lock (_lock)
        {
            if (_store.CountLines(_path) >= MaxQueuedEvents) return false;
            _store.AppendEncryptedLine(_path, JsonSerializer.SerializeToUtf8Bytes(item));
            return true;
        }
    }

    public List<NetworkEventItem> PeekBatch(int max)
    {
        lock (_lock)
        {
            var list = new List<NetworkEventItem>();
            foreach (var line in _store.ReadDecryptedLines(_path, max))
            {
                try
                {
                    if (JsonSerializer.Deserialize<NetworkEventItem>(line) is { } e) list.Add(e);
                }
                catch (JsonException)
                {
                    // A corrupt line is dropped with the batch.
                }
            }
            return list;
        }
    }

    public void RemoveFlushed(int count)
    {
        lock (_lock) _store.RemoveLines(_path, count);
    }

    public int Count()
    {
        lock (_lock) return _store.CountLines(_path);
    }
}

// The phishing module's URLhaus / PhishTank host sets, read-only. Nothing is
// downloaded for network monitoring; the feeds are refreshed (and their
// provenance / format checked) by the detect_phishing_url pipeline.
public sealed class PhishingFeedNetworkLookup : INetworkThreatLookup
{
    private readonly PhishingThreatFeeds _feeds;

    public PhishingFeedNetworkLookup(PhishingThreatFeeds feeds) => _feeds = feeds;

    public string Status
    {
        get
        {
            var u = _feeds.Urlhaus;
            if (!u.HasEverLoaded) return "not_loaded";
            return u.IsStale(PhishingThreatFeeds.StaleAfter, DateTime.UtcNow) ? "stale" : "available";
        }
    }

    public string? Match(string hostOrIp)
    {
        if (_feeds.Urlhaus.ContainsHost(hostOrIp)) return PhishingBlocklistFeed.SourceName;
        if (_feeds.PhishTank.HasEverLoaded && _feeds.PhishTank.ContainsHost(hostOrIp)) return PhishTankFeed.SourceName;
        return null;
    }
}
