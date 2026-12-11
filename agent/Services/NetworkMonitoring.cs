using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// Network monitoring, Phase 1 -- the pure part: settings, connection
// tracking, detection rules and risk. Collection is in
// NetworkConnectionTable.cs (connection tables) and NetworkEtwSource.cs
// (ETW); the lifecycle in NetworkMonitor.cs.
//
// Metadata only: who connected where, when, over which protocol, from which
// process (and its Windows account), which names were resolved, and -- for
// TCP, where Windows allows it -- how many bytes moved (NetworkFlowStats.cs).
// No packets, no payloads, no URLs, no HTTP / TLS contents. Monitoring and
// alerting only: nothing here blocks traffic or changes the firewall.

public static class NetworkPolicyTypes
{
    public const string MonitorNetwork = "monitor_network";
}

public static class NetworkEventTypes
{
    public const string ConnectionObserved = "connection_observed";
    public const string ConnectionStateChanged = "connection_state_changed";
    public const string ConnectionClosed = "connection_closed";
    // Periodic traffic-volume report of an open TCP connection.
    public const string ConnectionFlow = "connection_flow";
    public const string UdpEndpointObserved = "udp_endpoint_observed";
    public const string UdpEndpointClosed = "udp_endpoint_closed";
    public const string DnsQuery = "dns_query";

    public static readonly IReadOnlyList<string> All = new[]
    {
        ConnectionObserved, ConnectionStateChanged, ConnectionClosed, ConnectionFlow, UdpEndpointObserved, UdpEndpointClosed, DnsQuery,
    };
}

public static class NetworkSourceTypes
{
    public const string ConnectionTable = "connection_table";
    public const string EtwKernelNetwork = "etw_kernel_network";
    public const string EtwDnsClient = "etw_dns_client";
    public const string TcpEstats = "tcp_estats";
}

public static class NetworkRules
{
    public const string BlockedIp = "NET-BLOCKED-IP";
    public const string BlockedDomain = "NET-BLOCKED-DOMAIN";
    public const string ThreatIntel = "NET-THREAT-INTEL";
    public const string SuspiciousPort = "NET-SUSPICIOUS-PORT";
    public const string SensitiveProcess = "NET-SENSITIVE-PROCESS";
    public const string HighRate = "NET-HIGH-RATE";
    public const string RepeatedFailure = "NET-REPEATED-FAILURE";
    // Traffic volume (need flow statistics).
    public const string LargeUpload = "NET-LARGE-UPLOAD";
    public const string SensitiveUpload = "NET-SENSITIVE-UPLOAD";
    public const string ProcessVolume = "NET-PROCESS-VOLUME";
    public const string RepeatedHighVolume = "NET-REPEATED-HIGH-VOLUME";
    public const string LargeDownload = "NET-LARGE-DOWNLOAD";

    public static readonly IReadOnlyList<string> All = new[]
    {
        BlockedIp, BlockedDomain, ThreatIntel, SuspiciousPort, SensitiveProcess, HighRate, RepeatedFailure,
        LargeUpload, SensitiveUpload, ProcessVolume, RepeatedHighVolume, LargeDownload,
    };
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

public sealed record NetworkSettings(
    int PollIntervalSeconds,
    bool Tcp,
    bool Udp,
    bool IncludeLoopback,
    bool IncludeListeners,
    bool EtwConnections,
    bool DnsMonitoring,
    bool ProcessPaths,
    IReadOnlyList<NetworkAddresses.Cidr> BlockedIps,
    IReadOnlyList<NetworkAddresses.Cidr> AllowedIps,
    IReadOnlyList<string> BlockedDomains,
    IReadOnlyList<string> AllowedDomains,
    IReadOnlySet<int> SuspiciousPorts,
    IReadOnlySet<string> SensitiveProcesses,
    IReadOnlySet<string> ExcludedProcesses,
    bool ThreatIntel,
    int MaxNewConnectionsPerMinute,
    int FailedAttemptsThreshold,
    int EventRateLimitPerMinute,
    int AlertMinRisk,
    int RetentionDays,
    bool FlowStatistics = true,
    int FlowReportIntervalSeconds = 300,
    int FlowMaxConnections = 512,
    long LargeUploadBytes = 100L * NetworkSettings.Mb,
    long SensitiveUploadBytes = 10L * NetworkSettings.Mb,
    long LargeDownloadBytes = 1024L * NetworkSettings.Mb,
    long ProcessUploadBytesPerHour = 500L * NetworkSettings.Mb,
    int RepeatedHighVolumeCount = 3)
{
    public const long Mb = 1024L * 1024L;

    public static readonly IReadOnlyList<int> DefaultSuspiciousPorts = new[] { 23, 1337, 4444, 5555, 6667, 31337 };
    public static readonly NetworkSettings Default = From(null);

    // Every key optional; an invalid value (the manager validates first)
    // falls back to its default.
    public static NetworkSettings From(NetworkConfig? c)
    {
        static int Range(int? v, int min, int max, int d) => v is { } x && x >= min && x <= max ? x : d;
        static HashSet<string> Names(List<string>? l) =>
            (l ?? new List<string>()).Where(n => !string.IsNullOrWhiteSpace(n) && n.Length <= 260)
                .Select(n => n.Trim().ToLowerInvariant()).ToHashSet(StringComparer.Ordinal);
        var protocols = c?.Protocols is { Count: > 0 } p ? p : new List<string> { "tcp", "udp" };
        return new NetworkSettings(
            PollIntervalSeconds: Range(c?.PollIntervalSeconds, 5, 300, 15),
            Tcp: protocols.Contains("tcp"),
            Udp: protocols.Contains("udp"),
            IncludeLoopback: c?.IncludeLoopback ?? false,
            IncludeListeners: c?.IncludeListeners ?? true,
            EtwConnections: c?.EtwConnections ?? true,
            DnsMonitoring: c?.DnsMonitoring ?? true,
            ProcessPaths: c?.ProcessPaths ?? false,
            BlockedIps: (c?.BlockedIps ?? new()).Select(NetworkAddresses.ParseCidr).OfType<NetworkAddresses.Cidr>().ToList(),
            AllowedIps: (c?.AllowedIps ?? new()).Select(NetworkAddresses.ParseCidr).OfType<NetworkAddresses.Cidr>().ToList(),
            BlockedDomains: (c?.BlockedDomains ?? new()).Select(NetworkAddresses.NormalizeDomain).OfType<string>().Distinct().ToList(),
            AllowedDomains: (c?.AllowedDomains ?? new()).Select(NetworkAddresses.NormalizeDomain).OfType<string>().Distinct().ToList(),
            SuspiciousPorts: (c?.SuspiciousPorts ?? DefaultSuspiciousPorts.ToList()).Where(x => x is > 0 and <= 65535).ToHashSet(),
            SensitiveProcesses: Names(c?.SensitiveProcesses),
            ExcludedProcesses: Names(c?.ExcludedProcesses),
            ThreatIntel: c?.ThreatIntel ?? true,
            MaxNewConnectionsPerMinute: Range(c?.MaxNewConnectionsPerMinute, 10, 100_000, 120),
            FailedAttemptsThreshold: Range(c?.FailedAttemptsThreshold, 2, 1000, 5),
            EventRateLimitPerMinute: Range(c?.EventRateLimitPerMinute, 60, 100_000, 600),
            AlertMinRisk: Range(c?.AlertMinRisk, 0, 100, 50),
            RetentionDays: Range(c?.RetentionDays, 1, 365, 30),
            FlowStatistics: c?.FlowStatistics ?? true,
            FlowReportIntervalSeconds: Range(c?.FlowReportIntervalSeconds, 60, 3600, 300),
            FlowMaxConnections: Range(c?.FlowMaxConnections, 16, 4096, 512),
            LargeUploadBytes: Range(c?.LargeUploadMb, 1, 102_400, 100) * Mb,
            SensitiveUploadBytes: Range(c?.SensitiveUploadMb, 1, 102_400, 10) * Mb,
            LargeDownloadBytes: Range(c?.LargeDownloadMb, 1, 1_048_576, 1024) * Mb,
            ProcessUploadBytesPerHour: Range(c?.ProcessUploadMbPerHour, 1, 1_048_576, 500) * Mb,
            RepeatedHighVolumeCount: Range(c?.RepeatedHighVolumeCount, 2, 100, 3));
    }
}

public sealed record NetworkPolicySnapshot(bool Active, string? PolicyId, string? PolicyVersion, NetworkSettings Settings)
{
    public static readonly NetworkPolicySnapshot None = new(false, null, null, NetworkSettings.Default);

    public static NetworkPolicySnapshot FromPolicies(IEnumerable<PolicyItem>? policies)
    {
        var p = policies?.FirstOrDefault(x => x.Type == NetworkPolicyTypes.MonitorNetwork && x.Enabled);
        return p is null ? None : new NetworkPolicySnapshot(true, p.Id, p.UpdatedAt, NetworkSettings.From(p.NetworkConfig));
    }
}

// ---------------------------------------------------------------------------
// Connection tracking
// ---------------------------------------------------------------------------

public sealed class TrackedConnection
{
    public required string Key { get; init; }            // tuple key (unique while it exists)
    public required string ConnectionKey { get; set; }   // tuple + process identity (stable across agent restarts)
    public required string Protocol { get; init; }
    public required string AddressFamily { get; init; }
    public required IPAddress Local { get; init; }
    public required int LocalPort { get; init; }
    public IPAddress? Remote { get; init; }
    public int? RemotePort { get; init; }
    public string? State { get; set; }
    public required ProcessInfo Process { get; set; }
    public required string Direction { get; set; }
    public required DateTime FirstSeen { get; init; }
    public DateTime LastSeen { get; set; }
    public int Observations { get; set; }
    public int Misses { get; set; }
    public bool ReachedEstablished { get; set; }
    public HashSet<string> Sources { get; } = new(StringComparer.Ordinal);
    public string? RemoteDomain { get; set; }
    // How RemoteDomain was attributed (null when no DNS answer covered the address).
    public DomainAttribution? Domain { get; set; }
    // Present in the first snapshot after monitoring started.
    public bool Baseline { get; init; }
    public FlowState Flow { get; } = new();
}

// Evidence for a connection's domain: a DNS answer this agent saw returned
// the remote address. Basis: dns_same_process (the connecting process made
// the lookup) | dns_other_process. Confidence: high (one candidate, same
// process, <= 120 s old) | medium (one candidate) | low (several names map to
// this address -- shared hosting / CDN: never proof of one site).
public sealed record DomainAttribution(string Domain, string Basis, string Confidence, int Candidates, DateTime ObservedAt);

public sealed record TrackerChange(
    string EventType,
    string SourceType,
    TrackedConnection? Connection,
    string? PreviousState = null,
    string? ClosedBasis = null,
    bool Baseline = false,
    EtwNetworkRecord? Dns = null,
    ProcessInfo? DnsProcess = null,
    NetworkFlowReport? Flow = null);

public sealed class NetworkTracker
{
    public const int MaxTracked = 20_000;
    public const int MissesBeforeClose = 2;
    private const int CalibrationVotes = 20;
    private static readonly TimeSpan RecentlyClosedTtl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan DnsMapTtl = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan DnsRepeatWindow = TimeSpan.FromSeconds(60);
    // Transitions worth an event; the others are tracked silently.
    private static readonly HashSet<string> ReportedStates = new(StringComparer.Ordinal) { "established", "close_wait", "time_wait" };

    private readonly Dictionary<string, TrackedConnection> _active = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _recentlyClosed = new(StringComparer.Ordinal);
    // Address -> the names (at most MaxDomainsPerIp, newest first) whose DNS
    // answers returned it, when, and which process asked.
    private readonly Dictionary<string, List<(string Domain, DateTime At, int Pid)>> _ipToDomain = new(StringComparer.Ordinal);
    private const int MaxDomainsPerIp = 4;
    private static readonly TimeSpan HighConfidenceAge = TimeSpan.FromSeconds(120);
    private readonly Dictionary<string, DateTime> _recentDns = new(StringComparer.Ordinal);
    private readonly IProcessInfoResolver _processes;
    private bool _baselineDone;
    private int _portOrderVotes; // > 0: ETW ports arrive in host order, < 0: need a byte swap

    public NetworkTracker(IProcessInfoResolver processes) => _processes = processes;

    public int Count => _active.Count;
    public int TcpCount => _active.Values.Count(c => c.Protocol == "tcp");
    public int UdpCount => _active.Values.Count(c => c.Protocol == "udp");
    public IEnumerable<TrackedConnection> Active => _active.Values;
    public long Overflowed { get; private set; }
    public string EtwPortOrder => _portOrderVotes switch { > 0 => "host", < 0 => "network (swapped)", _ => "not calibrated" };

    public void Reset()
    {
        _active.Clear();
        _recentlyClosed.Clear();
        _baselineDone = false;
    }

    // One connection-table snapshot.
    public List<TrackerChange> ApplySnapshot(NetworkSnapshot snapshot, DateTime now, NetworkSettings s)
    {
        var changes = new List<TrackerChange>();
        var baseline = !_baselineDone;
        var listening = snapshot.Endpoints
            .Where(e => e.Protocol == "tcp" && e.TcpState == "listen")
            .Select(e => (Port: e.LocalPort, Ip: NetworkAddresses.Format(e.LocalAddress)))
            .ToHashSet();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var e in snapshot.Endpoints)
        {
            if (!Wanted(e, s)) continue;
            var key = TupleKey(e.Protocol, e.LocalAddress, e.LocalPort, e.RemoteAddress, e.RemotePort, e.ProcessId);
            seen.Add(key);
            if (_active.TryGetValue(key, out var c))
            {
                c.LastSeen = now;
                c.Observations++;
                c.Misses = 0;
                c.Sources.Add(NetworkSourceTypes.ConnectionTable);
                // TIME_WAIT sockets are reported with PID 0: keep the attribution.
                if (e.ProcessId != 0 && e.ProcessId != c.Process.Pid)
                {
                    changes.Add(Close(c, now, "inferred", NetworkSourceTypes.ConnectionTable));
                    _active.Remove(key);
                    changes.AddRange(Open(e, key, now, s, baseline: false, listening, NetworkSourceTypes.ConnectionTable));
                    continue;
                }
                if (e.TcpState is { } st && st != c.State)
                {
                    var prev = c.State;
                    c.State = st;
                    if (st == "established") c.ReachedEstablished = true;
                    if (ReportedStates.Contains(st))
                    {
                        changes.Add(new TrackerChange(NetworkEventTypes.ConnectionStateChanged, NetworkSourceTypes.ConnectionTable, c, PreviousState: prev));
                    }
                }
                continue;
            }
            if (_recentlyClosed.ContainsKey(key) && e.TcpState is "time_wait" or "close_wait" or "fin_wait1" or "fin_wait2" or "last_ack" or "closing")
            {
                continue; // the tail of a connection already reported closed
            }
            changes.AddRange(Open(e, key, now, s, baseline, listening, NetworkSourceTypes.ConnectionTable));
        }

        foreach (var c in _active.Values.Where(c => !seen.Contains(c.Key)).ToList())
        {
            // A snapshot has no close time: a connection is reported closed
            // only after MissesBeforeClose consecutive snapshots without it.
            if (++c.Misses >= MissesBeforeClose)
            {
                changes.Add(Close(c, c.LastSeen, "inferred", NetworkSourceTypes.ConnectionTable));
                _active.Remove(c.Key);
            }
        }
        _baselineDone = true;
        Expire(now);
        return changes;
    }

    // One ETW record (Kernel-Network TCP or DNS-Client).
    public List<TrackerChange> ApplyEtw(EtwNetworkRecord r, DateTime now, NetworkSettings s)
    {
        var changes = new List<TrackerChange>();
        if (r.Kind == "dns_completed")
        {
            var name = NetworkAddresses.NormalizeDomain(r.QueryName);
            if (name is null) return changes;
            foreach (var ip in r.Addresses ?? Array.Empty<IPAddress>())
            {
                if (_ipToDomain.Count >= MaxTracked) _ipToDomain.Clear();
                var ipKey = NetworkAddresses.Format(ip);
                if (!_ipToDomain.TryGetValue(ipKey, out var list)) _ipToDomain[ipKey] = list = new();
                list.RemoveAll(x => x.Domain == name);
                list.Insert(0, (name, now, r.ProcessId));
                if (list.Count > MaxDomainsPerIp) list.RemoveRange(MaxDomainsPerIp, list.Count - MaxDomainsPerIp);
            }
            var dnsKey = $"{r.ProcessId}|{name}|{r.QueryType}";
            if (_recentDns.TryGetValue(dnsKey, out var last) && now - last < DnsRepeatWindow) return changes; // repeated lookup
            if (_recentDns.Count >= MaxTracked) _recentDns.Clear();
            _recentDns[dnsKey] = now;
            var process = _processes.Resolve(r.ProcessId);
            if (process.Name is { } pn && s.ExcludedProcesses.Contains(pn.ToLowerInvariant())) return changes;
            changes.Add(new TrackerChange(NetworkEventTypes.DnsQuery, NetworkSourceTypes.EtwDnsClient, null, Dns: r with { QueryName = name }, DnsProcess: process));
            return changes;
        }
        if (r.Kind is not ("tcp_attempt" or "tcp_established" or "tcp_closed") || r.LocalAddress is null || r.RemoteAddress is null
            || r.LocalPort is null || r.RemotePort is null || !s.Tcp)
        {
            return changes;
        }

        var (lp, rp) = ResolvePorts(r);
        var e = new NetworkEndpoint("tcp", r.AddressFamily ?? "ipv4", r.LocalAddress, lp, r.RemoteAddress, rp,
            r.Kind switch { "tcp_attempt" => "syn_sent", "tcp_established" => "established", _ => "closed" }, r.ProcessId);
        if (!Wanted(e, s)) return changes;
        var key = TupleKey("tcp", e.LocalAddress, e.LocalPort, e.RemoteAddress, e.RemotePort, e.ProcessId);
        _active.TryGetValue(key, out var c);
        if (r.Kind == "tcp_closed")
        {
            if (c is not null)
            {
                c.Sources.Add(NetworkSourceTypes.EtwKernelNetwork);
                changes.Add(Close(c, r.TimestampUtc, "observed", NetworkSourceTypes.EtwKernelNetwork));
                _active.Remove(key);
            }
            return changes;
        }
        if (c is null)
        {
            if (_recentlyClosed.ContainsKey(key) && r.Kind != "tcp_attempt") return changes;
            var opened = Open(e, key, r.TimestampUtc, s, baseline: false, listening: null, NetworkSourceTypes.EtwKernelNetwork).ToList();
            foreach (var o in opened) o.Connection!.Direction = r.Kind == "tcp_attempt" ? "outbound" : "unknown";
            changes.AddRange(opened);
            return changes;
        }
        c.Sources.Add(NetworkSourceTypes.EtwKernelNetwork);
        // An ETW record is processed after the poll that may already have
        // seen the connection, but carries the earlier event time: never
        // move LastSeen backwards (or before FirstSeen).
        if (r.TimestampUtc > c.LastSeen) c.LastSeen = r.TimestampUtc;
        c.Observations++;
        if (r.Kind == "tcp_established" && c.State != "established")
        {
            var prev = c.State;
            c.State = "established";
            c.ReachedEstablished = true;
            changes.Add(new TrackerChange(NetworkEventTypes.ConnectionStateChanged, NetworkSourceTypes.EtwKernelNetwork, c, PreviousState: prev));
        }
        return changes;
    }

    public string? DomainFor(IPAddress? ip) => AttributionFor(ip, null, DateTime.MaxValue)?.Domain;

    // The most recent name for this address, with its evidence. Entries
    // older than the map's TTL are expired by Expire(), so a stale answer is
    // never reused indefinitely.
    public DomainAttribution? AttributionFor(IPAddress? ip, int? pid, DateTime now)
    {
        if (ip is null || !_ipToDomain.TryGetValue(NetworkAddresses.Format(ip), out var list) || list.Count == 0) return null;
        var (domain, at, byPid) = list[0];
        var sameProcess = pid is not null && byPid == pid;
        var confidence = list.Count > 1 ? "low" : sameProcess && now - at <= HighConfidenceAge ? "high" : "medium";
        return new DomainAttribution(domain, sameProcess ? "dns_same_process" : "dns_other_process", confidence, list.Count, at);
    }

    // Kernel-Network ports are network byte order on the wire; whether the
    // ETW library already converted them is decided from live data: a
    // record whose ports match a connection-table entry only one way round
    // votes for that order.
    private (int Local, int Remote) ResolvePorts(EtwNetworkRecord r)
    {
        int Swap(int p) => ((p & 0xff) << 8) | ((p >> 8) & 0xff);
        int lp = r.LocalPort!.Value, rp = r.RemotePort!.Value;
        // Settled after 20 agreeing records: stop scanning the tracked set
        // (an O(n) look-up per event) and apply the learned order.
        if (Math.Abs(_portOrderVotes) >= CalibrationVotes) return _portOrderVotes < 0 ? (Swap(lp), Swap(rp)) : (lp, rp);
        var asIs = TupleKeyNoPid("tcp", r.LocalAddress!, lp, r.RemoteAddress, rp);
        var swapped = TupleKeyNoPid("tcp", r.LocalAddress!, Swap(lp), r.RemoteAddress, Swap(rp));
        // Only rows the connection table reported count: an entry ETW opened
        // itself would just confirm whatever order ETW delivered.
        bool InTable(string prefix) => _active.Values.Any(c =>
            c.Sources.Contains(NetworkSourceTypes.ConnectionTable) && c.Key.StartsWith(prefix, StringComparison.Ordinal));
        var hasAsIs = InTable(asIs);
        var hasSwapped = InTable(swapped);
        if (hasAsIs && !hasSwapped) _portOrderVotes++;
        if (hasSwapped && !hasAsIs) _portOrderVotes--;
        return _portOrderVotes < 0 ? (Swap(lp), Swap(rp)) : (lp, rp);
    }

    private IEnumerable<TrackerChange> Open(NetworkEndpoint e, string key, DateTime at, NetworkSettings s, bool baseline,
        HashSet<(int Port, string Ip)>? listening, string source)
    {
        var process = _processes.Resolve(e.ProcessId);
        if (process.Name is { } name && s.ExcludedProcesses.Contains(name.ToLowerInvariant())) yield break;
        if (_active.Count >= MaxTracked)
        {
            Overflowed++;
            yield break;
        }
        var direction = e.Protocol == "udp" ? "unknown"
            : e.TcpState == "listen" ? "listen"
            : listening is null ? "unknown"
            : listening.Contains((e.LocalPort, NetworkAddresses.Format(e.LocalAddress)))
              || listening.Contains((e.LocalPort, e.AddressFamily == "ipv4" ? "0.0.0.0" : "::")) ? "inbound" : "outbound";
        var c = new TrackedConnection
        {
            Key = key,
            ConnectionKey = ConnectionKeyFor(key, process),
            Protocol = e.Protocol,
            AddressFamily = e.AddressFamily,
            Local = NetworkAddresses.Normalize(e.LocalAddress),
            LocalPort = e.LocalPort,
            Remote = e.RemoteAddress is null ? null : NetworkAddresses.Normalize(e.RemoteAddress),
            RemotePort = e.RemotePort,
            State = e.TcpState,
            Process = process,
            Direction = direction,
            FirstSeen = at,
            LastSeen = at,
            Observations = 1,
            ReachedEstablished = e.TcpState == "established",
            Baseline = baseline,
        };
        c.Domain = AttributionFor(e.RemoteAddress, e.ProcessId, at);
        c.RemoteDomain = c.Domain?.Domain;
        c.Sources.Add(source);
        _active[key] = c;
        _recentlyClosed.Remove(key);
        yield return new TrackerChange(e.Protocol == "udp" ? NetworkEventTypes.UdpEndpointObserved : NetworkEventTypes.ConnectionObserved, source, c,
            Baseline: baseline);
    }

    private TrackerChange Close(TrackedConnection c, DateTime at, string basis, string source)
    {
        if (_recentlyClosed.Count >= MaxTracked) _recentlyClosed.Clear();
        _recentlyClosed[c.Key] = at;
        c.LastSeen = at > c.LastSeen ? at : c.LastSeen;
        return new TrackerChange(c.Protocol == "udp" ? NetworkEventTypes.UdpEndpointClosed : NetworkEventTypes.ConnectionClosed, source, c,
            PreviousState: c.State, ClosedBasis: basis);
    }

    private void Expire(DateTime now)
    {
        foreach (var k in _recentlyClosed.Where(kv => now - kv.Value > RecentlyClosedTtl).Select(kv => kv.Key).ToList()) _recentlyClosed.Remove(k);
        foreach (var (k, list) in _ipToDomain.ToList())
        {
            list.RemoveAll(x => now - x.At > DnsMapTtl);
            if (list.Count == 0) _ipToDomain.Remove(k);
        }
        foreach (var k in _recentDns.Where(kv => now - kv.Value > DnsRepeatWindow).Select(kv => kv.Key).ToList()) _recentDns.Remove(k);
    }

    private static bool Wanted(NetworkEndpoint e, NetworkSettings s)
    {
        if (e.Protocol == "tcp" ? !s.Tcp : !s.Udp) return false;
        if (e.Protocol == "tcp" && e.TcpState == "listen" && !s.IncludeListeners) return false;
        if (!s.IncludeLoopback)
        {
            var localLoop = NetworkAddresses.Scope(e.LocalAddress) == NetworkAddresses.Loopback;
            if (localLoop && (e.RemoteAddress is null || e.TcpState == "listen" || NetworkAddresses.Scope(e.RemoteAddress) is NetworkAddresses.Loopback or NetworkAddresses.Unspecified)) return false;
        }
        return true;
    }

    // TCP is unique by its 4-tuple while it exists (a listener by its local
    // endpoint); a UDP endpoint by its local endpoint and owner.
    internal static string TupleKey(string protocol, IPAddress local, int localPort, IPAddress? remote, int? remotePort, int pid) =>
        protocol == "udp"
            ? $"udp|{NetworkAddresses.Format(local)}|{localPort}|{pid}"
            : TupleKeyNoPid(protocol, local, localPort, remote, remotePort);

    private static string TupleKeyNoPid(string protocol, IPAddress local, int localPort, IPAddress? remote, int? remotePort) =>
        $"{protocol}|{NetworkAddresses.Format(local)}|{localPort}|{(remote is null ? "-" : NetworkAddresses.Format(remote))}|{remotePort ?? 0}";

    // Includes the process start time, so a PID reused by another process
    // gives a different key, and the same connection seen again after an
    // agent restart gives the same one.
    internal static string ConnectionKeyFor(string tupleKey, ProcessInfo p)
    {
        var material = $"{tupleKey}|{p.Pid}|{p.StartTimeUtc?.Ticks.ToString(CultureInfo.InvariantCulture) ?? "-"}";
        return "nc-" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(material))).ToLowerInvariant()[..24];
    }
}

// ---------------------------------------------------------------------------
// Detection rules and risk
// ---------------------------------------------------------------------------

public interface INetworkThreatLookup
{
    // available | stale | not_loaded
    string Status { get; }
    // The feed that lists this host or IP, or null.
    string? Match(string hostOrIp);
}

public sealed class NetworkAnalyzer
{
    public static readonly TimeSpan AlertCooldown = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan RateWindow = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan VolumeWindow = TimeSpan.FromMinutes(60);
    private const int MaxState = 10_000;

    private readonly INetworkThreatLookup? _threats;
    private readonly Dictionary<string, Queue<DateTime>> _newByProcess = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTime>> _failures = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTime> _alerted = new(StringComparer.Ordinal);
    // Per process: (time, bytes sent to public addresses) over the last hour.
    private readonly Dictionary<string, Queue<(DateTime At, long Bytes)>> _sentByProcess = new(StringComparer.Ordinal);
    // Per process + destination: times a connection crossed the large-upload size.
    private readonly Dictionary<string, Queue<DateTime>> _largeByTarget = new(StringComparer.Ordinal);

    public NetworkAnalyzer(INetworkThreatLookup? threats) => _threats = threats;

    public sealed record Result(List<NetworkDetection> Detections, int Score, string Band, List<NetworkRiskFactor> Factors, bool Alert);

    public Result Analyze(TrackerChange change, NetworkSettings s, DateTime now)
    {
        var detections = new List<(NetworkDetection D, int Points, string Code, string Description, string CooldownKey)>();
        var c = change.Connection;
        var processName = (c?.Process ?? change.DnsProcess)?.Name?.ToLowerInvariant();
        var processKey = c is not null ? $"{c.Process.Pid}|{c.Process.StartTimeUtc?.Ticks}" : $"{change.DnsProcess?.Pid}";

        // Names this event is about: the queried name, or the domain a DNS
        // answer seen earlier attributed to the remote address.
        var domain = change.Dns?.QueryName ?? c?.RemoteDomain;
        var remote = c?.Remote;
        var remoteText = remote is null ? null : NetworkAddresses.Format(remote);
        var remotePublic = remote is not null && NetworkAddresses.Scope(remote) == NetworkAddresses.Public;

        // Precedence: the most specific of allow / block wins (validation
        // refuses identical entries in both); an allowed destination
        // suppresses every destination-based rule for this event.
        var ipBlocked = remote is null ? null : MostSpecific(s.BlockedIps, remote);
        var ipAllowed = remote is null ? null : MostSpecific(s.AllowedIps, remote);
        var domainBlocked = domain is null ? null : s.BlockedDomains.Where(r => NetworkAddresses.DomainMatches(domain, r)).OrderByDescending(r => r.Length).FirstOrDefault();
        var domainAllowed = domain is null ? null : s.AllowedDomains.Where(r => NetworkAddresses.DomainMatches(domain, r)).OrderByDescending(r => r.Length).FirstOrDefault();
        var allowed = (ipAllowed is not null && (ipBlocked is null || ipAllowed.PrefixLength > ipBlocked.PrefixLength))
                      || (domainAllowed is not null && (domainBlocked is null || domainAllowed.Length > domainBlocked.Length));

        var isOpen = change.EventType is NetworkEventTypes.ConnectionObserved or NetworkEventTypes.UdpEndpointObserved
            || (change.EventType == NetworkEventTypes.ConnectionStateChanged && c?.State == "established");
        var isDns = change.EventType == NetworkEventTypes.DnsQuery;

        if (!allowed && (isOpen || isDns))
        {
            if (ipBlocked is not null && remoteText is not null)
            {
                detections.Add((new NetworkDetection(NetworkRules.BlockedIp, "high", "destination is on the policy's blocked IP list", $"{remoteText} in {ipBlocked}"),
                    50, "rule:blocked_ip", "destination on the blocked IP list", $"{NetworkRules.BlockedIp}|{processKey}|{remoteText}"));
            }
            if (domainBlocked is not null)
            {
                detections.Add((new NetworkDetection(NetworkRules.BlockedDomain, "high",
                        isDns ? "a blocked domain was resolved" : "destination resolved from a blocked domain", $"{domain} matches {domainBlocked}"),
                    50, "rule:blocked_domain", "blocked domain", $"{NetworkRules.BlockedDomain}|{processKey}|{domain}"));
            }
            if (s.ThreatIntel && _threats is not null && _threats.Status == "available")
            {
                var hit = (domain is null ? null : _threats.Match(domain)) is { } fd ? (fd, domain!)
                    : (remoteText is not null && remotePublic && _threats.Match(remoteText) is { } fi) ? (fi, remoteText) : default;
                if (hit.Item1 is not null)
                {
                    detections.Add((new NetworkDetection(NetworkRules.ThreatIntel, "high", "listed by a threat-intelligence feed (shared hosting can cause false matches)",
                            $"{hit.Item2} listed by {hit.Item1}"),
                        45, "intel:threat_feed", "listed by a threat-intelligence feed", $"{NetworkRules.ThreatIntel}|{processKey}|{hit.Item2}"));
                }
            }
        }

        if (!allowed && isOpen && c is not null && c.Protocol == "tcp" && c.Direction != "inbound" && c.Direction != "listen" && remotePublic)
        {
            if (c.RemotePort is { } port && s.SuspiciousPorts.Contains(port))
            {
                detections.Add((new NetworkDetection(NetworkRules.SuspiciousPort, "medium", "outbound connection to a port the policy marks as suspicious", $"{remoteText}:{port}"),
                    20, "port:suspicious", "suspicious destination port", $"{NetworkRules.SuspiciousPort}|{processKey}|{remoteText}|{port}"));
            }
            if (processName is not null && s.SensitiveProcesses.Contains(processName))
            {
                detections.Add((new NetworkDetection(NetworkRules.SensitiveProcess, "medium", "a process the policy marks as sensitive connected to a public address",
                        $"{processName} -> {remoteText}:{c.RemotePort}"),
                    25, "process:sensitive", "sensitive process made a public connection", $"{NetworkRules.SensitiveProcess}|{processKey}|{remoteText}"));
            }
        }

        // High rate of new outbound connections from one process.
        if (change.EventType == NetworkEventTypes.ConnectionObserved && c is not null && c.Direction is "outbound" or "unknown" && !change.Baseline)
        {
            var q = Window(_newByProcess, processKey, now, RateWindow);
            q.Enqueue(now);
            if (q.Count >= s.MaxNewConnectionsPerMinute)
            {
                detections.Add((new NetworkDetection(NetworkRules.HighRate, "medium", "many new outbound connections from one process in a minute",
                        $"{processName ?? $"pid {c.Process.Pid}"}: {q.Count} in 60 s (threshold {s.MaxNewConnectionsPerMinute})"),
                    20, "behavior:high_rate", "high rate of new connections", $"{NetworkRules.HighRate}|{processKey}"));
            }
        }

        // Repeated failed attempts: closed without ever reaching established.
        if (change.EventType == NetworkEventTypes.ConnectionClosed && c is not null && c.Protocol == "tcp" && !c.ReachedEstablished
            && c.Direction is "outbound" or "unknown" && remoteText is not null)
        {
            var target = $"{processKey}|{remoteText}|{c.RemotePort}";
            var q = Window(_failures, target, now, FailureWindow);
            q.Enqueue(now);
            if (q.Count >= s.FailedAttemptsThreshold)
            {
                detections.Add((new NetworkDetection(NetworkRules.RepeatedFailure, "medium", "repeated connection attempts that never completed",
                        $"{q.Count} attempts to {remoteText}:{c.RemotePort} in 5 min"),
                    15, "behavior:repeated_failure", "repeated failed connection attempts", $"{NetworkRules.RepeatedFailure}|{target}"));
            }
        }

        // Traffic volume. Only measured counters count (never an estimate);
        // uploads only to public addresses; each size rule fires when a
        // connection CROSSES its threshold, so one connection fires once.
        if (change.Flow is { Status: FlowStatuses.Measured, Cumulative: { } cum } flow && c is not null && c.Protocol == "tcp" && remotePublic && !allowed)
        {
            var who = processName ?? $"pid {c.Process.Pid}";
            var target = c.RemoteDomain ?? remoteText;
            bool Crossed(long total, long delta, long threshold) => total >= threshold && total - delta < threshold;
            var outbound = c.Direction is "outbound" or "unknown";
            if (outbound && Crossed(cum.BytesOut, flow.DeltaSent ?? 0, s.LargeUploadBytes))
            {
                detections.Add((new NetworkDetection(NetworkRules.LargeUpload, "medium", "one connection sent a large amount of data to a public address",
                        $"{who} -> {target}:{c.RemotePort}: {Size(cum.BytesOut)} sent (threshold {Size(s.LargeUploadBytes)}; counted since {flow.CountedSince:O})"),
                    25, "volume:large_upload", "large upload on one connection", $"{NetworkRules.LargeUpload}|{c.ConnectionKey}"));
                var q = Window(_largeByTarget, $"{processKey}|{target}", now, VolumeWindow);
                q.Enqueue(now);
                if (q.Count >= s.RepeatedHighVolumeCount)
                {
                    detections.Add((new NetworkDetection(NetworkRules.RepeatedHighVolume, "medium", "repeated large uploads from one process to one destination",
                            $"{who} -> {target}: {q.Count} connections over {Size(s.LargeUploadBytes)} in 60 min (threshold {s.RepeatedHighVolumeCount})"),
                        20, "volume:repeated_high", "repeated large uploads to one destination", $"{NetworkRules.RepeatedHighVolume}|{processKey}|{target}"));
                }
            }
            if (outbound && processName is not null && s.SensitiveProcesses.Contains(processName) && Crossed(cum.BytesOut, flow.DeltaSent ?? 0, s.SensitiveUploadBytes))
            {
                detections.Add((new NetworkDetection(NetworkRules.SensitiveUpload, "high", "a process the policy marks as sensitive sent a large amount of data to a public address",
                        $"{who} -> {target}:{c.RemotePort}: {Size(cum.BytesOut)} sent (threshold {Size(s.SensitiveUploadBytes)})"),
                    40, "volume:sensitive_upload", "sensitive process uploaded a large amount", $"{NetworkRules.SensitiveUpload}|{c.ConnectionKey}"));
            }
            if (outbound && flow.DeltaSent is > 0)
            {
                var q = VolumeQueue(processKey, now);
                q.Enqueue((now, flow.DeltaSent.Value));
                var hour = q.Sum(x => x.Bytes);
                if (hour >= s.ProcessUploadBytesPerHour)
                {
                    detections.Add((new NetworkDetection(NetworkRules.ProcessVolume, "medium", "one process sent a large amount of data to public addresses within an hour",
                            $"{who}: {Size(hour)} sent in 60 min (threshold {Size(s.ProcessUploadBytesPerHour)})"),
                        25, "volume:process_hourly", "high hourly upload volume", $"{NetworkRules.ProcessVolume}|{processKey}"));
                }
            }
            if (Crossed(cum.BytesIn, flow.DeltaReceived ?? 0, s.LargeDownloadBytes))
            {
                // Informational: a large download is not a threat by itself.
                detections.Add((new NetworkDetection(NetworkRules.LargeDownload, "low", "one connection received a large amount of data (informational)",
                        $"{who} <- {target}:{c.RemotePort}: {Size(cum.BytesIn)} received (threshold {Size(s.LargeDownloadBytes)})"),
                    5, "volume:large_download", "large download (informational)", $"{NetworkRules.LargeDownload}|{c.ConnectionKey}"));
            }
        }

        var factors = detections.Select(d => new NetworkRiskFactor(d.Code, d.Points, d.Description)).ToList();
        if (detections.Count >= 2) factors.Add(new NetworkRiskFactor("correlation:multiple", 10, "several independent indicators"));
        var sum = factors.Sum(f => f.Points);
        if (sum > 100) factors.Add(new NetworkRiskFactor("score:clamp", 100 - sum, "score capped at 100"));
        var score = Math.Clamp(factors.Sum(f => f.Points), 0, 100);

        // Alert once per rule / process / target per cooldown.
        var fresh = false;
        foreach (var d in detections)
        {
            if (!_alerted.TryGetValue(d.CooldownKey, out var at) || now - at >= AlertCooldown)
            {
                if (_alerted.Count >= MaxState) _alerted.Clear();
                _alerted[d.CooldownKey] = now;
                fresh = true;
            }
        }
        var alert = fresh && (score >= s.AlertMinRisk || detections.Any(d => d.D.Severity == "high"));
        return new Result(detections.Select(d => d.D).ToList(), score, Band(score), factors, alert);
    }

    internal static string Size(long bytes) =>
        bytes >= 1L << 30 ? $"{bytes / (double)(1L << 30):0.##} GiB" : bytes >= 1L << 20 ? $"{bytes / (double)(1L << 20):0.##} MiB" : $"{bytes} bytes";

    private Queue<(DateTime At, long Bytes)> VolumeQueue(string key, DateTime now)
    {
        if (!_sentByProcess.TryGetValue(key, out var q))
        {
            if (_sentByProcess.Count >= MaxState) _sentByProcess.Clear();
            _sentByProcess[key] = q = new Queue<(DateTime, long)>();
        }
        while (q.Count > 0 && now - q.Peek().At > VolumeWindow) q.Dequeue();
        return q;
    }

    public static string Band(int score) => score >= 75 ? "critical" : score >= 50 ? "high" : score >= 25 ? "medium" : "low";

    private static NetworkAddresses.Cidr? MostSpecific(IReadOnlyList<NetworkAddresses.Cidr> list, IPAddress ip) =>
        list.Where(c => c.Contains(ip)).OrderByDescending(c => c.PrefixLength).FirstOrDefault();

    private static Queue<DateTime> Window(Dictionary<string, Queue<DateTime>> map, string key, DateTime now, TimeSpan window)
    {
        if (!map.TryGetValue(key, out var q))
        {
            if (map.Count >= MaxState) map.Clear();
            map[key] = q = new Queue<DateTime>();
        }
        while (q.Count > 0 && now - q.Peek() > window) q.Dequeue();
        return q;
    }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

// Application protocol from the port number -- the only evidence available
// without reading payloads, so every result is "port_inferred" and never
// "observed". Confidence is low, or medium when a standard web port is
// corroborated by a DNS-attributed name. A port with no well-known meaning
// is "unknown" (a service on a non-standard port is NOT guessed); the
// transport (tcp / udp) and address family stay in their own fields.
public static class NetworkProtocolClassifier
{
    private static readonly Dictionary<int, string> Tcp = new()
    {
        [80] = "http", [8080] = "http", [443] = "https", [8443] = "https", [53] = "dns", [22] = "ssh",
        [25] = "smtp", [465] = "smtp", [587] = "smtp", [20] = "ftp", [21] = "ftp", [3389] = "rdp", [445] = "smb", [139] = "smb",
    };
    private static readonly Dictionary<int, string> Udp = new() { [53] = "dns", [443] = "quic", [3389] = "rdp" };

    public sealed record Result(string Protocol, string Basis, string Confidence, string TlsStatus);

    public static Result Classify(TrackedConnection c)
    {
        // The service port: the remote one for outbound, the local one otherwise.
        int? port = c.Direction is "inbound" or "listen" || c.Remote is null ? c.LocalPort : c.RemotePort;
        var map = c.Protocol == "udp" ? Udp : Tcp;
        if (port is not { } p || !map.TryGetValue(p, out var proto)) return new Result("unknown", "none", "none", "not_applicable");
        var corroborated = proto is "https" or "http" && c.Domain is { Confidence: "high" or "medium" };
        var tls = proto is "https" or "quic" ? "not_collected" : "not_applicable";
        return new Result(proto, "port_inferred", corroborated ? "medium" : "low", tls);
    }
}

public static class NetworkEventBuilder
{
    public const int SchemaVersion = 2;

    public static NetworkEventItem Build(TrackerChange change, NetworkAnalyzer.Result r, NetworkPolicySnapshot policy, DateTime now)
    {
        var c = change.Connection;
        var p = c?.Process ?? change.DnsProcess;
        var s = policy.Settings;
        string? Safe(string? v, int max) => v is null ? null : new string(v.Where(ch => !char.IsControl(ch)).ToArray()) is var t && t.Length > max ? t[..max] : t;
        var basis = change.SourceType == NetworkSourceTypes.ConnectionTable ? "high" : "medium";
        var common = new NetworkEventItem
        {
            EventId = Guid.NewGuid().ToString(),
            SchemaVersion = SchemaVersion,
            ProcessUser = p is null ? null : Safe(p.User, 256),
            ProcessUserStatus = p is null ? "not_available" : p.User is null && p.UserStatus == "resolved" ? "unknown" : p.UserStatus,
            EventType = change.EventType,
            SourceType = change.SourceType,
            ObservedAt = (change.Dns?.TimestampUtc ?? (change.ClosedBasis is not null ? c!.LastSeen : now)).ToString("O"),
            ProcessId = p?.Pid,
            ProcessName = Safe(p?.Name, 260),
            ProcessPath = s.ProcessPaths ? Safe(p?.Path, 1024) : null,
            ProcessStartTime = p?.StartTimeUtc?.ToString("O"),
            ProcessStatus = p is null ? "not_reported" : p.Status,
            TelemetryConfidence = basis,
            PolicyId = policy.PolicyId,
            PolicyVersion = policy.PolicyVersion,
            PolicyDecision = r.Detections.Count > 0 ? "alert" : "allow",
            Detections = r.Detections.Select(d => d with { Reason = Safe(d.Reason, 200)!, Evidence = Safe(d.Evidence, 300)! }).ToList(),
            RiskScore = r.Score,
            RiskBand = r.Band,
            RiskFactors = r.Factors,
            Alert = r.Alert,
        };
        if (change.Dns is { } d)
        {
            return common with
            {
                DnsQueryName = d.QueryName,
                DnsQueryType = DnsTypeName(d.QueryType),
                DnsStatus = d.QueryStatus,
                DnsResponseAddresses = d.Addresses?.Select(NetworkAddresses.Format).Take(16).ToList(),
            };
        }
        var proto = NetworkProtocolClassifier.Classify(c!);
        var flow = change.Flow ?? NetworkFlowSampler.ReportFor(c!, change.ClosedBasis is not null);
        return common with
        {
            ConnectionKey = c!.ConnectionKey,
            Protocol = c.Protocol,
            AddressFamily = c.AddressFamily,
            LocalIp = NetworkAddresses.Format(c.Local),
            LocalPort = c.LocalPort,
            LocalScope = NetworkAddresses.Scope(c.Local),
            RemoteIp = c.Remote is null ? null : NetworkAddresses.Format(c.Remote),
            RemotePort = c.Remote is null ? null : c.RemotePort,
            RemoteScope = c.Remote is null ? null : NetworkAddresses.Scope(c.Remote),
            RemoteDomain = c.RemoteDomain,
            TcpState = c.Protocol == "tcp" ? c.State : null,
            PreviousState = change.EventType == NetworkEventTypes.ConnectionStateChanged ? change.PreviousState : null,
            Direction = c.Direction,
            ClosedBasis = change.ClosedBasis,
            Baseline = change.Baseline ? true : null,
            FirstSeenAt = c.FirstSeen.ToString("O"),
            // The manager refuses last < first; never send it.
            LastSeenAt = (c.LastSeen < c.FirstSeen ? c.FirstSeen : c.LastSeen).ToString("O"),
            ObservationCount = c.Observations,
            Sources = c.Sources.OrderBy(x => x, StringComparer.Ordinal).ToList(),
            RemoteDomainBasis = c.RemoteDomain is null ? null : c.Domain?.Basis,
            RemoteDomainConfidence = c.RemoteDomain is null ? null : c.Domain?.Confidence,
            RemoteDomainCandidates = c.RemoteDomain is null ? null : c.Domain?.Candidates,
            RemoteDomainObservedAt = c.RemoteDomain is null ? null : c.Domain?.ObservedAt.ToString("O"),
            AppProtocol = proto.Protocol,
            AppProtocolBasis = proto.Basis,
            AppProtocolConfidence = proto.Confidence,
            TlsStatus = proto.TlsStatus,
            EstablishedSeen = change.EventType == NetworkEventTypes.ConnectionClosed ? c.ReachedEstablished : null,
            FlowStatus = flow.Status,
            FlowSource = flow.Source,
            FlowCountedSince = flow.CountedSince?.ToString("O"),
            FlowCoverage = flow.Coverage,
            FlowBasis = flow.Status == FlowStatuses.Measured ? flow.Basis : null,
            BytesSent = flow.Cumulative?.BytesOut,
            BytesReceived = flow.Cumulative?.BytesIn,
            SegmentsSent = flow.Cumulative?.SegmentsOut,
            SegmentsReceived = flow.Cumulative?.SegmentsIn,
            BytesSentDelta = flow.Cumulative is null ? null : flow.DeltaSent,
            BytesReceivedDelta = flow.Cumulative is null ? null : flow.DeltaReceived,
            FlowResets = flow.Cumulative is null ? null : flow.Resets,
        };
    }

    public static string? DnsTypeName(int? type) => type switch
    {
        null => null,
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => $"TYPE{type}",
    };
}
