using System.Net;
using System.Runtime.Versioning;
#if !AEGIS_LINUX
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;
#endif

namespace EndpointDlp.Agent.Services;

// Network monitoring, Phase 1: Windows event tracing (ETW).
//
// One real-time session, "AegisDlp-Network", with only these events (their
// fields were checked against the provider manifests on Windows 10 19045):
//   Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
//     12 / 28  TCPv4 / v6 connection attempted   PID, daddr, saddr, dport, sport, connid
//     15 / 31  TCPv4 / v6 connection established
//     13 / 29  TCPv4 / v6 connection closed
//   (the per-transfer send / receive events 10 / 11 / 26 / 27 are excluded by
//   an event-ID filter: far too frequent, and byte counts are not collected)
//   Microsoft-Windows-DNS-Client {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
//     3008  query completed   QueryName, QueryType, QueryStatus, QueryResults
//   DNS-Client sees queries made through the Windows resolver only: not
//   DNS over HTTPS / TLS done by an application, not answers already cached
//   inside an application.
//
// A real-time session needs Administrator / LocalSystem (the agent service)
// or Performance Log Users. Without that the source reports access_denied
// and the agent keeps running on the connection table alone. A session left
// by a crashed agent is replaced, never duplicated.

public sealed record EtwNetworkRecord(
    string Kind,              // tcp_attempt | tcp_established | tcp_closed | dns_completed
    DateTime TimestampUtc,
    int ProcessId,
    string? AddressFamily,
    IPAddress? LocalAddress,
    int? LocalPort,
    IPAddress? RemoteAddress,
    int? RemotePort,
    string? QueryName,
    int? QueryType,
    int? QueryStatus,
    IReadOnlyList<IPAddress>? Addresses);

public interface INetworkEtwSource : IDisposable
{
    // Returns the status: running | access_denied | unsupported | failed | disabled
    string Start(bool connections, bool dns, Action<EtwNetworkRecord> onRecord);
    void Stop();
    string Status { get; }
    string? Detail { get; }
    long EventsLost { get; }
}

#if !AEGIS_LINUX // ETW exists only on Windows; the Linux agent has its own INetworkEtwSource
// One real-time session as the source uses it (a seam for tests).
internal interface IEtwSession : IDisposable
{
    void Process();   // blocks until the session stops; throws on a processing error
    void Stop();
    long EventsLost { get; }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsNetworkEtwSource : INetworkEtwSource
{
    public const string SessionName = "AegisDlp-Network";
    private static readonly Guid KernelNetwork = new("7dd42a49-5329-4832-8dfd-43d979153a88");
    private static readonly Guid DnsClient = new("1c95126e-7eea-49a9-a3fe-a378b03ddb4d");
    private static readonly int[] TcpEventIds = { 12, 13, 15, 28, 29, 31 };
    // 3008 (completed) carries name, type, status and answers; 3006 (issued)
    // would double the volume for no extra field.
    private static readonly int[] DnsEventIds = { 3008 };

    private readonly object _lock = new();
    private readonly Func<bool, bool, Action<EtwNetworkRecord>, IEtwSession> _openSession;
    private IEtwSession? _session;
    private Thread? _thread;
    private (bool Connections, bool Dns) _running;
    private int _generation;
    // Status and detail of one session generation, replaced as a whole. The
    // processing thread only ever moves ITS generation from running to
    // failed (compare-and-swap), so an early failure is never overwritten by
    // a later "running", and a thread of a replaced session cannot touch
    // the current one.
    private EtwState _state = new(0, "disabled", null);
    // Lost-event counts of replaced sessions, so the reported total never
    // goes back down when a session is restarted.
    private long _lostBefore;
    private long _lastLost;

    private sealed record EtwState(int Generation, string Status, string? Detail);

    // The real session: only the TCP / DNS event ids above.
    private sealed class TraceEventEtwSession : IEtwSession
    {
        private readonly TraceEventSession _session;

        private TraceEventEtwSession(TraceEventSession session) => _session = session;

        public static IEtwSession Open(bool connections, bool dns, Action<EtwNetworkRecord> onRecord)
        {
            var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create) { StopOnDispose = true };
            try
            {
                if (connections)
                {
                    session.EnableProvider(KernelNetwork, TraceEventLevel.Informational, 0x30 /* IPv4 | IPv6 */,
                        new TraceEventProviderOptions { EventIDsToEnable = TcpEventIds.ToList() });
                }
                if (dns)
                {
                    session.EnableProvider(DnsClient, TraceEventLevel.Verbose, ulong.MaxValue,
                        new TraceEventProviderOptions { EventIDsToEnable = DnsEventIds.ToList() });
                }
                session.Source.Dynamic.All += e => Handle(e, onRecord);
                return new TraceEventEtwSession(session);
            }
            catch
            {
                session.Dispose(); // never leave a half-configured session behind
                throw;
            }
        }

        public void Process() => _session.Source.Process();
        public void Stop() => _session.Stop();
        public long EventsLost => _session.EventsLost;
        public void Dispose() => _session.Dispose();
    }

    public WindowsNetworkEtwSource() : this(TraceEventEtwSession.Open) { }

    // Tests pass a fake session; the agent uses the real TraceEvent session.
    internal WindowsNetworkEtwSource(Func<bool, bool, Action<EtwNetworkRecord>, IEtwSession> openSession) => _openSession = openSession;

    public string Status => Volatile.Read(ref _state).Status;
    public string? Detail => Volatile.Read(ref _state).Detail;

    public long EventsLost
    {
        get
        {
            lock (_lock)
            {
                if (_session is { } s) _lastLost = SafeLost(s, _lastLost);
                return _lostBefore + _lastLost;
            }
        }
    }

    public string Start(bool connections, bool dns, Action<EtwNetworkRecord> onRecord)
    {
        lock (_lock)
        {
            if (!connections && !dns)
            {
                StopLocked();
                return SetState("disabled", null);
            }
            if (_session is not null && _running == (connections, dns) && Status == "running")
            {
                return Status;
            }
            StopLocked();
            try
            {
                // Create replaces a stale session of the same name (a crashed agent).
                var session = _openSession(connections, dns, onRecord);
                var generation = _generation;
                _session = session;
                _running = (connections, dns);
                // "running" is published BEFORE the processing thread exists:
                // nothing can write it after the thread has reported a failure.
                SetState("running", null);
                _thread = new Thread(() => Process(session, generation)) { IsBackground = true, Name = "AegisDlp network ETW" };
                _thread.Start();
            }
            catch (UnauthorizedAccessException)
            {
                StopLocked();
                SetState("access_denied", "a real-time ETW session needs Administrator / LocalSystem or Performance Log Users");
            }
            catch (Exception ex) when (ex is NotSupportedException or PlatformNotSupportedException)
            {
                StopLocked();
                SetState("unsupported", ex.Message.Length > 200 ? ex.Message[..200] : ex.Message);
            }
            catch (Exception ex)
            {
                StopLocked();
                SetState(ex.HResult == unchecked((int)0x80070005) ? "access_denied" : "failed",
                    $"{ex.GetType().Name}: {(ex.Message.Length > 160 ? ex.Message[..160] : ex.Message)}");
            }
            return Status;
        }
    }

    private void Process(IEtwSession session, int generation)
    {
        string detail;
        try
        {
            session.Process(); // returns when the session stops
            // Not stopped by this agent: stopped from outside (e.g. logman
            // stop) -- never keep reporting "running".
            detail = "the ETW session stopped unexpectedly";
        }
        catch (Exception ex)
        {
            detail = $"event processing stopped ({ex.GetType().Name})";
        }
        var current = Volatile.Read(ref _state);
        if (current.Generation == generation && current.Status == "running")
        {
            Interlocked.CompareExchange(ref _state, new EtwState(generation, "failed", detail), current);
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            StopLocked();
            SetState("disabled", null);
        }
    }

    private string SetState(string status, string? detail)
    {
        Volatile.Write(ref _state, new EtwState(_generation, status, detail));
        return status;
    }

    private void StopLocked()
    {
        // A new generation: the session being stopped can no longer report.
        Interlocked.Increment(ref _generation);
        if (_session is { } s)
        {
            _lostBefore += SafeLost(s, _lastLost);
            _lastLost = 0;
            try
            {
                s.Stop();
                s.Dispose();
            }
            catch (Exception)
            {
                // Already gone.
            }
        }
        _session = null;
        _thread?.Join(TimeSpan.FromSeconds(5));
        _thread = null;
        _running = default;
    }

    public void Dispose() => Stop();

    // Tests: waits for the processing thread of the current session to end.
    internal bool WaitForProcessingEnd(TimeSpan timeout) => _thread?.Join(timeout) ?? true;

    // A session already stopped from outside may refuse the query: keep the
    // last value read.
    private static long SafeLost(IEtwSession s, long fallback)
    {
        try { return s.EventsLost; } catch (Exception) { return fallback; }
    }

    private static void Handle(TraceEvent e, Action<EtwNetworkRecord> onRecord)
    {
        try
        {
            var r = Translate(e);
            if (r is not null) onRecord(r);
        }
        catch (Exception)
        {
            // A malformed event is skipped; the session keeps going.
        }
    }

    internal static EtwNetworkRecord? Translate(TraceEvent e)
    {
        var id = (int)e.ID;
        if (e.ProviderGuid == KernelNetwork && TcpEventIds.Contains(id))
        {
            var v6 = id >= 26;
            var kind = (id % 16) switch { 12 => "tcp_attempt", 15 => "tcp_established", 13 => "tcp_closed", _ => null };
            if (kind is null) return null;
            var pid = Convert.ToInt32(e.PayloadByName("PID"));
            return new EtwNetworkRecord(kind, e.TimeStamp.ToUniversalTime(), pid, v6 ? "ipv6" : "ipv4",
                AsIp(e.PayloadByName("saddr")), Port(e.PayloadByName("sport")), AsIp(e.PayloadByName("daddr")), Port(e.PayloadByName("dport")),
                null, null, null, null);
        }
        if (e.ProviderGuid == DnsClient && DnsEventIds.Contains(id))
        {
            var name = e.PayloadByName("QueryName") as string;
            var type = Convert.ToInt32(e.PayloadByName("QueryType"));
            var status = Convert.ToInt32(e.PayloadByName("QueryStatus"));
            var results = e.PayloadByName("QueryResults") as string;
            return new EtwNetworkRecord("dns_completed", e.TimeStamp.ToUniversalTime(), e.ProcessID, null, null, null, null, null, name, type, status,
                ParseQueryResults(results));
        }
        return null;
    }

    // Kernel-Network delivers addresses as a uint (IPv4, network order) or
    // byte array / IPAddress depending on the TraceEvent version.
    private static IPAddress? AsIp(object? v) => v switch
    {
        IPAddress ip => NetworkAddresses.Normalize(ip),
        byte[] { Length: 4 or 16 } b => NetworkAddresses.Normalize(new IPAddress(b)),
        int i => new IPAddress(BitConverter.GetBytes(i)),
        uint u => new IPAddress(BitConverter.GetBytes(u)),
        string s when NetworkAddresses.TryParse(s, out var p) => p,
        _ => null,
    };

    // dport / sport are network byte order in the event.
    private static int? Port(object? v)
    {
        if (v is null) return null;
        var raw = Convert.ToInt32(v) & 0xffff;
        return ((raw & 0xff) << 8) | (raw >> 8);
    }

    // QueryResults: "type:  5 cname.example;1.2.3.4;::ffff:5.6.7.8;" -- only
    // tokens that parse as an IP address are kept (at most 16).
    public static IReadOnlyList<IPAddress> ParseQueryResults(string? results)
    {
        if (string.IsNullOrWhiteSpace(results)) return Array.Empty<IPAddress>();
        var list = new List<IPAddress>();
        foreach (var token in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (list.Count >= 16) break;
            if (NetworkAddresses.TryParse(token, out var ip) && !list.Contains(ip)) list.Add(ip);
        }
        return list;
    }
}
#endif
