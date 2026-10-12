using System.Net;
using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Session;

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
    private TraceEventSession? _session;
    private Thread? _thread;
    private (bool Connections, bool Dns) _running;

    public string Status { get; private set; } = "disabled";
    public string? Detail { get; private set; }
    public long EventsLost => _session is { } s ? SafeLost(s) : 0;

    public string Start(bool connections, bool dns, Action<EtwNetworkRecord> onRecord)
    {
        lock (_lock)
        {
            if (!connections && !dns)
            {
                StopLocked();
                Status = "disabled";
                Detail = null;
                return Status;
            }
            if (_session is not null && _running == (connections, dns) && Status == "running")
            {
                return Status;
            }
            StopLocked();
            if (TraceEventSession.IsElevated() != true)
            {
                // Real-time sessions need Administrator / LocalSystem (or
                // Performance Log Users, which IsElevated doesn't know about):
                // try anyway and report what Windows says.
            }
            try
            {
                // Create replaces a stale session of the same name (a crashed agent).
                var session = new TraceEventSession(SessionName, TraceEventSessionOptions.Create) { StopOnDispose = true };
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
                _session = session;
                _running = (connections, dns);
                _thread = new Thread(() =>
                {
                    try
                    {
                        session.Source.Process(); // returns when the session stops
                    }
                    catch (Exception ex)
                    {
                        Status = "failed";
                        Detail = $"event processing stopped ({ex.GetType().Name})";
                    }
                })
                { IsBackground = true, Name = "AegisDlp network ETW" };
                _thread.Start();
                Status = "running";
                Detail = null;
            }
            catch (UnauthorizedAccessException)
            {
                StopLocked();
                Status = "access_denied";
                Detail = "a real-time ETW session needs Administrator / LocalSystem or Performance Log Users";
            }
            catch (Exception ex) when (ex is NotSupportedException or PlatformNotSupportedException)
            {
                StopLocked();
                Status = "unsupported";
                Detail = ex.Message.Length > 200 ? ex.Message[..200] : ex.Message;
            }
            catch (Exception ex)
            {
                StopLocked();
                Status = ex.HResult == unchecked((int)0x80070005) ? "access_denied" : "failed";
                Detail = $"{ex.GetType().Name}: {(ex.Message.Length > 160 ? ex.Message[..160] : ex.Message)}";
            }
            return Status;
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            StopLocked();
            Status = "disabled";
            Detail = null;
        }
    }

    private void StopLocked()
    {
        try
        {
            _session?.Stop();
            _session?.Dispose();
        }
        catch (Exception)
        {
            // Already gone.
        }
        _session = null;
        _thread?.Join(TimeSpan.FromSeconds(5));
        _thread = null;
        _running = default;
    }

    public void Dispose() => Stop();

    private static long SafeLost(TraceEventSession s)
    {
        try { return s.EventsLost; } catch (Exception) { return 0; }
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
