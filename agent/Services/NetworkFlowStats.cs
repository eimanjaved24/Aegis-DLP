using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// Network monitoring: per-connection traffic volume (flow statistics).
//
// Source: Windows TCP extended statistics (IP Helper), TcpConnectionEstatsData:
//   SetPerTcp[6]ConnectionEStats  enables collection for ONE connection
//                                 (administrator / LocalSystem only);
//   GetPerTcp[6]ConnectionEStats  reads its counters.
// What the counters are, and what they are not:
//   * DataBytesOut / DataBytesIn: TCP payload octets sent / received,
//     retransmitted data included (RFC 4898 DataOctetsOut / In).
//   * SegsOut / SegsIn: every TCP segment, pure ACKs included. Windows gives
//     no packet counts here, so these are reported as SEGMENTS.
//   * Counting starts when collection is enabled: traffic before that moment
//     is never counted (flow_counted_since says when counting began).
//   * The counters disappear with the connection: a closed connection is
//     reported with its LAST SAMPLE (traffic after it is not counted).
//   * TCP only. UDP sockets have no per-socket counters (flow_status
//     unsupported). No per-process counter is ever presented as a connection
//     counter. No packet capture.

public sealed record FlowCounters(long BytesOut, long BytesIn, long SegmentsOut, long SegmentsIn);

// ok | not_found (the connection is gone) | access_denied | unsupported | error
public sealed record FlowRead(string Status, FlowCounters? Counters = null, string? Detail = null)
{
    public static readonly FlowRead NotFound = new("not_found");
}

// V6: the connection is in the IPv6 table (a dual-stack socket's IPv4-mapped
// peer is normalized to IPv4 by the tracker but still lives there).
public sealed record FlowEndpoint(IPAddress Local, int LocalPort, IPAddress Remote, int RemotePort, bool V6 = false);

public interface ITcpFlowCounterSource
{
    FlowRead Enable(FlowEndpoint e);
    FlowRead Read(FlowEndpoint e);
    void Disable(FlowEndpoint e);
}

public static class FlowStatuses
{
    public const string Measured = "measured";
    public const string NotCollected = "not_collected";
    public const string AccessDenied = "access_denied";
    public const string Unavailable = "unavailable";
    public const string Unsupported = "unsupported";
}

// What an event says about a connection's traffic. Null numbers mean "not
// measured" -- never zero.
public sealed record NetworkFlowReport(
    string Status,
    string? Source = null,
    DateTime? CountedSince = null,
    string? Coverage = null,
    FlowCounters? Cumulative = null,
    long? DeltaSent = null,
    long? DeltaReceived = null,
    int Resets = 0,
    string? Basis = null,
    string? Detail = null)
{
    public static NetworkFlowReport Of(string status, string? detail = null) => new(status, Detail: detail);
}

// Per-connection bookkeeping, kept on the TrackedConnection (so it lives and
// dies with it, bounded by the tracker).
public sealed class FlowState
{
    public bool Enabled { get; set; }
    public string Status { get; set; } = FlowStatuses.NotCollected;
    public string? Detail { get; set; }
    public DateTime? CountedSince { get; set; }
    public string Coverage { get; set; } = "partial";
    public FlowCounters? Last { get; set; }
    // The cumulative values the last DELIVERED event reported; a delta is
    // always "current minus this" (plus anything undelivered from before a
    // counter reset).
    public FlowCounters? Reference { get; set; }
    public long CarrySent { get; set; }
    public long CarryReceived { get; set; }
    public int Resets { get; set; }
    public DateTime? LastReportAt { get; set; }
}

public sealed class NetworkFlowSampler
{
    // States in which a TCP connection can carry data.
    private static readonly HashSet<string> DataStates = new(StringComparer.Ordinal)
    {
        "established", "fin_wait1", "fin_wait2", "close_wait", "closing", "last_ack",
    };
    private static readonly TimeSpan DeniedRetry = TimeSpan.FromMinutes(10);

    private readonly ITcpFlowCounterSource? _source;
    private DateTime? _deniedAt;

    public NetworkFlowSampler(ITcpFlowCounterSource? source) => _source = source;

    public int EnabledCount { get; private set; }
    public long Measured { get; private set; }
    public string? LastError { get; private set; }

    // healthy | access_denied | disabled | unsupported | starting
    public string HealthStatus(NetworkSettings s) =>
        !s.FlowStatistics || !s.Tcp ? "disabled"
        : _source is null ? "unsupported"
        : _deniedAt is not null ? "access_denied"
        : Measured > 0 ? "healthy" : "starting";

    // Enables collection for new connections (bounded) and reads every
    // enabled one. Called once per poll, after the snapshot was applied.
    public void Sample(IEnumerable<TrackedConnection> active, DateTime now, NetworkSettings s, int pollSeconds)
    {
        if (_source is null || !s.FlowStatistics || !s.Tcp) return;
        var enabled = 0;
        var candidates = active.Where(c => c.Protocol == "tcp" && c.Remote is not null && c.RemotePort is not null).ToList();
        foreach (var c in candidates) if (c.Flow.Enabled) enabled++;
        foreach (var c in candidates)
        {
            var f = c.Flow;
            var e = EndpointOf(c);
            if (!f.Enabled)
            {
                if (c.State is null || !DataStates.Contains(c.State)) continue; // listen / syn_sent / time_wait: nothing to count
                if (enabled >= s.FlowMaxConnections)
                {
                    (f.Status, f.Detail) = (FlowStatuses.NotCollected, $"flow_max_connections ({s.FlowMaxConnections}) reached");
                    continue;
                }
                if (_deniedAt is { } d && now - d < DeniedRetry)
                {
                    (f.Status, f.Detail) = (FlowStatuses.AccessDenied, "collection needs administrator / LocalSystem");
                    continue;
                }
                var r = _source.Enable(e);
                if (r.Status == "access_denied")
                {
                    _deniedAt = now;
                    (f.Status, f.Detail) = (FlowStatuses.AccessDenied, "collection needs administrator / LocalSystem");
                    continue;
                }
                _deniedAt = null;
                if (r.Status != "ok")
                {
                    (f.Status, f.Detail) = (FlowStatuses.Unavailable, r.Detail ?? r.Status);
                    LastError = r.Detail ?? r.Status;
                    continue;
                }
                f.Enabled = true;
                enabled++;
                f.CountedSince = now;
                // Counting from the first poll that saw a NEW connection: only
                // what it exchanged before that poll is missed. A connection
                // that existed before monitoring began (baseline) is partial.
                f.Coverage = !c.Baseline && now - c.FirstSeen <= TimeSpan.FromSeconds(pollSeconds + 1) ? "since_first_observation" : "partial";
            }
            var read = _source.Read(e);
            if (read.Status == "ok" && read.Counters is { } cur)
            {
                Apply(f, cur, c.Baseline);
                Measured++;
            }
            else if (read.Status == "not_found")
            {
                // Gone between the table read and this read: keep the last sample.
                if (f.Last is null) (f.Status, f.Detail) = (FlowStatuses.Unavailable, "connection closed before its counters could be read");
            }
            else
            {
                LastError = read.Detail ?? read.Status;
                if (f.Last is null) (f.Status, f.Detail) = (FlowStatuses.Unavailable, read.Detail ?? read.Status);
            }
        }
        EnabledCount = enabled;
    }

    // One successful read. A connection that existed before monitoring
    // started takes its first sample as the reference (delta 0), so bytes
    // counted before -- possibly already reported by a previous agent run --
    // are never counted twice. A counter that went DOWN is a reset: what was
    // not yet delivered is carried, and counting restarts from the new value.
    internal static void Apply(FlowState f, FlowCounters cur, bool baseline)
    {
        if (f.Last is { } last && (cur.BytesOut < last.BytesOut || cur.BytesIn < last.BytesIn))
        {
            var reference = f.Reference ?? new FlowCounters(0, 0, 0, 0);
            f.CarrySent += Math.Max(0, last.BytesOut - reference.BytesOut);
            f.CarryReceived += Math.Max(0, last.BytesIn - reference.BytesIn);
            f.Reference = new FlowCounters(0, 0, 0, 0);
            f.Resets++;
        }
        else if (f.Last is null)
        {
            f.Reference = baseline ? cur : new FlowCounters(0, 0, 0, 0);
        }
        f.Last = cur;
        f.Status = FlowStatuses.Measured;
        f.Detail = null;
    }

    // The flow part of an event about this connection.
    public static NetworkFlowReport ReportFor(TrackedConnection c, bool closing)
    {
        if (c.Protocol != "tcp") return NetworkFlowReport.Of(FlowStatuses.Unsupported, "no per-socket counters exist for UDP");
        var f = c.Flow;
        if (f.Last is not { } cur || f.Reference is not { } reference)
        {
            return NetworkFlowReport.Of(f.Status == FlowStatuses.Measured ? FlowStatuses.Unavailable : f.Status,
                f.Detail ?? (closing ? "connection closed before its counters could be read" : null));
        }
        return new NetworkFlowReport(FlowStatuses.Measured, "tcp_estats", f.CountedSince, f.Coverage, cur,
            Math.Max(0, cur.BytesOut - reference.BytesOut) + f.CarrySent,
            Math.Max(0, cur.BytesIn - reference.BytesIn) + f.CarryReceived,
            f.Resets, closing ? "last_sample" : "sample");
    }

    // Bytes moved since the last delivered report, and the interval passed.
    public static bool Due(TrackedConnection c, DateTime now, NetworkSettings s)
    {
        var f = c.Flow;
        if (c.Protocol != "tcp" || f.Last is not { } cur || f.Reference is not { } reference) return false;
        var moved = cur.BytesOut != reference.BytesOut || cur.BytesIn != reference.BytesIn || f.CarrySent > 0 || f.CarryReceived > 0;
        var since = f.LastReportAt ?? f.CountedSince ?? c.FirstSeen;
        return moved && now - since >= TimeSpan.FromSeconds(s.FlowReportIntervalSeconds);
    }

    // Called only after the event carrying `report` was queued: the delta
    // reference moves, so a dropped event loses nothing.
    public static void MarkDelivered(TrackedConnection c, NetworkFlowReport report, DateTime now)
    {
        if (report.Status != FlowStatuses.Measured || report.Cumulative is null) return;
        c.Flow.Reference = report.Cumulative;
        c.Flow.CarrySent = 0;
        c.Flow.CarryReceived = 0;
        c.Flow.LastReportAt = now;
    }

    internal static FlowEndpoint EndpointOf(TrackedConnection c) =>
        new(c.Local, c.LocalPort, c.Remote!, c.RemotePort!.Value, c.AddressFamily == "ipv6");

    // Best effort when monitoring stops: turn collection off again.
    public void DisableAll(IEnumerable<TrackedConnection> active)
    {
        if (_source is null) return;
        foreach (var c in active.Where(c => c.Flow.Enabled && c.Remote is not null && c.RemotePort is not null))
        {
            try
            {
                _source.Disable(EndpointOf(c));
            }
            catch (Exception)
            {
                // best effort
            }
            c.Flow.Enabled = false;
        }
        EnabledCount = 0;
    }
}

[SupportedOSPlatform("windows")]
public sealed class WindowsTcpEStats : ITcpFlowCounterSource
{
    private const int TcpConnectionEstatsData = 1;
    private const int RodSize = 96;     // TCP_ESTATS_DATA_ROD_v0
    private const uint ErrorAccessDenied = 5;
    private const uint ErrorNotFound = 1168;
    private const uint ErrorNotSupported = 50;
    private const uint ErrorInvalidParameter = 87;

    public FlowRead Enable(FlowEndpoint e) => SetCollection(e, true);

    public void Disable(FlowEndpoint e) => SetCollection(e, false);

    private static FlowRead SetCollection(FlowEndpoint e, bool on)
    {
        var rw = new byte[] { on ? (byte)1 : (byte)0 }; // TCP_ESTATS_DATA_RW_v0 { BOOLEAN EnableCollection }
        var row = Row(e, out var v6);
        var rc = v6
            ? SetPerTcp6ConnectionEStats(row, TcpConnectionEstatsData, rw, 0, (uint)rw.Length, 0)
            : SetPerTcpConnectionEStats(row, TcpConnectionEstatsData, rw, 0, (uint)rw.Length, 0);
        return Result(rc);
    }

    public FlowRead Read(FlowEndpoint e)
    {
        var row = Row(e, out var v6);
        var rod = new byte[RodSize];
        var rc = v6
            ? GetPerTcp6ConnectionEStats(row, TcpConnectionEstatsData, null, 0, 0, null, 0, 0, rod, 0, RodSize)
            : GetPerTcpConnectionEStats(row, TcpConnectionEstatsData, null, 0, 0, null, 0, 0, rod, 0, RodSize);
        var r = Result(rc);
        if (r.Status != "ok") return r;
        var span = rod.AsSpan();
        static long L(ReadOnlySpan<byte> s, int at) => (long)Math.Min(BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(at, 8)), long.MaxValue);
        return new FlowRead("ok", new FlowCounters(BytesOut: L(span, 0), BytesIn: L(span, 16), SegmentsOut: L(span, 32), SegmentsIn: L(span, 40)));
    }

    private static FlowRead Result(uint rc) => rc switch
    {
        0 => new FlowRead("ok"),
        ErrorAccessDenied => new FlowRead("access_denied", Detail: "access denied (needs administrator / LocalSystem)"),
        ErrorNotFound => FlowRead.NotFound,
        ErrorNotSupported => new FlowRead("unsupported", Detail: "TCP extended statistics not supported"),
        ErrorInvalidParameter => new FlowRead("error", Detail: "invalid parameter"),
        _ => new FlowRead("error", Detail: $"error {rc}"),
    };

    // MIB_TCPROW (20 bytes) / MIB_TCP6ROW (52 bytes): addresses in network
    // order as stored, ports in network order in the low 16 bits of a DWORD.
    internal static byte[] Row(FlowEndpoint e, out bool v6)
    {
        v6 = e.V6 || (e.Local.AddressFamily == AddressFamily.InterNetworkV6 && !e.Local.IsIPv4MappedToIPv6);
        if (!v6)
        {
            var row = new byte[20];
            BinaryPrimitives.WriteInt32LittleEndian(row, 5); // MIB_TCP_STATE_ESTAB (not used for the lookup)
            V4(e.Local).CopyTo(row, 4);
            Port(e.LocalPort).CopyTo(row, 8);
            V4(e.Remote).CopyTo(row, 12);
            Port(e.RemotePort).CopyTo(row, 16);
            return row;
        }
        var r6 = new byte[52];
        BinaryPrimitives.WriteInt32LittleEndian(r6, 5);
        V6(e.Local).CopyTo(r6, 4);
        BinaryPrimitives.WriteUInt32LittleEndian(r6.AsSpan(20), (uint)(e.Local.AddressFamily == AddressFamily.InterNetworkV6 ? e.Local.ScopeId : 0));
        Port(e.LocalPort).CopyTo(r6, 24);
        V6(e.Remote).CopyTo(r6, 28);
        BinaryPrimitives.WriteUInt32LittleEndian(r6.AsSpan(44), (uint)(e.Remote.AddressFamily == AddressFamily.InterNetworkV6 ? e.Remote.ScopeId : 0));
        Port(e.RemotePort).CopyTo(r6, 48);
        return r6;
    }

    private static byte[] V4(IPAddress ip) => (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).GetAddressBytes();
    private static byte[] V6(IPAddress ip) => (ip.AddressFamily == AddressFamily.InterNetwork ? ip.MapToIPv6() : ip).GetAddressBytes();
    private static byte[] Port(int port) => new byte[] { (byte)((port >> 8) & 0xff), (byte)(port & 0xff), 0, 0 };

    [DllImport("iphlpapi.dll")]
    private static extern uint SetPerTcpConnectionEStats(byte[] row, int type, byte[] rw, uint rwVersion, uint rwSize, uint offset);

    [DllImport("iphlpapi.dll")]
    private static extern uint SetPerTcp6ConnectionEStats(byte[] row, int type, byte[] rw, uint rwVersion, uint rwSize, uint offset);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetPerTcpConnectionEStats(byte[] row, int type, byte[]? rw, uint rwVersion, uint rwSize,
        byte[]? ros, uint rosVersion, uint rosSize, [Out] byte[] rod, uint rodVersion, uint rodSize);

    [DllImport("iphlpapi.dll")]
    private static extern uint GetPerTcp6ConnectionEStats(byte[] row, int type, byte[]? rw, uint rwVersion, uint rwSize,
        byte[]? ros, uint rosVersion, uint rosSize, [Out] byte[] rod, uint rodVersion, uint rodSize);
}
