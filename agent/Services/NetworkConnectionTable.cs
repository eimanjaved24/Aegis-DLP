using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;

namespace EndpointDlp.Agent.Services;

// Network monitoring, Phase 1: the Windows connection tables.
//
// GetExtendedTcpTable / GetExtendedUdpTable (IP Helper) with the *_OWNER_PID
// classes, for IPv4 and IPv6. What they give, and what they don't:
//   * TCP: local address/port, remote address/port, state, owning PID.
//   * UDP: local address/port and owning PID only. The table has no peer --
//     a UDP socket isn't a connection, so no remote address is ever
//     reported for it.
//   * A snapshot: anything that opens and closes between two polls is not
//     seen. No byte or packet counts.
// Reads are bounded (a few tries if the table grows between size query and
// read) and never throw: a failed read is reported as such.

public sealed record NetworkEndpoint(
    string Protocol,          // tcp | udp
    string AddressFamily,     // ipv4 | ipv6
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress, // null for UDP
    int? RemotePort,
    string? TcpState,         // null for UDP
    int ProcessId);

public sealed record NetworkSnapshot(IReadOnlyList<NetworkEndpoint> Endpoints, IReadOnlyList<string> Errors);

public interface INetworkConnectionSource
{
    NetworkSnapshot Read(bool tcp, bool udp);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsConnectionTable : INetworkConnectionSource
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const uint ErrorInsufficientBuffer = 122;

    public NetworkSnapshot Read(bool tcp, bool udp)
    {
        var list = new List<NetworkEndpoint>();
        var errors = new List<string>();
        if (tcp)
        {
            Collect(AfInet, isTcp: true, list, errors);
            Collect(AfInet6, isTcp: true, list, errors);
        }
        if (udp)
        {
            Collect(AfInet, isTcp: false, list, errors);
            Collect(AfInet6, isTcp: false, list, errors);
        }
        return new NetworkSnapshot(list, errors);
    }

    private static void Collect(int family, bool isTcp, List<NetworkEndpoint> into, List<string> errors)
    {
        var label = $"{(isTcp ? "tcp" : "udp")}{(family == AfInet ? "4" : "6")}";
        var size = 0;
        for (var attempt = 0; attempt < 4; attempt++)
        {
            var buffer = size > 0 ? Marshal.AllocHGlobal(size) : IntPtr.Zero;
            try
            {
                var rc = isTcp
                    ? GetExtendedTcpTable(buffer, ref size, false, family, TcpTableOwnerPidAll, 0)
                    : GetExtendedUdpTable(buffer, ref size, false, family, UdpTableOwnerPid, 0);
                if (rc == ErrorInsufficientBuffer)
                {
                    size += 4096; // the table can grow between calls
                    continue;
                }
                if (rc != 0)
                {
                    errors.Add($"{label}: error {rc}");
                    return;
                }
                Parse(buffer, size, family, isTcp, into);
                return;
            }
            finally
            {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            }
        }
        errors.Add($"{label}: table kept growing");
    }

    // Row layouts (iphlpapi.h): MIB_TCPROW_OWNER_PID (24 bytes),
    // MIB_TCP6ROW_OWNER_PID (56), MIB_UDPROW_OWNER_PID (12),
    // MIB_UDP6ROW_OWNER_PID (28). Ports are in network byte order in the
    // low 16 bits of a DWORD.
    private static void Parse(IntPtr buffer, int size, int family, bool isTcp, List<NetworkEndpoint> into)
    {
        var bytes = new byte[size];
        Marshal.Copy(buffer, bytes, 0, size);
        var span = bytes.AsSpan();
        var count = BinaryPrimitives.ReadInt32LittleEndian(span);
        var rowSize = (isTcp, family) switch
        {
            (true, AfInet) => 24,
            (true, _) => 56,
            (false, AfInet) => 12,
            _ => 28,
        };
        var fam = family == AfInet ? "ipv4" : "ipv6";
        for (var i = 0; i < count; i++)
        {
            var offset = 4 + i * rowSize;
            if (offset + rowSize > span.Length) break;
            var row = span.Slice(offset, rowSize);
            if (isTcp && family == AfInet)
            {
                var state = BinaryPrimitives.ReadInt32LittleEndian(row);
                into.Add(new NetworkEndpoint("tcp", fam,
                    new IPAddress(row.Slice(4, 4)), Port(row.Slice(8, 4)),
                    new IPAddress(row.Slice(12, 4)), Port(row.Slice(16, 4)),
                    TcpStateName(state), BinaryPrimitives.ReadInt32LittleEndian(row.Slice(20, 4))));
            }
            else if (isTcp)
            {
                // local addr[16], scope[4], port[4], remote addr[16], scope[4], port[4], state[4], pid[4]
                into.Add(new NetworkEndpoint("tcp", fam,
                    new IPAddress(row.Slice(0, 16).ToArray(), BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4))), Port(row.Slice(20, 4)),
                    new IPAddress(row.Slice(24, 16).ToArray(), BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(40, 4))), Port(row.Slice(44, 4)),
                    TcpStateName(BinaryPrimitives.ReadInt32LittleEndian(row.Slice(48, 4))), BinaryPrimitives.ReadInt32LittleEndian(row.Slice(52, 4))));
            }
            else if (family == AfInet)
            {
                into.Add(new NetworkEndpoint("udp", fam, new IPAddress(row.Slice(0, 4)), Port(row.Slice(4, 4)), null, null, null,
                    BinaryPrimitives.ReadInt32LittleEndian(row.Slice(8, 4))));
            }
            else
            {
                into.Add(new NetworkEndpoint("udp", fam,
                    new IPAddress(row.Slice(0, 16).ToArray(), BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(16, 4))), Port(row.Slice(20, 4)),
                    null, null, null, BinaryPrimitives.ReadInt32LittleEndian(row.Slice(24, 4))));
            }
        }
    }

    private static int Port(ReadOnlySpan<byte> dword) => (dword[0] << 8) | dword[1];

    public static string TcpStateName(int state) => state switch
    {
        1 => "closed",
        2 => "listen",
        3 => "syn_sent",
        4 => "syn_received",
        5 => "established",
        6 => "fin_wait1",
        7 => "fin_wait2",
        8 => "close_wait",
        9 => "closing",
        10 => "last_ack",
        11 => "time_wait",
        12 => "delete_tcb",
        _ => "unknown",
    };

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);
}

// Address helpers shared by the collectors, the tracker and the rules.
public static class NetworkAddresses
{
    public const string Loopback = "loopback";
    public const string LinkLocal = "link_local";
    public const string Private = "private";
    public const string Public = "public";
    public const string Unspecified = "unspecified";
    public const string Multicast = "multicast";

    // IPv4-mapped IPv6 (::ffff:a.b.c.d) becomes IPv4; scope ids are dropped.
    public static IPAddress Normalize(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) return ip.MapToIPv4();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0) return new IPAddress(ip.GetAddressBytes());
        return ip;
    }

    public static string Format(IPAddress ip) => Normalize(ip).ToString().ToLowerInvariant();

    public static string Scope(IPAddress ip)
    {
        ip = Normalize(ip);
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return Unspecified;
        if (IPAddress.IsLoopback(ip)) return Loopback;
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            if (b[0] == 169 && b[1] == 254) return LinkLocal;
            if (b[0] >= 224 && b[0] <= 239) return Multicast;
            if (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255) return Multicast; // broadcast
            if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)) return Private; // RFC 1918 + CGNAT
            if (b[0] == 0) return Unspecified;
            return Public;
        }
        if (ip.IsIPv6LinkLocal) return LinkLocal;
        if (ip.IsIPv6Multicast) return Multicast;
        if ((b[0] & 0xfe) == 0xfc) return Private; // fc00::/7 unique local
        return Public;
    }

    public static bool TryParse(string? text, out IPAddress ip)
    {
        ip = IPAddress.None;
        if (string.IsNullOrWhiteSpace(text) || text.Length > 64) return false;
        if (!IPAddress.TryParse(text.Trim(), out var parsed)) return false;
        ip = Normalize(parsed);
        return true;
    }

    // "203.0.113.0/24", "2001:db8::/32" or a single address.
    public sealed record Cidr(IPAddress Network, int PrefixLength)
    {
        public bool Contains(IPAddress ip)
        {
            ip = Normalize(ip);
            if (ip.AddressFamily != Network.AddressFamily) return false;
            var a = ip.GetAddressBytes();
            var n = Network.GetAddressBytes();
            var bits = PrefixLength;
            for (var i = 0; i < a.Length && bits > 0; i++, bits -= 8)
            {
                var mask = bits >= 8 ? 0xff : (byte)(0xff << (8 - bits));
                if ((a[i] & mask) != (n[i] & mask)) return false;
            }
            return true;
        }

        public override string ToString() => $"{Format(Network)}/{PrefixLength}";
    }

    public static Cidr? ParseCidr(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var parts = text.Trim().Split('/');
        if (parts.Length > 2 || !TryParse(parts[0], out var ip)) return null;
        var max = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        var prefix = max;
        if (parts.Length == 2 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix < 0 || prefix > max)) return null;
        return new Cidr(ip, prefix);
    }

    // Lowercase ASCII (punycode) host without a trailing dot, or null if
    // it isn't a valid DNS name.
    public static string? NormalizeDomain(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 260) return null;
        var n = name.Trim().TrimEnd('.');
        if (n.Length == 0 || n.Any(char.IsWhiteSpace) || n.Contains("..", StringComparison.Ordinal)) return null;
        try
        {
            n = new IdnMapping().GetAscii(n).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            return null;
        }
        if (n.Length > 253) return null;
        foreach (var label in n.Split('.'))
        {
            if (label.Length is 0 or > 63 || label.StartsWith('-') || label.EndsWith('-')) return null;
            if (!label.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')) return null;
        }
        return n;
    }

    public static bool DomainMatches(string domain, string rule) =>
        domain.Equals(rule, StringComparison.Ordinal) || domain.EndsWith("." + rule, StringComparison.Ordinal);
}

// Minimal metadata about the process owning a socket: name, start time
// (to tell a reused PID apart) and, only when the policy asks, the path.
// Bounded cache; an entry is reused only while the PID's start time is
// unchanged.
public interface IProcessInfoResolver
{
    ProcessInfo Resolve(int pid);
}

// User: the process token's account (DOMAIN\user); UserStatus: resolved |
// access_denied | unknown | not_available. Never guessed from the console user.
public sealed record ProcessInfo(int Pid, string Status, string? Name, string? Path, DateTime? StartTimeUtc,
    string? User = null, string UserStatus = "not_available");

[SupportedOSPlatform("windows")]
public sealed class WindowsProcessInfoResolver : IProcessInfoResolver
{
    private const int MaxEntries = 4096;
    private static readonly TimeSpan Ttl = TimeSpan.FromMinutes(5);
    private readonly Dictionary<int, (ProcessInfo Info, DateTime At)> _cache = new();
    private readonly object _lock = new();

    public ProcessInfo Resolve(int pid)
    {
        // PID 0 in a connection table means "no owner" (a TIME_WAIT socket
        // whose process already let go), not the Idle process.
        if (pid == 0) return new ProcessInfo(0, "unknown", null, null, null);
        if (pid == 4) return new ProcessInfo(4, "system", "System", null, null, @"NT AUTHORITY\SYSTEM", "resolved");

        var start = StartTime(pid, out var access);
        lock (_lock)
        {
            if (_cache.TryGetValue(pid, out var c) && DateTime.UtcNow - c.At < Ttl && c.Info.StartTimeUtc == start && start is not null)
            {
                return c.Info;
            }
        }
        ProcessInfo info;
        if (access == "exited")
        {
            info = new ProcessInfo(pid, "exited", null, null, null);
        }
        else
        {
            var path = ImagePath(pid);
            var (user, userStatus) = Owner(pid);
            info = path is null
                ? new ProcessInfo(pid, "access_denied", null, null, start, user, userStatus)
                : new ProcessInfo(pid, "resolved", System.IO.Path.GetFileName(path), path, start, user, userStatus);
        }
        lock (_lock)
        {
            if (_cache.Count >= MaxEntries) _cache.Clear(); // bounded; rebuilt on demand
            if (info.Status == "resolved") _cache[pid] = (info, DateTime.UtcNow);
        }
        return info;
    }

    private static DateTime? StartTime(int pid, out string access)
    {
        var h = OpenProcess(0x1000, false, (uint)pid);
        if (h == IntPtr.Zero)
        {
            access = Marshal.GetLastWin32Error() == 87 ? "exited" : "access_denied"; // 87: no such process
            return null;
        }
        try
        {
            access = "ok";
            if (!GetProcessTimes(h, out var creation, out _, out _, out _)) return null;
            if (GetExitCodeProcess(h, out var code) && code != 259) access = "exited"; // 259: STILL_ACTIVE
            return DateTime.FromFileTimeUtc(creation);
        }
        finally
        {
            CloseHandle(h);
        }
    }

    private static string? ImagePath(int pid)
    {
        var h = OpenProcess(0x1000, false, (uint)pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = (uint)sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally
        {
            CloseHandle(h);
        }
    }

    // The account in the process token. SID -> name translations are cached
    // (a domain SID lookup can reach a domain controller), bounded.
    private readonly Dictionary<string, string?> _accounts = new(StringComparer.Ordinal);

    private (string? User, string Status) Owner(int pid)
    {
        var h = OpenProcess(0x1000, false, (uint)pid);
        if (h == IntPtr.Zero) return (null, "access_denied");
        try
        {
            if (!OpenProcessToken(h, 0x0008 /* TOKEN_QUERY */, out var token)) return (null, "access_denied");
            try
            {
                GetTokenInformation(token, 1 /* TokenUser */, IntPtr.Zero, 0, out var needed);
                if (needed <= 0 || needed > 4096) return (null, "unknown");
                var buffer = Marshal.AllocHGlobal(needed);
                try
                {
                    if (!GetTokenInformation(token, 1, buffer, needed, out _)) return (null, "unknown");
                    var sid = new System.Security.Principal.SecurityIdentifier(Marshal.ReadIntPtr(buffer));
                    var key = sid.Value;
                    string? name;
                    lock (_lock)
                    {
                        if (_accounts.TryGetValue(key, out name)) return name is null ? (null, "unknown") : (name, "resolved");
                    }
                    try
                    {
                        name = ((System.Security.Principal.NTAccount)sid.Translate(typeof(System.Security.Principal.NTAccount))).Value;
                    }
                    catch (Exception)
                    {
                        name = null; // not mappable (deleted account, offline domain)
                    }
                    lock (_lock)
                    {
                        if (_accounts.Count >= 1024) _accounts.Clear();
                        _accounts[key] = name;
                    }
                    return name is null ? (null, "unknown") : (name, "resolved");
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            finally
            {
                CloseHandle(token);
            }
        }
        catch (Exception)
        {
            return (null, "unknown");
        }
        finally
        {
            CloseHandle(h);
        }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr info, int length, out int returned);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);
}
