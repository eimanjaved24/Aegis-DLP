using System.Globalization;
using System.Net;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Platform;

namespace EndpointDlp.Agent.Services;

public static class ProcFs
{
    private const long TicksPerSecond = 100; // USER_HZ: 100 on every Linux ABI .NET supports

    public static DateTimeOffset BootTimeUtc(string root = "/proc")
    {
        foreach (var l in File.ReadLines(Path.Combine(root, "stat")))
            if (l.StartsWith("btime ", StringComparison.Ordinal)) return DateTimeOffset.FromUnixTimeSeconds(long.Parse(l[6..], CultureInfo.InvariantCulture));
        return DateTimeOffset.UtcNow - TimeSpan.FromMilliseconds(Environment.TickCount64);
    }

    public sealed record Stat(string Comm, char State, int ParentPid, ulong StartTicks);

    // "pid (comm) state ppid ..." -- comm may itself hold spaces and ')'.
    public static Stat? ParseStat(string text)
    {
        var open = text.IndexOf('(');
        var close = text.LastIndexOf(')');
        if (open < 0 || close < open) return null;
        var f = text[(close + 1)..].Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return f.Length > 19 && int.TryParse(f[1], out var ppid) && ulong.TryParse(f[19], out var start)
            ? new Stat(text[(open + 1)..close], f[0][0], ppid, start) : null;
    }

    public static Stat? ReadStat(int pid, string root = "/proc")
    {
        try { return ParseStat(File.ReadAllText($"{root}/{pid}/stat")); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public static DateTime StartTimeUtc(Stat s, DateTimeOffset boot) => (boot + TimeSpan.FromSeconds((double)s.StartTicks / TicksPerSecond)).UtcDateTime;

    public static int? Uid(int pid, string root = "/proc")
    {
        try
        {
            foreach (var l in File.ReadLines($"{root}/{pid}/status"))
                if (l.StartsWith("Uid:", StringComparison.Ordinal)) return int.Parse(l.Split('\t', ' ', StringSplitOptions.RemoveEmptyEntries)[1], CultureInfo.InvariantCulture);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException) { }
        return null;
    }

    // Null without CAP_SYS_PTRACE for another user's process.
    public static string? Exe(int pid, string root = "/proc")
    {
        try
        {
            var target = new FileInfo($"{root}/{pid}/exe").LinkTarget;
            return target is null ? null : target.EndsWith(" (deleted)", StringComparison.Ordinal) ? target[..^10] : target;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
    }

    public static IEnumerable<int> Pids(string root = "/proc") =>
        Directory.EnumerateDirectories(root).Select(Path.GetFileName).Select(n => int.TryParse(n, out var p) ? p : 0).Where(p => p > 0);
}

// Owner, name, path and start time of a process; an entry is reused only
// while the PID's start time is the same (PID reuse).
public sealed class LinuxProcessInfoResolver : IProcessInfoResolver
{
    private readonly object _lock = new();
    private readonly Dictionary<int, ProcessInfo> _cache = new();
    private readonly Dictionary<int, string?> _users = new();
    private readonly DateTimeOffset _boot = ProcFs.BootTimeUtc();

    public ProcessInfo Resolve(int pid)
    {
        if (pid <= 0) return new ProcessInfo(0, "unknown", null, null, null); // socket whose owner is not visible to us
        if (ProcFs.ReadStat(pid) is not { } stat) return new ProcessInfo(pid, "exited", null, null, null);
        var start = ProcFs.StartTimeUtc(stat, _boot);
        lock (_lock)
        {
            if (_cache.TryGetValue(pid, out var c) && c.StartTimeUtc == start) return c;
            var exe = ProcFs.Exe(pid);
            var uid = ProcFs.Uid(pid);
            if (uid is { } u && !_users.ContainsKey(u)) _users[u] = LinuxAccounts.ByUid(u) is { } a ? LinuxAccounts.Qualified(a.Name) : null;
            var user = uid is { } v ? _users[v] : null;
            var info = new ProcessInfo(pid, "resolved", exe is null ? stat.Comm : Path.GetFileName(exe), exe, start, user, user is null ? "unknown" : "resolved");
            if (_cache.Count >= 4096) _cache.Clear();
            return _cache[pid] = info;
        }
    }
}

// /proc/net/{tcp,tcp6,udp,udp6}: addresses, ports, state and the socket's
// inode; the inode is matched to a process through /proc/<pid>/fd. Without
// CAP_SYS_PTRACE only the agent's own sockets have an owner. A snapshot:
// connections shorter than the poll interval are not seen. No payloads.
public sealed class LinuxConnectionTable : INetworkConnectionSource
{
    private readonly string _root;

    public LinuxConnectionTable(string root = "/proc") => _root = root;

    public NetworkSnapshot Read(bool tcp, bool udp)
    {
        var rows = new List<(NetworkEndpoint E, ulong Inode)>();
        var errors = new List<string>();
        foreach (var (file, protocol, family, wanted) in new[] { ("tcp", "tcp", "ipv4", tcp), ("tcp6", "tcp", "ipv6", tcp), ("udp", "udp", "ipv4", udp), ("udp6", "udp", "ipv6", udp) })
        {
            if (!wanted) continue;
            var path = Path.Combine(_root, "net", file);
            try
            {
                if (!File.Exists(path)) { if (family == "ipv4") errors.Add($"{file}: not available"); continue; } // IPv6 can be off
                foreach (var line in File.ReadLines(path).Skip(1))
                    if (ParseLine(line, protocol, family) is { } row) rows.Add(row);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                errors.Add($"{file}: {ex.GetType().Name}");
            }
        }
        var owners = Owners(rows.Select(r => r.Inode).Where(i => i != 0).ToHashSet());
        return new NetworkSnapshot(rows.Select(r => r.E with { ProcessId = owners.GetValueOrDefault(r.Inode) }).ToList(), errors);
    }

    internal static (NetworkEndpoint, ulong)? ParseLine(string line, string protocol, string family)
    {
        var f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f.Length < 10 || Endpoint(f[1]) is not { } local || Endpoint(f[2]) is not { } remote || !ulong.TryParse(f[9], out var inode)) return null;
        var isTcp = protocol == "tcp";
        // A UDP socket has a peer only when the program called connect().
        var hasPeer = isTcp || remote.Port != 0;
        return (new NetworkEndpoint(protocol, family, local.Ip, local.Port, hasPeer ? remote.Ip : null, hasPeer ? remote.Port : null,
            isTcp ? TcpState(f[3]) : null, 0), inode);
    }

    // Each 32-bit word is in host (little-endian) order, the port is not.
    private static (IPAddress Ip, int Port)? Endpoint(string s)
    {
        var parts = s.Split(':');
        if (parts.Length != 2 || parts[0].Length is not (8 or 32) || !int.TryParse(parts[1], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var port)) return null;
        var b = Convert.FromHexString(parts[0]);
        for (var i = 0; i < b.Length; i += 4) Array.Reverse(b, i, 4);
        return (new IPAddress(b), port);
    }

    internal static string TcpState(string hex) => hex.ToUpperInvariant() switch
    {
        "01" => "established", "02" => "syn_sent", "03" => "syn_received", "04" => "fin_wait1", "05" => "fin_wait2", "06" => "time_wait",
        "07" => "closed", "08" => "close_wait", "09" => "last_ack", "0A" => "listen", "0B" => "closing", "0C" => "syn_received", _ => "unknown",
    };

    private Dictionary<ulong, int> Owners(HashSet<ulong> inodes)
    {
        var owners = new Dictionary<ulong, int>();
        if (inodes.Count == 0) return owners;
        foreach (var pid in ProcFs.Pids(_root))
        {
            try
            {
                foreach (var fd in new DirectoryInfo($"{_root}/{pid}/fd").EnumerateFileSystemInfos())
                {
                    if (fd.LinkTarget is { } t && t.StartsWith("socket:[", StringComparison.Ordinal) && ulong.TryParse(t.AsSpan(8, t.Length - 9), out var inode) && inodes.Contains(inode))
                        owners.TryAdd(inode, pid);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Exited, or another user's process and no CAP_SYS_PTRACE.
            }
            if (owners.Count == inodes.Count) break;
        }
        return owners;
    }
}

// ETW has no Linux counterpart here; DNS queries and very short connections
// are not observed. Reported as unsupported in the health report.
public sealed class UnsupportedNetworkEventSource : INetworkEtwSource
{
    public string Start(bool connections, bool dns, Action<EtwNetworkRecord> onRecord) => Status;
    public void Stop() { }
    public string Status => "unsupported";
    public string? Detail => "not available on Linux: connections come from /proc/net polling, DNS queries are not observed";
    public long EventsLost => 0;
    public void Dispose() { }
}

// Same name and contract as the Windows (WMI) class it stands in for.
public class AgentHealthCollector
{
    private readonly DateTime _startedAt = DateTime.UtcNow;
    private (ulong Busy, ulong Total)? _last;

    public AgentHealthMetrics Collect() => new(Cpu(), Ram(), Disk(), (long)(DateTime.UtcNow - _startedAt).TotalSeconds);

    // Average since the previous heartbeat; the first one has no reference.
    private double? Cpu()
    {
        try
        {
            var now = ParseCpu(File.ReadLines("/proc/stat").First());
            var last = _last;
            _last = now;
            return last is not { } l || now.Total <= l.Total ? null : Math.Round((now.Busy - l.Busy) * 100.0 / (now.Total - l.Total), 1);
        }
        catch (Exception) { return null; }
    }

    internal static (ulong Busy, ulong Total) ParseCpu(string line)
    {
        // user nice system idle iowait irq softirq steal (guest is already in user)
        var v = line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Skip(1).Take(8).Select(ulong.Parse).ToArray();
        var total = v.Aggregate(0UL, (a, b) => a + b);
        return (total - v[3] - v[4], total);
    }

    private static double? Ram()
    {
        try
        {
            var kv = File.ReadLines("/proc/meminfo").Take(8).Select(l => l.Split(':')).ToDictionary(p => p[0], p => double.Parse(p[1].Trim().Split(' ')[0], CultureInfo.InvariantCulture));
            return Math.Round((kv["MemTotal"] - kv["MemAvailable"]) / kv["MemTotal"] * 100, 1);
        }
        catch (Exception) { return null; }
    }

    private static double? Disk()
    {
        try
        {
            var d = new DriveInfo("/");
            return Math.Round((d.TotalSize - d.TotalFreeSpace) * 100.0 / d.TotalSize, 1);
        }
        catch (Exception) { return null; }
    }
}

public sealed record LinuxProcess(int Pid, DateTime StartUtc, string Name, int ParentPid, string? User);

// Process start / exit by comparing /proc snapshots; keyed by PID and start
// time, so a reused PID is one exit and one start. Processes shorter than
// the interval are not seen. Local journal only, and off by default.
public sealed class LinuxProcessMonitor : BackgroundService
{
    private readonly LinuxAgentOptions _options;
    private readonly ILogger<LinuxProcessMonitor> _logger;
    private readonly IProcessInfoResolver _resolver;
    private Dictionary<(int, DateTime), LinuxProcess>? _known;

    public LinuxProcessMonitor(Microsoft.Extensions.Options.IOptions<LinuxAgentOptions> options, IProcessInfoResolver resolver, ILogger<LinuxProcessMonitor> logger)
    {
        _options = options.Value;
        _resolver = resolver;
        _logger = logger;
    }

    internal (List<LinuxProcess> Started, List<LinuxProcess> Exited) Poll()
    {
        var now = new Dictionary<(int, DateTime), LinuxProcess>();
        foreach (var pid in ProcFs.Pids())
        {
            var info = _resolver.Resolve(pid);
            if (info.StartTimeUtc is not { } start || info.Name is null) continue;
            now[(pid, start)] = new LinuxProcess(pid, start, info.Name, ProcFs.ReadStat(pid)?.ParentPid ?? 0, info.User);
        }
        var before = _known;
        _known = now;
        return before is null ? (new(), new())
            : (now.Where(kv => !before.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList(), before.Where(kv => !now.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList());
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!_options.ProcessMonitorLocalLog) return;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var (started, exited) = await Task.Run(Poll, ct);
                foreach (var p in started) _logger.LogInformation("[PROCESS] Started {Name} (pid {Pid}, parent {Parent}, user {User}).", p.Name, p.Pid, p.ParentPid, p.User ?? "unknown");
                foreach (var p in exited) _logger.LogInformation("[PROCESS] Exited {Name} (pid {Pid}) after {Seconds}s.", p.Name, p.Pid, (int)(DateTime.UtcNow - p.StartUtc).TotalSeconds);
                await Task.Delay(TimeSpan.FromSeconds(Math.Clamp(_options.ProcessPollIntervalSeconds, 2, 300)), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
        }
    }
}
