using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Options;

namespace EndpointDlp.Agent.Platform;

// What to watch: Desktop / Downloads / Documents of every logged-in person
// (logind; several at once, SSH included), removable media, network mounts
// and the folders named in the configuration.
public sealed class LinuxFileActivityPlatform : IFileActivityPlatform
{
    private static readonly HashSet<string> LocationTypes = new() { "desktop", "downloads", "documents", "network_drive", "usb" };
    private static readonly HashSet<string> NetworkFileSystems = new() { "cifs", "smb3", "nfs", "nfs4", "fuse.sshfs", "davfs" };
    // Never watched, whatever the configuration says.
    private static readonly string[] SystemRoots = { "/proc", "/sys", "/dev", "/run/systemd", "/etc", "/usr", "/boot", "/bin", "/sbin", "/lib", "/var/lib/aegis-dlp" };

    private readonly LinuxUserSessions _sessions;
    private readonly LinuxAgentOptions _options;
    private readonly ILogger<LinuxFileActivityPlatform> _logger;
    private readonly HashSet<string> _warned = new();
    private readonly IReadOnlySet<string> _excluded;

    public LinuxFileActivityPlatform(LinuxUserSessions sessions, IOptions<LinuxAgentOptions> options, ILogger<LinuxFileActivityPlatform> logger)
    {
        _sessions = sessions;
        _options = options.Value;
        _logger = logger;
        _excluded = InotifyWatcher.DefaultExcluded.Concat(_options.ExcludedDirectoryNames).ToHashSet(StringComparer.Ordinal);
    }

    public IReadOnlyList<FileWatchRoot> CurrentRoots()
    {
        var roots = new List<FileWatchRoot>();
        foreach (var uid in _sessions.Sessions().Where(s => s.Uid >= 1000).Select(s => s.Uid).Distinct())
        {
            if (LinuxAccounts.ByUid(uid) is not { } account) continue;
            foreach (var (type, path) in UserFolders(account.Home, ReadUserDirs(account.Home))) roots.Add(new FileWatchRoot(path, type, LinuxAccounts.Qualified(account.Name)));
        }
        var consoleUser = LoggedInUserResolver.GetActiveConsoleUser();
        try
        {
            roots.AddRange(MountRoots(File.ReadLines("/proc/self/mounts"), IsUsbDevice).Select(m => new FileWatchRoot(m.Path, m.Type, m.Type == "usb" ? consoleUser : null)));
        }
        catch (IOException) { }
        foreach (var d in _options.WatchedDirectories)
        {
            if (Refusal(d) is { } why) { if (_warned.Add(d.Path)) _logger.LogWarning("[FILE] Configured folder {Path} is ignored: {Reason}.", d.Path, why); }
            else roots.Add(new FileWatchRoot(d.Path.TrimEnd('/'), d.LocationType, null)); // whose change it was is not known
        }
        // One watcher per path, and only folders that are there now.
        return roots.Where(r => Directory.Exists(r.Path)).GroupBy(r => r.Path).Select(g => g.First()).ToList();
    }

    internal static string? Refusal(LinuxAgentOptions.WatchedDirectory d)
    {
        if (!LocationTypes.Contains(d.LocationType)) return $"unknown LocationType \"{d.LocationType}\"";
        if (!d.Path.StartsWith('/') || d.Path.Split('/').Contains("..")) return "an absolute path without .. is needed";
        var p = d.Path.TrimEnd('/');
        return p.Length == 0 || SystemRoots.Any(s => p == s || p.StartsWith(s + "/", StringComparison.Ordinal)) ? "system folder" : null;
    }

    private static string[] ReadUserDirs(string home)
    {
        try
        {
            var f = new FileInfo(Path.Combine(home, ".config/user-dirs.dirs"));
            return f.Exists && f.LinkTarget is null && f.Length < 64 * 1024 ? File.ReadAllLines(f.FullName) : Array.Empty<string>();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return Array.Empty<string>(); }
    }

    // xdg-user-dirs (localized or moved folders). The file is the user's own,
    // so a folder outside their home is not accepted from it.
    internal static IEnumerable<(string Type, string Path)> UserFolders(string home, IEnumerable<string> userDirs)
    {
        var configured = userDirs.Select(l => l.Trim()).Where(l => l.StartsWith("XDG_", StringComparison.Ordinal)).Select(l => l.Split('=', 2))
            .Where(p => p.Length == 2).GroupBy(p => p[0]).ToDictionary(g => g.Key, g => g.Last()[1].Trim().Trim('"').Replace("$HOME", home));
        foreach (var (type, key, name) in new[] { ("desktop", "XDG_DESKTOP_DIR", "Desktop"), ("downloads", "XDG_DOWNLOAD_DIR", "Downloads"), ("documents", "XDG_DOCUMENTS_DIR", "Documents") })
        {
            var path = home + "/" + name;
            if (configured.TryGetValue(key, out var c) && c.TrimEnd('/') is var t && t.StartsWith(home + "/", StringComparison.Ordinal) && !t.Split('/').Contains("..")) path = t;
            yield return (type, path);
        }
    }

    internal static IEnumerable<(string Path, string Type)> MountRoots(IEnumerable<string> mounts, Func<string, bool> isUsb)
    {
        foreach (var l in mounts)
        {
            var f = l.Split(' ');
            if (f.Length < 3) continue;
            var path = f[1].Replace("\\040", " ").Replace("\\011", "\t").Replace("\\012", "\n").Replace("\\134", "\\");
            if (path == "/" || path.StartsWith("/boot", StringComparison.Ordinal)) continue;
            if (NetworkFileSystems.Contains(f[2])) yield return (path, "network_drive");
            else if (f[0].StartsWith("/dev/", StringComparison.Ordinal) && isUsb(f[0])) yield return (path, "usb");
        }
    }

    // The block device hangs below a USB port in sysfs.
    private static bool IsUsbDevice(string device)
    {
        try
        {
            var real = File.ResolveLinkTarget(device, true)?.FullName ?? device;
            var sys = File.ResolveLinkTarget("/sys/class/block/" + Path.GetFileName(real), true)?.FullName;
            return sys is not null && sys.Contains("/usb", StringComparison.Ordinal);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    public IFileWatchHandle? Watch(FileWatchRoot root, Action<FileSystemEventArgs, string> onEvent, Action<RenamedEventArgs> onRenamed)
    {
        try
        {
            return new InotifyWatcher(root.Path, _excluded, _options.MaxWatchesPerRoot, onEvent, onRenamed, _logger);
        }
        catch (IOException ex)
        {
            if (_warned.Add(root.Path + ex.Message)) _logger.LogWarning("[FILE] {Message}", ex.Message);
            return null;
        }
    }
}
