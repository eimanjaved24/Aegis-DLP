using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using EndpointDlp.Agent.Services;

namespace EndpointDlp.Agent.Platform;

// One folder tree watched with inotify (which is per directory: every
// sub-directory costs one watch, so their number is capped and well-known
// machine-written folders are skipped).
//
//   * create, close-after-write ("modify"), delete, rename / move (paired by
//     inotify's cookie; an unpaired half is a delete or a create).
//   * A new sub-directory is watched at once, and files already in it by
//     then are reported as created.
//   * Queue overflow: the kernel dropped events. That is logged and the
//     watches are rebuilt; the lost events are not made up.
//   * Symbolic links are neither followed nor reported: the agent can read
//     more than the user can, so a user's link must not choose what it opens.
//   * Changes made by another computer on a network mount are not seen.
public sealed class InotifyWatcher : IFileWatchHandle
{
    private const uint Create = 0x100, CloseWrite = 0x8, Delete = 0x200, MovedFrom = 0x40, MovedTo = 0x80, DeleteSelf = 0x400, MoveSelf = 0x800,
        OnlyDir = 0x01000000, DontFollow = 0x02000000, ExclUnlink = 0x04000000,
        IsDir = 0x40000000, Overflow = 0x4000, Ignored = 0x8000, Unmount = 0x2000;
    private const uint Mask = Create | CloseWrite | Delete | MovedFrom | MovedTo | DeleteSelf | MoveSelf | OnlyDir | DontFollow | ExclUnlink;
    private const int MaxDepth = 32;

    public static readonly IReadOnlySet<string> DefaultExcluded = new HashSet<string>(StringComparer.Ordinal)
    {
        ".git", ".svn", ".hg", "node_modules", "__pycache__", ".venv", ".cache", ".Trash-1000", "lost+found",
    };

    private readonly string _root;
    private readonly IReadOnlySet<string> _excluded;
    private readonly int _maxWatches;
    private readonly Action<FileSystemEventArgs, string> _onEvent;
    private readonly Action<RenamedEventArgs> _onRenamed;
    private readonly ILogger _logger;
    private readonly int _fd;
    private readonly Thread _thread;
    private readonly Dictionary<int, string> _paths = new();
    private volatile bool _stop;
    private volatile bool _healthy = true;
    private (uint Cookie, string Path, bool Dir)? _from;

    public bool Healthy => _healthy;
    public bool Truncated { get; private set; } // some sub-directories are not watched
    public int Overflows { get; private set; }
    internal int WatchCount => _paths.Count;

    public InotifyWatcher(string root, IReadOnlySet<string> excluded, int maxWatches,
        Action<FileSystemEventArgs, string> onEvent, Action<RenamedEventArgs> onRenamed, ILogger logger)
    {
        _root = root.Length > 1 ? root.TrimEnd('/') : root;
        _excluded = excluded;
        _maxWatches = Math.Max(1, maxWatches);
        _onEvent = onEvent;
        _onRenamed = onRenamed;
        _logger = logger;
        _fd = Native.inotify_init1(Native.NonBlock | Native.CloExec);
        if (_fd < 0) throw new IOException($"inotify_init1 failed (errno {Marshal.GetLastPInvokeError()}); fs.inotify.max_user_instances may be reached.");
        AddTree(_root, 0, report: false);
        if (_paths.Count == 0)
        {
            Native.close(_fd);
            throw new IOException($"{root} cannot be watched (missing, not a directory, or no permission).");
        }
        _thread = new Thread(Loop) { IsBackground = true, Name = "inotify" };
        _thread.Start();
    }

    private void AddTree(string dir, int depth, bool report)
    {
        if (depth > MaxDepth) { Truncated = true; return; }
        if (_paths.Count >= _maxWatches) { LimitReached($"the configured limit of {_maxWatches} folders"); return; }
        var wd = Native.inotify_add_watch(_fd, dir, Mask);
        if (wd < 0)
        {
            var errno = Marshal.GetLastPInvokeError();
            if (errno == Native.ENOSPC) LimitReached("fs.inotify.max_user_watches");
            else _logger.LogDebug("[FILE] {Dir} not watched (errno {Errno}).", dir, errno);
            return;
        }
        _paths[wd] = dir;
        try
        {
            foreach (var entry in new DirectoryInfo(dir).EnumerateFileSystemInfos())
            {
                if (entry.LinkTarget is not null) continue;
                if (entry is DirectoryInfo) { if (!_excluded.Contains(entry.Name)) AddTree(entry.FullName, depth + 1, report); }
                else if (report) Raise(entry.FullName, "create");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Vanished or unreadable meanwhile.
        }
    }

    private void LimitReached(string what)
    {
        if (!Truncated) _logger.LogWarning("[FILE] {Root}: reached {Limit}; deeper folders are not monitored.", _root, what);
        Truncated = true;
    }

    private void Loop()
    {
        var buffer = new byte[64 * 1024];
        try
        {
            while (!_stop)
            {
                // The second half of a move follows at once; a lone
                // "moved from" left the watched tree.
                if (!Native.WaitReadable(_fd, _from is null ? 500 : 100)) { FlushMove(); continue; }
                var n = (int)Native.read(_fd, buffer, buffer.Length);
                if (n <= 0) continue;
                for (var o = 0; o + 16 <= n;)
                {
                    var s = buffer.AsSpan(o);
                    var length = BinaryPrimitives.ReadInt32LittleEndian(s[12..]);
                    var name = Encoding.UTF8.GetString(s.Slice(16, length)).TrimEnd('\0');
                    Handle(BinaryPrimitives.ReadInt32LittleEndian(s), BinaryPrimitives.ReadUInt32LittleEndian(s[4..]), BinaryPrimitives.ReadUInt32LittleEndian(s[8..]), name);
                    o += 16 + length;
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[FILE] Watching {Root} stopped; it will be set up again.", _root);
        }
        finally
        {
            _healthy = false;
            Native.close(_fd);
        }
    }

    private void Handle(int wd, uint mask, uint cookie, string name)
    {
        if ((mask & Overflow) != 0)
        {
            Overflows++;
            _logger.LogWarning("[FILE] {Root}: the kernel event queue overflowed; some file events were lost. Rebuilding the watches.", _root);
            _from = null;
            foreach (var w in _paths.Keys) Native.inotify_rm_watch(_fd, w);
            _paths.Clear();
            Truncated = false;
            AddTree(_root, 0, report: false);
            if (_paths.Count == 0) _stop = true;
            return;
        }
        if (!_paths.TryGetValue(wd, out var dir)) return;
        if ((mask & (Ignored | Unmount | DeleteSelf | MoveSelf)) != 0)
        {
            if (dir == _root) _stop = true; // the root itself went away
            else if ((mask & (Ignored | Unmount)) != 0) _paths.Remove(wd);
            return;
        }
        var path = Path.Combine(dir, name);
        var isDir = (mask & IsDir) != 0;
        if (isDir && _excluded.Contains(name)) return;

        if ((mask & MovedTo) != 0 && _from is { } from && from.Cookie == cookie)
        {
            _from = null;
            if (isDir) Repath(from.Path, path);
            else if (!IsLink(path)) _onRenamed(new RenamedEventArgs(WatcherChangeTypes.Renamed, _root, Relative(path), Relative(from.Path)));
            return;
        }
        FlushMove();
        if ((mask & MovedFrom) != 0) _from = (cookie, path, isDir);
        else if (isDir) { if ((mask & (Create | MovedTo)) != 0) AddTree(path, Depth(path), report: true); }
        else if ((mask & Delete) != 0) Raise(path, "delete");
        else if (IsLink(path)) return;
        else if ((mask & (Create | MovedTo)) != 0) Raise(path, "create");
        else if ((mask & CloseWrite) != 0) Raise(path, "modify");
    }

    private void FlushMove()
    {
        if (_from is not { } f) return;
        _from = null;
        if (!f.Dir) { Raise(f.Path, "delete"); return; }
        foreach (var (wd, p) in _paths.Where(kv => Under(kv.Value, f.Path)).ToList())
        {
            Native.inotify_rm_watch(_fd, wd);
            _paths.Remove(wd);
        }
    }

    private void Repath(string from, string to)
    {
        foreach (var (wd, p) in _paths.Where(kv => Under(kv.Value, from)).ToList()) _paths[wd] = to + p[from.Length..];
    }

    private static bool Under(string path, string root) => path == root || path.StartsWith(root + "/", StringComparison.Ordinal);
    private string Relative(string path) => Path.GetRelativePath(_root, path);
    private int Depth(string path) => Relative(path).Count(c => c == '/') + 1;

    private static bool IsLink(string path)
    {
        try { return new FileInfo(path).LinkTarget is not null; }
        catch (Exception) { return false; }
    }

    private void Raise(string path, string type)
    {
        var kind = type switch { "create" => WatcherChangeTypes.Created, "delete" => WatcherChangeTypes.Deleted, _ => WatcherChangeTypes.Changed };
        _onEvent(new FileSystemEventArgs(kind, _root, Relative(path)), type);
    }

    public void Dispose()
    {
        _stop = true;
        if (Thread.CurrentThread != _thread) _thread.Join(3000);
    }
}
