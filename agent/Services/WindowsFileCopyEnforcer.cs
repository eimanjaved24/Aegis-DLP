using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// Reactive block_file_copy enforcement -- see IFileCopyEnforcer's doc
// comment for the "this is not prevention" caveat before touching this
// class. Mechanism: while blocking, attaches a FileSystemWatcher to every
// currently-mounted removable drive (reusing RemovableDriveDetector, same
// polling-based attach/detach detection as FileActivityWatcher) and, on a
// file-created/renamed-in event whose extension matches the blocked set,
// deletes it immediately and logs the outcome (path, extension, whether
// deletion succeeded). Unlike WindowsUsbStorageEnforcer's USBSTOR registry
// block, nothing here is persisted to the OS -- there is no system state
// to leave behind or clean up on uninstall; blocking simply stops the
// instant this service process stops (see root README).
[SupportedOSPlatform("windows")]
public sealed class WindowsFileCopyEnforcer : IFileCopyEnforcer, IDisposable
{
    // How often this re-checks which removable drives are mounted while
    // blocking is active. Independent of PolicyWorker's poll interval on
    // purpose -- Block()/Unblock() are only called when the resolved
    // policy set actually changes, but a drive can attach at any time
    // while a block stays in effect, so this needs its own ongoing loop
    // rather than piggybacking on PolicyWorker's cadence.
    private static readonly TimeSpan DrivePollInterval = TimeSpan.FromSeconds(5);

    private readonly ILogger<WindowsFileCopyEnforcer> _logger;
    private readonly object _lock = new();
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new();
    private readonly Timer _timer;

    private bool _blocking;
    private HashSet<string> _blockedExtensions = new(StringComparer.OrdinalIgnoreCase);

    public WindowsFileCopyEnforcer(ILogger<WindowsFileCopyEnforcer> logger)
    {
        _logger = logger;
        _timer = new Timer(_ => ReconcileDrives(), null, DrivePollInterval, DrivePollInterval);
    }

    public bool IsCurrentlyBlocked()
    {
        lock (_lock)
        {
            return _blocking;
        }
    }

    public FileCopyEnforcementResult Block(IReadOnlyList<string> extensions)
    {
        var normalized = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in extensions)
        {
            var cleaned = NormalizeExtension(raw);
            if (!string.IsNullOrEmpty(cleaned))
            {
                normalized.Add(cleaned);
            }
        }

        if (normalized.Count == 0)
        {
            return new FileCopyEnforcementResult(
                false,
                false,
                "Block() called with no usable extensions -- refusing to enable enforcement with nothing to match against.");
        }

        bool alreadySame;
        lock (_lock)
        {
            alreadySame = _blocking && _blockedExtensions.SetEquals(normalized);
            _blocking = true;
            _blockedExtensions = normalized;
        }

        ReconcileDrives();

        return alreadySame
            ? new FileCopyEnforcementResult(true, false, $"Already blocking file copy to USB for extensions: {string.Join(", ", normalized)}.")
            : new FileCopyEnforcementResult(true, true, $"Now blocking file copy to USB for extensions: {string.Join(", ", normalized)}.");
    }

    public FileCopyEnforcementResult Unblock()
    {
        bool wasBlocking;
        lock (_lock)
        {
            wasBlocking = _blocking;
            _blocking = false;
            _blockedExtensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }

        TeardownAllWatchers();

        return wasBlocking
            ? new FileCopyEnforcementResult(true, true, "File copy blocking disabled; USB watchers removed.")
            : new FileCopyEnforcementResult(true, false, "File copy blocking was already disabled.");
    }

    private void ReconcileDrives()
    {
        lock (_lock)
        {
            if (!_blocking)
            {
                // Watchers, if any, are torn down explicitly by Unblock()
                // -- nothing to reconcile while not blocking.
                return;
            }
        }

        // Enumerated outside the lock (it's a real filesystem/WMI-backed
        // call) -- re-checked against _blocking again below before acting
        // on it, in case Unblock() ran while this was in flight.
        var mounted = RemovableDriveDetector.GetMountedRoots();

        lock (_lock)
        {
            if (!_blocking)
            {
                return;
            }

            foreach (var root in _watchers.Keys.Where(r => !mounted.Contains(r)).ToList())
            {
                _watchers[root].Dispose();
                _watchers.Remove(root);
            }

            foreach (var root in mounted.Where(r => !_watchers.ContainsKey(r)))
            {
                AttachWatcherLocked(root);
            }
        }
    }

    // Caller must hold _lock.
    private void AttachWatcherLocked(string root)
    {
        try
        {
            var watcher = new FileSystemWatcher(root)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName,
            };
            watcher.Created += (_, e) => OnFileArrived(e.FullPath);
            // A file renamed *into* a blocked extension after arriving
            // (e.g. dropped as ".tmp" then renamed to ".pdf" by the
            // copying application) is caught here too, same reactive
            // spirit as Created.
            watcher.Renamed += (_, e) => OnFileArrived(e.FullPath);
            watcher.Error += (_, e) => _logger.LogWarning(
                e.GetException(),
                "[POLICY] block_file_copy watcher error on {Root} -- some file arrivals on this drive may not have been caught until it recovers.",
                root);
            watcher.EnableRaisingEvents = true;

            _watchers[root] = watcher;
            _logger.LogInformation(
                "[POLICY] block_file_copy now watching {Root} for extensions: {Extensions}.",
                root,
                string.Join(", ", _blockedExtensions));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "[POLICY] block_file_copy failed to attach a watcher to {Root} -- files copied there won't be caught until this succeeds (retried every {Seconds}s).",
                root,
                DrivePollInterval.TotalSeconds);
        }
    }

    private void OnFileArrived(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                return;
            }

            var extension = NormalizeExtension(Path.GetExtension(path));
            if (string.IsNullOrEmpty(extension))
            {
                return;
            }

            HashSet<string> blocked;
            lock (_lock)
            {
                if (!_blocking)
                {
                    return;
                }
                blocked = _blockedExtensions;
            }

            if (!blocked.Contains(extension))
            {
                return;
            }

            TryDeleteMatchingFile(path, extension);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[POLICY] block_file_copy failed handling a file-arrival event for {Path}.", path);
        }
    }

    // Reactive removal, not real-time prevention -- see IFileCopyEnforcer's
    // doc comment. By the time this runs, some or all of the file's bytes
    // may already be written; for a very fast/small copy the whole
    // operation may already be complete. The brief retry loop below is
    // aimed at the common case where the copying process still has the
    // file open (delete fails with IOException) for the fraction of a
    // second it takes to finish flushing -- not an attempt to "win" a race
    // against a copy that's already done.
    private void TryDeleteMatchingFile(string path, string extension)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                File.Delete(path);
                _logger.LogWarning(
                    "[POLICY] block_file_copy: deleted {Path} (matched blocked extension .{Extension}).",
                    path,
                    extension);
                return;
            }
            catch (FileNotFoundException)
            {
                return; // Already gone -- nothing left to do.
            }
            catch (IOException) when (attempt < 2)
            {
                Thread.Sleep(50);
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    ex,
                    "[POLICY] block_file_copy: found a blocked file but FAILED to delete {Path} -- it may still be present on the drive.",
                    path);
                return;
            }
        }

        _logger.LogError(
            "[POLICY] block_file_copy: could not delete {Path} after retries (still locked by the writer) -- it may still be present on the drive.",
            path);
    }

    private void TeardownAllWatchers()
    {
        lock (_lock)
        {
            foreach (var watcher in _watchers.Values)
            {
                watcher.Dispose();
            }
            _watchers.Clear();
        }
    }

    private static string? NormalizeExtension(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }
        return value.Trim().TrimStart('*').TrimStart('.').ToLowerInvariant();
    }

    public void Dispose()
    {
        _timer.Dispose();
        TeardownAllWatchers();
    }
}
