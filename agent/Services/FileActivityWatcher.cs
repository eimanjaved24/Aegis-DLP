using System.Runtime.Versioning;
using System.Security.Principal;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using Microsoft.Extensions.Options;
using Microsoft.Win32;

namespace EndpointDlp.Agent.Services;

// File activity monitoring -- detection/logging only, never blocks
// anything (see root README). Watches Desktop/Downloads/Documents for
// whoever is logged in at the console, that user's mapped network drives,
// and any currently-attached USB drive, via one FileSystemWatcher per
// location. Always active, not policy-gated: this is visibility, the same
// as heartbeat/inventory, not an enforcement channel like IUsbEnforcer.
//
// Two things FileSystemWatcher itself cannot do, which shapes the design
// below and is called out in the root README:
//   * It doesn't distinguish a copy from a brand-new file -- both raise
//     Created. Copies are recorded as "create".
//   * It reports a same-directory rename and a move-to-a-different-folder
//     (as long as both are under the *same* watched root) as the same
//     Renamed event. OnRenamed below compares the old/new parent directory
//     to tell them apart. A move *between* two separately-watched roots
//     (e.g. Desktop -> a USB drive) isn't a single event at all -- it shows
//     up as an unpaired "delete" on one watcher and "create" on the other.
[SupportedOSPlatform("windows")]
public class FileActivityWatcher : BackgroundService
{
    private readonly ILogger<FileActivityWatcher> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly FileEventQueue _queue;
    private readonly IOptionsMonitor<AgentOptions> _options;

    // Desktop/Downloads/Documents/network-drive watchers, rebuilt whenever
    // the active console user changes (covers "service started before
    // anyone logged in", reboot, and fast user switching) -- keyed by the
    // watched directory path.
    private readonly Dictionary<string, FileSystemWatcher> _userScopedWatchers = new();

    // USB watchers, added/removed as drives physically attach/detach --
    // keyed by drive root (e.g. "E:\").
    private readonly Dictionary<string, FileSystemWatcher> _usbWatchers = new();

    private string? _currentUser;
    private DateTime _lastFlush = DateTime.MinValue;

    public FileActivityWatcher(
        ILogger<FileActivityWatcher> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        FileEventQueue queue,
        IOptionsMonitor<AgentOptions> options)
    {
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _queue = queue;
        _options = options;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("File activity monitoring starting (detection/logging only -- no operation is ever blocked).");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                ReconcileUserScopedWatchers();
                ReconcileUsbWatchers();
                await MaybeFlushAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "File activity watcher tick failed; will retry next cycle.");
            }

            try
            {
                await Task.Delay(
                    TimeSpan.FromSeconds(Math.Max(5, _options.CurrentValue.FileActivityPollIntervalSeconds)),
                    stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        TeardownAll();
        _logger.LogInformation("File activity monitoring stopping. Any events still queued locally will resume flushing on next start.");
    }

    // Desktop/Downloads/Documents and mapped network drives are only ever
    // meaningful for whoever is actually logged in at the console -- this
    // re-resolves that on every tick (cheap: one WTS call) and only tears
    // down/rebuilds the watcher set when it actually changed, so a service
    // that starts before anyone logs in (the common case right after boot)
    // picks up monitoring as soon as someone does, instead of never
    // watching anything for that whole session.
    private void ReconcileUserScopedWatchers()
    {
        var user = LoggedInUserResolver.GetActiveConsoleUser();
        if (user == _currentUser)
        {
            return;
        }

        _logger.LogInformation(
            "Logged-in console user changed ({Old} -> {New}); rebuilding Desktop/Downloads/Documents/network-drive watchers.",
            _currentUser ?? "none",
            user ?? "none");

        foreach (var watcher in _userScopedWatchers.Values)
        {
            watcher.Dispose();
        }
        _userScopedWatchers.Clear();
        _currentUser = user;

        if (user is null)
        {
            _logger.LogInformation("No console user logged in -- Desktop/Downloads/Documents/network-drive monitoring paused until someone logs in.");
            return;
        }

        var sid = ResolveSid(user);
        if (sid is null)
        {
            _logger.LogWarning("Could not resolve a security identifier for {User} -- skipping Desktop/Downloads/Documents/network-drive monitoring for this session.", user);
            return;
        }

        var profileDir = ResolveProfileDirectory(sid);
        if (profileDir is null)
        {
            _logger.LogWarning("Could not resolve a profile directory for {User} (SID {Sid}) -- skipping Desktop/Downloads/Documents monitoring for this session.", user, sid.Value);
        }
        else
        {
            TryAddWatcher(_userScopedWatchers, Path.Combine(profileDir, "Desktop"), "desktop");
            TryAddWatcher(_userScopedWatchers, Path.Combine(profileDir, "Downloads"), "downloads");
            TryAddWatcher(_userScopedWatchers, Path.Combine(profileDir, "Documents"), "documents");
        }

        // Best-effort, captured once per user-session change -- a drive
        // mapped *after* this point isn't picked up until the console user
        // changes again (matches the milestone's scope: "don't try to
        // catch drives mapped after monitoring starts").
        foreach (var driveRoot in ResolveMappedNetworkDrives(sid))
        {
            TryAddWatcher(_userScopedWatchers, driveRoot, "network_drive");
        }
    }

    // Drive attach/detach detection itself lives in RemovableDriveDetector
    // (shared with WindowsFileCopyEnforcer, the block_file_copy milestone)
    // -- see that class for why this is polling-based rather than reacting
    // to WM_DEVICECHANGE.
    private void ReconcileUsbWatchers()
    {
        var currentDrives = RemovableDriveDetector.GetMountedRoots();

        foreach (var root in _usbWatchers.Keys.Where(r => !currentDrives.Contains(r)).ToList())
        {
            _logger.LogInformation("USB drive {Root} no longer present -- stopping file activity monitoring for it.", root);
            _usbWatchers[root].Dispose();
            _usbWatchers.Remove(root);
        }

        foreach (var root in currentDrives.Where(r => !_usbWatchers.ContainsKey(r)))
        {
            TryAddWatcher(_usbWatchers, root, "usb");
        }
    }

    private void TryAddWatcher(Dictionary<string, FileSystemWatcher> into, string path, string locationType)
    {
        if (into.ContainsKey(path))
        {
            return;
        }
        if (!Directory.Exists(path))
        {
            _logger.LogWarning("Path {Path} for {LocationType} monitoring doesn't exist or isn't accessible -- skipping.", path, locationType);
            return;
        }

        try
        {
            var watcher = new FileSystemWatcher(path)
            {
                IncludeSubdirectories = true,
                // Deliberately excludes Attributes/Security/CreationTime --
                // an ACL or read-only-flag change alone isn't useful signal
                // here and would otherwise show up as a misleading "modify".
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size,
                // Bumped from the 8KB default to reduce (not eliminate) the
                // chance of a dropped-event buffer overflow under bursty
                // activity (e.g. extracting a large archive) -- see the
                // Error handler below for what happens when it still occurs.
                InternalBufferSize = 65536,
            };
            watcher.Created += (_, e) => OnFsEvent(e, "create", locationType);
            watcher.Deleted += (_, e) => OnFsEvent(e, "delete", locationType);
            watcher.Changed += (_, e) => OnFsEvent(e, "modify", locationType);
            watcher.Renamed += (_, e) => OnRenamed(e, locationType);
            watcher.Error += (_, e) => _logger.LogWarning(
                e.GetException(),
                "FileSystemWatcher error for {Path} ({LocationType}) -- some file events for this location may have been missed (buffer overflow, or the path became unavailable, e.g. a network drive dropping out).",
                path,
                locationType);
            watcher.EnableRaisingEvents = true;

            into[path] = watcher;
            _logger.LogInformation("Watching {LocationType} at {Path}.", locationType, path);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to set up file activity watcher for {LocationType} at {Path}.", locationType, path);
        }
    }

    private void OnFsEvent(FileSystemEventArgs e, string eventType, string locationType)
    {
        try
        {
            // FileSystemWatcher doesn't distinguish a file event from a
            // directory event at the API level -- everything except Delete
            // (where the path no longer exists to check) is filtered here
            // so directory create/modify noise doesn't get logged as a
            // "file" event.
            if (eventType != "delete" && Directory.Exists(e.FullPath))
            {
                return;
            }

            var item = new FileEventItem(
                eventType,
                e.FullPath,
                Path.GetFileName(e.FullPath),
                NormalizeExtension(e.FullPath),
                locationType,
                eventType == "delete" ? null : TryGetFileSize(e.FullPath),
                DateTimeOffset.UtcNow.ToString("O"));

            _queue.Enqueue(item);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a {EventType} file event for {Path}.", eventType, e.FullPath);
        }
    }

    private void OnRenamed(RenamedEventArgs e, string locationType)
    {
        try
        {
            if (Directory.Exists(e.FullPath))
            {
                return;
            }

            var oldDir = Path.GetDirectoryName(e.OldFullPath);
            var newDir = Path.GetDirectoryName(e.FullPath);
            var eventType = string.Equals(oldDir, newDir, StringComparison.OrdinalIgnoreCase) ? "rename" : "move";

            var item = new FileEventItem(
                eventType,
                e.FullPath,
                Path.GetFileName(e.FullPath),
                NormalizeExtension(e.FullPath),
                locationType,
                TryGetFileSize(e.FullPath),
                DateTimeOffset.UtcNow.ToString("O"));

            _queue.Enqueue(item);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a rename/move file event for {Path}.", e.FullPath);
        }
    }

    private static long? TryGetFileSize(string path)
    {
        try
        {
            return new FileInfo(path).Length;
        }
        catch (Exception)
        {
            // Common and expected -- the file can vanish (or never have
            // been a stable file, e.g. a temp file) between the event
            // firing and this read. file_events.file_size_bytes is
            // nullable for exactly this reason.
            return null;
        }
    }

    private static string? NormalizeExtension(string path)
    {
        var ext = Path.GetExtension(path);
        return string.IsNullOrEmpty(ext) ? null : ext.TrimStart('.').ToLowerInvariant();
    }

    // Batches up to FileActivityBatchSize queued events and POSTs them, but
    // only once either FileActivityFlushIntervalSeconds has elapsed since
    // the last attempt or the queue has grown past that same batch-size
    // threshold -- see AgentOptions. A failed POST leaves the queue
    // untouched (PeekBatch doesn't remove anything) so the next tick
    // retries the same events; nothing is dropped, matching the offline-
    // buffering principle used by heartbeat backoff and cached-policy
    // enforcement elsewhere in this agent.
    private async Task MaybeFlushAsync(CancellationToken ct)
    {
        var queued = _queue.Count();
        if (queued == 0)
        {
            return;
        }

        var opts = _options.CurrentValue;
        var flushInterval = TimeSpan.FromSeconds(Math.Max(5, opts.FileActivityFlushIntervalSeconds));
        var batchSize = Math.Max(1, opts.FileActivityBatchSize);
        var thresholdHit = queued >= batchSize;
        var intervalElapsed = DateTime.UtcNow - _lastFlush >= flushInterval;

        if (!thresholdHit && !intervalElapsed)
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("Not registered with the manager yet -- {Count} file activity event(s) remain queued locally.", queued);
            return;
        }

        var batch = _queue.PeekBatch(batchSize);
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            var response = await _api.UploadFileEventsAsync(identity.ApiToken, new FileEventBatchRequest(batch), ct);
            _queue.RemoveFlushed(batch.Count);
            _lastFlush = DateTime.UtcNow;
            _logger.LogInformation(
                "Flushed {Sent} file activity event(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
                batch.Count,
                response.Inserted,
                _queue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _lastFlush = DateTime.UtcNow;
            _logger.LogWarning(
                ex,
                "Failed to flush queued file activity events to the manager -- still buffered locally ({Remaining} events), will retry next cycle.",
                _queue.Count());
        }
    }

    private void TeardownAll()
    {
        foreach (var watcher in _userScopedWatchers.Values)
        {
            watcher.Dispose();
        }
        _userScopedWatchers.Clear();

        foreach (var watcher in _usbWatchers.Values)
        {
            watcher.Dispose();
        }
        _usbWatchers.Clear();
    }

    private SecurityIdentifier? ResolveSid(string user)
    {
        try
        {
            var account = new NTAccount(user);
            return (SecurityIdentifier)account.Translate(typeof(SecurityIdentifier));
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to translate {User} to a security identifier.", user);
            return null;
        }
    }

    private string? ResolveProfileDirectory(SecurityIdentifier sid)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid.Value}");
            return key?.GetValue("ProfileImagePath") as string;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to read the profile directory for SID {Sid} from the registry.", sid.Value);
            return null;
        }
    }

    // Reads HKEY_USERS\<SID>\Network rather than DriveInfo.GetDrives(): the
    // agent runs as LocalSystem, which has its own session (0) and cannot
    // see drives the interactive user mapped via "net use"/"Map network
    // drive" in *their* logon session -- those mappings only ever show up
    // in DriveInfo for a process running inside that same session. The
    // registry mapping every drive letter a user has ever connected
    // records to is populated regardless of which session is asking,
    // provided that user's hive is currently loaded (true for anyone
    // actively logged in). If the hive isn't loaded, this returns nothing
    // rather than throwing -- treated as "no mapped drives to watch this
    // session", not an error.
    private List<string> ResolveMappedNetworkDrives(SecurityIdentifier sid)
    {
        var roots = new List<string>();
        try
        {
            using var networkKey = Registry.Users.OpenSubKey($@"{sid.Value}\Network");
            if (networkKey is null)
            {
                _logger.LogInformation(
                    "No mapped-network-drive registry data found for SID {Sid} -- skipping network-drive monitoring for this session.",
                    sid.Value);
                return roots;
            }

            foreach (var driveLetter in networkKey.GetSubKeyNames())
            {
                using var driveKey = networkKey.OpenSubKey(driveLetter);
                var remotePath = driveKey?.GetValue("RemotePath") as string;
                if (!string.IsNullOrEmpty(remotePath))
                {
                    roots.Add($"{driveLetter}:\\");
                    _logger.LogInformation("Found mapped network drive {DriveLetter}: -> {RemotePath} for the current console user.", driveLetter, remotePath);
                }
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to enumerate mapped network drives for SID {Sid}.", sid.Value);
        }

        return roots;
    }
}
