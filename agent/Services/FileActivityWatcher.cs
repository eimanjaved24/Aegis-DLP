using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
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
// PII / SENSITIVE-DATA DISCOVERY (added this round): unlike file-activity
// visibility above, discovery content scanning IS strictly policy-gated --
// see TryScanForPii. A create/modify event is always recorded as a plain
// file event regardless of policy (unchanged behavior); whether its
// CONTENT ever gets read at all is a separate, later decision gated on an
// active, enabled pii_discovery policy. No policy enabling discovery for
// this device/group -> the file is never opened for scanning, full stop --
// this is checked before any file I/O beyond the size/extension checks
// FileSystemWatcher's event already gave us for free. Triggered off
// create/modify events, and off rename/move specifically when it moves a
// file INTO the scanned extension set from outside it (see OnRenamed) --
// not off every rename/move, to avoid re-scanning content already
// evaluated at its original create/modify event.
//
// Two things FileSystemWatcher itself cannot do, which shapes the design
// below and is called out in the root README:
//   * It doesn't distinguish a copy from a brand-new file -- both raise
//     Created. Copies are recorded as "create".
//   * Only a rename WITHIN one folder reliably arrives as a single Renamed
//     event (recorded as "rename", with old_path). Verified on Windows 10:
//     moving a file to a different folder -- even a sibling folder under
//     the same watched root -- arrives as Deleted + Created, and a move
//     *between* two separately-watched roots (e.g. Desktop -> a USB drive)
//     or in/out of an unwatched location is the same unpaired delete/create
//     (or just one half of it). Those are recorded exactly as reported,
//     with old_path null -- never correlated by guesswork. OnRenamed still
//     classifies a Renamed event whose old/new parent folders differ as
//     "move", for whenever Windows does report one that way.
//
// User attribution (user_name on every event): for Desktop/Downloads/
// Documents/network-drive watchers, the console user whose profile or
// drive mapping the watcher was built for (captured when it was built, so
// a late event from a torn-down watcher is never attributed to the next
// user). For USB watchers, which aren't per-user, the console user at the
// moment the event is handled. Either way this is the logged-in console
// user, not a per-operation owner: FileSystemWatcher doesn't report which
// account or process performed a change, so activity by a service, a
// scheduled task, or a remote session is still attributed to the console
// user (or null if nobody is logged in).
// Where the watched folders and their notifications come from on another
// platform (Linux: logind users + inotify). Not registered on Windows, where
// this class keeps using FileSystemWatcher and the registry as below.
public sealed record FileWatchRoot(string Path, string LocationType, string? UserName);

public interface IFileWatchHandle : IDisposable
{
    bool Healthy { get; } // false: the watch is gone; it is set up again on the next tick
}

public interface IFileActivityPlatform
{
    IReadOnlyList<FileWatchRoot> CurrentRoots();
    // onEvent: create | modify | delete. Null when the root cannot be watched.
    IFileWatchHandle? Watch(FileWatchRoot root, Action<FileSystemEventArgs, string> onEvent, Action<RenamedEventArgs> onRenamed);
}

[SupportedOSPlatform("windows")]
public class FileActivityWatcher : BackgroundService
{
    private readonly ILogger<FileActivityWatcher> _logger;
    private readonly ManagerApiClient _api;
    private readonly ConfigStore _configStore;
    private readonly FileEventQueue _queue;
    private readonly PolicyStore _policyStore;
    private readonly PiiScanEventQueue _piiScanQueue;
    private readonly FileClassificationQueue? _classificationQueue;
    private DateTime _lastClassificationFlush = DateTime.MinValue;
    private readonly IOptionsMonitor<AgentOptions> _options;

    // Desktop/Downloads/Documents/network-drive watchers, rebuilt whenever
    // the active console user changes (covers "service started before
    // anyone logged in", reboot, and fast user switching) -- keyed by the
    // watched directory path.
    private readonly Dictionary<string, FileSystemWatcher> _userScopedWatchers = new();

    // USB watchers, added/removed as drives physically attach/detach --
    // keyed by drive root (e.g. "E:\").
    private readonly Dictionary<string, FileSystemWatcher> _usbWatchers = new();

    // volatile: written by the ExecuteAsync tick, read from USB watcher
    // callbacks on thread-pool threads.
    private volatile string? _currentUser;
    private DateTime _lastFlush = DateTime.MinValue;
    private DateTime _lastPiiScanFlush = DateTime.MinValue;

    // Compiled discovery config, cached against the resolved_hash it was
    // built from -- avoids recompiling custom regex rules on every single
    // scanned file. Rebuilt only when PolicyStore's cached policy actually
    // changes. Deliberately NOT the reason a stale/no-policy state is
    // considered "enabled" -- the null check in TryScanForPii always
    // consults PolicyStore.Load() fresh for the enabled/present check
    // itself; this cache only avoids re-compiling regexes, it is never
    // the source of truth for whether scanning is allowed.
    private PiiDetectorConfigCache? _detectorConfigCache;

    // De-dupe cache for the PII scan hook -- FOUND DURING LIVE
    // VERIFICATION (VM testing), not anticipated in the original design:
    // FileSystemWatcher routinely raises MULTIPLE Changed notifications
    // for a single logical write, because this watcher subscribes to
    // both NotifyFilters.LastWrite and NotifyFilters.Size (see
    // TryAddWatcher) and Windows/NTFS can flush those as separate
    // underlying events even for one save. Without this cache, a single
    // file save was observed producing 2x (Notepad save) to ~dozens of
    // duplicate scans (a large multi-write PowerShell script), each one
    // faithfully reported as a separate incident/alert -- correct data,
    // wrongly multiplied. Keyed by file path; the value is a hash of the
    // exact content last scanned for that path and when. A scan is
    // skipped only when BOTH the path and the content hash match a very
    // recent prior scan -- genuinely different content (even scanned
    // moments later) is never suppressed, only literal re-notifications
    // of content that hasn't changed.
    private readonly object _piiDedupeLock = new();
    private readonly Dictionary<string, (string ContentHash, DateTime ScannedAt)> _recentPiiScans = new();
    private static readonly TimeSpan PiiScanDedupeWindow = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan PiiDedupeCacheEntryLifetime = TimeSpan.FromMinutes(5);

    // FOUND DURING LIVE RE-TESTING (post-fix), the content-hash dedupe
    // above catches literal re-notifications of UNCHANGED content, but
    // deliberately does not (and by its own design, cannot) suppress a
    // burst of Changed events for one logical save where the file's
    // content is still genuinely growing between reads -- e.g. an editor
    // or script that writes in more than one OS-level flush (header then
    // body, Set-Content then Add-Content, etc.). Each read in that burst
    // sees different bytes, so each gets a different, correctly-computed
    // hash, and the same PII value present at every stage gets reported
    // once per stage instead of once for the settled file. Observed live:
    // two near-simultaneous (<0.4s apart) but content-DIFFERENT reads of
    // the same seeded test file, each producing its own (correct, but
    // duplicated) detection.
    //
    // Fix: debounce the scan itself, not just the reporting of it. A
    // Changed/Created/qualifying-Renamed event no longer calls
    // TryScanForPii directly -- it (re)starts a short per-path timer via
    // SchedulePiiScan. Only once PiiScanDebounceWindow elapses with no
    // further qualifying event for that same path does the scan actually
    // run, against whatever the file's settled content is by then. This
    // collapses BOTH failure modes into one scan: duplicate OS
    // notifications for identical content (previously handled by the
    // hash cache alone) and a multi-write burst of genuinely different
    // content for one save (which the hash cache cannot and should not
    // try to catch). The hash-based dedupe above is kept as-is as a
    // second, independent safety net -- e.g. for two distinct call sites
    // (OnFsEvent and OnRenamed's extension-transition case) that could in
    // rare timing cases both schedule a scan for the same path.
    private readonly object _piiDebounceLock = new();
    private readonly Dictionary<string, Timer> _pendingPiiScanTimers = new();
    private static readonly TimeSpan PiiScanDebounceWindow = TimeSpan.FromMilliseconds(750);

    // Test synchronization only (see FileActivityWatcherPiiGatingTests):
    // invoked with the path once a debounced scan attempt has finished,
    // whichever way TryScanForPii exited. Per instance, and nothing sets it
    // in production, so there it is always null and does nothing.
    internal Action<string>? ScheduledPiiScanCompleted { get; set; }

    // "modify" file-event debounce -- the same FileSystemWatcher behavior
    // described above for the PII scan (several Changed notifications for
    // one logical save) also multiplied the plain file-activity record: each
    // notification was queued as its own "modify" event. Now a Changed
    // notification (re)starts a per-path timer instead, and only the burst's
    // last notification is queued, once ModifyDebounceWindow passes with no
    // further Changed for that path -- or ModifyDebounceMaxWait after the
    // burst began, so a file written continuously (e.g. a log) still yields
    // a modify at least that often rather than none at all. Keyed by
    // e.FullPath, same as the PII debounce; create/delete/rename are never
    // debounced.
    //
    // Metadata (size, time, user) is still captured at each notification,
    // exactly as before, not re-read when the timer fires -- so a file
    // deleted or renamed mid-burst is reported as it was when it last
    // changed, never with a fabricated state. Any other event for the same
    // path (create, delete, or a rename from/to it) first emits that path's
    // pending modify, so per-path order stays e.g. modify -> delete. On
    // shutdown pending modifies are queued, not dropped (see
    // StopModifyDebounce).
    //
    // The same entry also holds a DEFERRED CREATE: a create whose file_hash
    // attempt failed while the file still exists -- almost always because
    // it's still being written (a copy engine holds the destination until
    // the copy finishes; verified on Windows: even 64KB copies usually lose
    // that race). Rather than record null, the create waits for its burst
    // to settle, is hashed once more then, and is queued ahead of the
    // burst's modify, both sharing that one hash. At most one extra attempt,
    // bounded by the same window/max-wait -- no retry loop. This is what
    // gives copies a real hash for copy detection (migration 0027).
    private sealed class PendingModify
    {
        public required string Path { get; init; }
        public required DateTime FirstSeenUtc { get; init; }
        public FileEventItem? DeferredCreate { get; init; }
        public FileEventItem? Latest { get; set; }
        public Timer? Timer { get; set; }
    }

    private readonly object _modifyDebounceLock = new();
    private readonly Dictionary<string, PendingModify> _pendingModifies = new();
    private bool _modifyDebounceStopped;

    // Same window as the PII scan debounce, so one save settles into one
    // modify event and one scan at about the same time.
    internal static readonly TimeSpan DefaultModifyDebounceWindow = TimeSpan.FromMilliseconds(750);
    internal static readonly TimeSpan DefaultModifyDebounceMaxWait = TimeSpan.FromSeconds(10);

    // Per instance so tests can widen/narrow them; production always uses
    // the defaults above.
    internal TimeSpan ModifyDebounceWindow { get; set; } = DefaultModifyDebounceWindow;
    internal TimeSpan ModifyDebounceMaxWait { get; set; } = DefaultModifyDebounceMaxWait;

    // Test synchronization only: invoked after each event queued from a
    // settled burst (a modify, or a deferred create). Nothing sets it in
    // production.
    internal Action<FileEventItem>? DebouncedEventEmitted { get; set; }

    // How file_hash is computed; tests swap it to count calls. Always
    // HashFileForEvent in production.
    internal Func<string, string?> FileHasher { get; set; }

    internal int PendingModifyCount
    {
        get
        {
            lock (_modifyDebounceLock)
            {
                return _pendingModifies.Count;
            }
        }
    }

    public FileActivityWatcher(
        ILogger<FileActivityWatcher> logger,
        ManagerApiClient api,
        ConfigStore configStore,
        FileEventQueue queue,
        PolicyStore policyStore,
        PiiScanEventQueue piiScanQueue,
        IOptionsMonitor<AgentOptions> options,
        // Optional so test harnesses that don't exercise classification can
        // omit it; the service always registers one (Program.cs). Null = no
        // classification summaries are recorded.
        FileClassificationQueue? classificationQueue = null,
        IFileActivityPlatform? platform = null)
    {
        _platform = platform;
        _logger = logger;
        _api = api;
        _configStore = configStore;
        _queue = queue;
        _policyStore = policyStore;
        _piiScanQueue = piiScanQueue;
        _classificationQueue = classificationQueue;
        _options = options;
        FileHasher = HashFileForEvent;
        OnDemandScanner = new OnDemandFileScanner(
            _logger,
            () => _watchedRoots,
            ActiveDiscoveryLocationTypes,
            (path, locationType) => ScanFileForPii(path, locationType, ScanTriggers.OnDemand),
            () => _options.CurrentValue);
    }

    // Admin-requested scan of the watched locations (force_scan, see
    // RemoteCommandWorker) through the same gated ScanFileForPii pipeline.
    internal OnDemandFileScanner OnDemandScanner { get; }

    // Watched roots as of the last reconcile tick, for OnDemandFileScanner
    // (another thread): the watcher dictionaries themselves are only ever
    // touched on this service's loop thread, so they're published as an
    // immutable snapshot instead of shared.
    private volatile IReadOnlyList<WatchedRoot> _watchedRoots = Array.Empty<WatchedRoot>();
    private readonly Dictionary<string, string> _rootLocationTypes = new(StringComparer.OrdinalIgnoreCase);

    private void PublishWatchedRoots() =>
        _watchedRoots = _userScopedWatchers.Keys
            .Concat(_usbWatchers.Keys)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(_rootLocationTypes.ContainsKey)
            .Select(root => new WatchedRoot(root, _rootLocationTypes[root]))
            .ToList();

    private IReadOnlyCollection<string>? ActiveDiscoveryLocationTypes() =>
        _policyStore.Load()?.Policies.FirstOrDefault(p => p.Type == "pii_discovery" && p.Enabled)?.DiscoveryConfig?.LocationTypes;

    // SHA-256 of the file's bytes for file_events.file_hash, or null if it
    // can't be hashed (see FileContentHasher) -- the event is still recorded.
    private string? HashFileForEvent(string path)
    {
        var result = FileContentHasher.TryHashFile(path, _options.CurrentValue.FileHashMaxFileSizeBytes);
        if (result.Sha256Hex is null)
        {
            _logger.LogDebug("[FILE-HASH] No hash recorded for {Path}: {Reason}.", path, result.SkipReason);
        }
        t_lastHashSkipCode = result.SkipCode;
        return result.Sha256Hex;
    }

    // Hand-off from HashFileForEvent to SafeFileHash on the same thread, so
    // the skip reason travels without changing FileHasher's signature (tests
    // substitute it).
    [ThreadStatic] private static string? t_lastHashSkipCode;

    // Never throws, whatever FileHasher is: a hashing failure must never
    // cost the activity event itself. SkipReason (a HashSkipCodes value) is
    // set exactly when Hash is null: the hasher's own reason, or "error"
    // when it gave none (it threw, or a substituted hasher returned null).
    private (string? Hash, string? SkipReason) SafeFileHash(string path)
    {
        t_lastHashSkipCode = null;
        try
        {
            var hash = FileHasher(path);
            return hash is null ? (null, t_lastHashSkipCode ?? HashSkipCodes.Error) : (hash, null);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "[FILE-HASH] Hashing threw for {Path}; recording the event without a hash.", path);
            return (null, HashSkipCodes.Error);
        }
    }

    // The file's own creation time for create events (move evidence, see
    // FileEventItem.FileCreatedAt); null if it can't be read.
    private static string? TryGetCreatedAt(string path)
    {
        try
        {
            var created = File.GetCreationTimeUtc(path);
            // A missing file reads as 1601-01-01 rather than throwing.
            return created.Year <= 1601 ? null : new DateTimeOffset(created, TimeSpan.Zero).ToString("O");
        }
        catch (Exception)
        {
            return null;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("File activity monitoring starting (detection/logging only -- no operation is ever blocked).");

        lock (_modifyDebounceLock)
        {
            _modifyDebounceStopped = false;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (_platform is not null)
                {
                    ReconcilePlatformWatchers(_platform);
                }
                else
                {
                    ReconcileUserScopedWatchers();
                    ReconcileUsbWatchers();
                    PublishWatchedRoots();
                }
                CleanupPiiDedupeCache();
                await MaybeFlushAsync(stoppingToken);
                await MaybeFlushPiiScanAsync(stoppingToken);
                await MaybeFlushClassificationsAsync(stoppingToken);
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

    private readonly IFileActivityPlatform? _platform;
    private readonly Dictionary<FileWatchRoot, IFileWatchHandle> _platformWatchers = new();

    internal void ReconcilePlatformWatchers(IFileActivityPlatform platform)
    {
        var wanted = platform.CurrentRoots();
        foreach (var (root, handle) in _platformWatchers.ToList())
        {
            if (handle.Healthy && wanted.Contains(root)) continue;
            _logger.LogInformation("Stopping file activity monitoring of {LocationType} at {Path}.", root.LocationType, root.Path);
            handle.Dispose();
            _platformWatchers.Remove(root);
        }
        foreach (var root in wanted.Where(r => !_platformWatchers.ContainsKey(r)))
        {
            var handle = platform.Watch(root,
                (e, type) => OnFsEvent(e, type, root.LocationType, root.UserName),
                e => OnRenamed(e, root.LocationType, root.UserName));
            if (handle is null) continue; // the platform logged why; retried next tick
            _platformWatchers[root] = handle;
            _logger.LogInformation("Watching {LocationType} at {Path}.", root.LocationType, root.Path);
        }
        _watchedRoots = _platformWatchers.Keys.Select(r => new WatchedRoot(r.Path, r.LocationType)).Distinct().ToList();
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
            TryAddWatcher(_userScopedWatchers, ResolveKnownFolder(sid, profileDir, "Desktop", "Desktop"), "desktop", () => user);
            TryAddWatcher(_userScopedWatchers, ResolveKnownFolder(sid, profileDir, "{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"), "downloads", () => user);
            TryAddWatcher(_userScopedWatchers, ResolveKnownFolder(sid, profileDir, "Personal", "Documents"), "documents", () => user);
        }

        // Best-effort, captured once per user-session change -- a drive
        // mapped *after* this point isn't picked up until the console user
        // changes again (matches the milestone's scope: "don't try to
        // catch drives mapped after monitoring starts").
        foreach (var driveRoot in ResolveMappedNetworkDrives(sid))
        {
            TryAddWatcher(_userScopedWatchers, driveRoot, "network_drive", () => user);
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
            TryAddWatcher(_usbWatchers, root, "usb", () => _currentUser);
        }
    }

    // userNameForEvent: who each of this watcher's events is attributed
    // to -- see the header comment's "User attribution" section.
    // internal (not private) so tests can attach a real FileSystemWatcher
    // to a temp folder -- see InternalsVisibleTo.cs.
    internal void TryAddWatcher(Dictionary<string, FileSystemWatcher> into, string path, string locationType, Func<string?> userNameForEvent)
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
            watcher.Created += (_, e) => OnFsEvent(e, "create", locationType, userNameForEvent());
            watcher.Deleted += (_, e) => OnFsEvent(e, "delete", locationType, userNameForEvent());
            watcher.Changed += (_, e) => OnFsEvent(e, "modify", locationType, userNameForEvent());
            watcher.Renamed += (_, e) => OnRenamed(e, locationType, userNameForEvent());
            watcher.Error += (_, e) => _logger.LogWarning(
                e.GetException(),
                "FileSystemWatcher error for {Path} ({LocationType}) -- some file events for this location may have been missed (buffer overflow, or the path became unavailable, e.g. a network drive dropping out).",
                path,
                locationType);
            watcher.EnableRaisingEvents = true;

            into[path] = watcher;
            _rootLocationTypes[path] = locationType;
            _logger.LogInformation("Watching {LocationType} at {Path}.", locationType, path);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to set up file activity watcher for {LocationType} at {Path}.", locationType, path);
        }
    }

    // Cheap, non-cryptographic-purpose hash -- this only ever needs to
    // answer "is this the exact same content I just scanned", not
    // withstand adversarial collision, so SHA256 (already available,
    // no extra package) is simply the most convenient correct tool, not
    // a security choice. Fingerprints the DECODED TEXT the PII scan read,
    // for its dedupe cache only -- it is not the file's hash and is never
    // sent anywhere; file_events.file_hash comes from FileContentHasher.
    private static string ComputePiiScanFingerprint(string text)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(text));
        return Convert.ToHexString(bytes);
    }

    // Bounds _recentPiiScans' memory growth for a long-running agent that
    // touches many distinct files over time -- entries are only ever
    // useful within PiiScanDedupeWindow (5s) of being written, so
    // anything older than a much more generous 5-minute retention is
    // pure dead weight. Called once per ExecuteAsync tick, same cadence
    // as the watcher-reconciliation calls it sits alongside.
    private void CleanupPiiDedupeCache()
    {
        var cutoff = DateTime.UtcNow - PiiDedupeCacheEntryLifetime;
        lock (_piiDedupeLock)
        {
            var stale = _recentPiiScans.Where(kv => kv.Value.ScannedAt < cutoff).Select(kv => kv.Key).ToList();
            foreach (var key in stale)
            {
                _recentPiiScans.Remove(key);
            }
        }
    }

    // internal (not private): lets EndpointDlp.Agent.Tests construct a
    // fake FileSystemEventArgs/RenamedEventArgs and call these directly to
    // exercise the policy-gating logic below without a real
    // FileSystemWatcher -- see InternalsVisibleTo.cs.
    internal void OnFsEvent(FileSystemEventArgs e, string eventType, string locationType, string? userName)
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
                DateTimeOffset.UtcNow.ToString("O"),
                OldPath: null, // create/modify/delete carry no previous path
                UserName: userName);

            if (eventType == "modify")
            {
                // Hashed once, when the debounced event is emitted
                // (EmitPending) -- not on every raw notification.
                DebounceModify(item);
            }
            else if (eventType == "create")
            {
                FlushPendingModify(e.FullPath);
                var created = item with { FileCreatedAt = TryGetCreatedAt(e.FullPath) };
                var (hash, skipReason) = SafeFileHash(e.FullPath);
                if (hash is null && IsWorthRetryingAtSettle(created) && TryDeferCreate(created))
                {
                    // Queued once its burst settles -- see PendingModify.
                }
                else
                {
                    _queue.Enqueue(created with
                    {
                        FileHash = hash,
                        HashSkipReason = skipReason,
                        DetectedFileType = FileTypeDetector.Detect(e.FullPath),
                    });
                }
            }
            else
            {
                FlushPendingModify(e.FullPath);
                _queue.Enqueue(item); // a deleted file has nothing left to hash: always null
            }

            // PII discovery: only ever considered for create/modify --
            // deletes have nothing left to read, and rename/move is a
            // stated gap (see OnRenamed's doc comment). This call is
            // where policy-gating actually begins; nothing above this line
            // read the file's content, only its name/size/existence, same
            // as ordinary file-activity visibility. Scheduled via
            // SchedulePiiScan (debounced), not scanned inline -- see that
            // method's doc comment.
            if (eventType is "create" or "modify")
            {
                SchedulePiiScan(e.FullPath, locationType);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a {EventType} file event for {Path}.", eventType, e.FullPath);
        }
    }

    internal void OnRenamed(RenamedEventArgs e, string locationType, string? userName)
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
            var (renamedHash, renamedSkip) = SafeFileHash(e.FullPath);

            var item = new FileEventItem(
                eventType,
                e.FullPath,
                Path.GetFileName(e.FullPath),
                NormalizeExtension(e.FullPath),
                locationType,
                TryGetFileSize(e.FullPath),
                DateTimeOffset.UtcNow.ToString("O"),
                OldPath: e.OldFullPath,
                UserName: userName,
                FileHash: renamedHash,
                DetectedFileType: FileTypeDetector.Detect(e.FullPath),
                HashSkipReason: renamedSkip);

            FlushPendingModify(e.OldFullPath);
            FlushPendingModify(e.FullPath);
            _queue.Enqueue(item);

            // PII discovery on rename/move: NOT a blanket re-scan of every
            // renamed file (that would re-read content that was almost
            // always already scanned at create/modify time, reintroducing
            // the same kind of duplicate-reporting noise the dedupe cache
            // above exists to prevent). Instead, this targets exactly the
            // gap a create/modify-only hook leaves open: a file renamed
            // INTO the scanned extension set from something that wasn't in
            // it (e.g. "notes.tmp" -> "notes.csv", or an extensionless
            // "data" -> "data.csv") never fires another Created/Changed
            // event, so without this it would simply never be scanned at
            // all. Reuses TryScanForPii as-is -- same policy/location/
            // size/dedupe gating applies identically, this just adds a
            // second call site into the same gated pipeline.
            //
            // Still NOT scanned, deliberately: a rename/move where the
            // extension was already in the scanned set both before and
            // after (e.g. "report.txt" -> "report_final.txt") -- that
            // content was already evaluated at its prior create/modify
            // event, and re-scanning on every subsequent rename would be
            // pure noise for no new information.
            var oldExtension = NormalizeExtension(e.OldFullPath);
            var newExtension = NormalizeExtension(e.FullPath);
            var opts = _options.CurrentValue;
            var newExtensionIsScanned = newExtension is not null
                && opts.PiiScanAllowedExtensions.Contains(newExtension, StringComparer.OrdinalIgnoreCase);
            var oldExtensionWasScanned = oldExtension is not null
                && opts.PiiScanAllowedExtensions.Contains(oldExtension, StringComparer.OrdinalIgnoreCase);

            if (newExtensionIsScanned && !oldExtensionWasScanned)
            {
                SchedulePiiScan(e.FullPath, locationType);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a rename/move file event for {Path}.", e.FullPath);
        }
    }

    // --- "modify" event debounce (see the field comment above) ------------

    private void DebounceModify(FileEventItem item)
    {
        var now = DateTime.UtcNow;
        lock (_modifyDebounceLock)
        {
            if (!_modifyDebounceStopped)
            {
                if (_pendingModifies.TryGetValue(item.FilePath, out var pending))
                {
                    pending.Latest = item;
                    pending.Timer!.Change(ModifyDueTime(pending.FirstSeenUtc, now), Timeout.InfiniteTimeSpan);
                    return;
                }

                var created = new PendingModify { Path = item.FilePath, FirstSeenUtc = now, Latest = item };
                // Armed only once it's in the dictionary, so the callback
                // always finds its own entry.
                created.Timer = new Timer(OnModifyDebounceElapsed, created, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
                _pendingModifies[item.FilePath] = created;
                created.Timer.Change(ModifyDueTime(now, now), Timeout.InfiniteTimeSpan);
                return;
            }
        }

        // Stopped (service shutting down): nothing may be left pending, so
        // a late notification is queued directly.
        var (lateHash, lateSkip) = SafeFileHash(item.FilePath);
        EmitSettled(item with { FileHash = lateHash, HashSkipReason = lateSkip, DetectedFileType = FileTypeDetector.Detect(item.FilePath) });
    }

    // A failed create-time hash is worth one more attempt only if the file
    // is still there and hashing could succeed at all (enabled, not already
    // over the limit) -- i.e. it was most likely just still being written.
    private bool IsWorthRetryingAtSettle(FileEventItem create)
    {
        var limit = _options.CurrentValue.FileHashMaxFileSizeBytes;
        return limit > 0 && (create.FileSizeBytes ?? 0) <= limit && File.Exists(create.FilePath);
    }

    // Holds a create until its burst settles. False once stopped (the caller
    // then queues it straight away, with the null hash it has).
    private bool TryDeferCreate(FileEventItem create)
    {
        var now = DateTime.UtcNow;
        lock (_modifyDebounceLock)
        {
            if (_modifyDebounceStopped)
            {
                return false;
            }

            // Any earlier entry for this path was flushed just before.
            var entry = new PendingModify { Path = create.FilePath, FirstSeenUtc = now, DeferredCreate = create };
            entry.Timer = new Timer(OnModifyDebounceElapsed, entry, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
            _pendingModifies[create.FilePath] = entry;
            entry.Timer.Change(ModifyDueTime(now, now), Timeout.InfiniteTimeSpan);
            return true;
        }
    }

    private TimeSpan ModifyDueTime(DateTime firstSeenUtc, DateTime now)
    {
        var untilMaxWait = firstSeenUtc + ModifyDebounceMaxWait - now;
        var due = untilMaxWait < ModifyDebounceWindow ? untilMaxWait : ModifyDebounceWindow;
        return due < TimeSpan.Zero ? TimeSpan.Zero : due;
    }

    // Timer callback (ThreadPool thread). Emits only if its own entry is
    // still the pending one -- a flush may already have emitted it, and a
    // newer burst for the same path may have taken the slot since.
    private void OnModifyDebounceElapsed(object? state)
    {
        var pending = (PendingModify)state!;
        lock (_modifyDebounceLock)
        {
            if (!_pendingModifies.TryGetValue(pending.Path, out var current) || !ReferenceEquals(current, pending))
            {
                return;
            }
            _pendingModifies.Remove(pending.Path);
            pending.Timer!.Dispose();
        }

        EmitPending(pending);
    }

    // Emits a path's pending modify now, ahead of another event for the
    // same path, so the queue keeps that path's events in order.
    private void FlushPendingModify(string path)
    {
        PendingModify? pending;
        lock (_modifyDebounceLock)
        {
            if (!_pendingModifies.Remove(path, out pending))
            {
                return;
            }
            pending.Timer!.Dispose();
        }

        EmitPending(pending);
    }

    // Service stop / dispose: disposes every pending timer and queues what
    // they were holding (already-captured metadata, no file access), so a
    // save shortly before shutdown is still recorded. Idempotent.
    private void StopModifyDebounce()
    {
        List<PendingModify> pending;
        lock (_modifyDebounceLock)
        {
            _modifyDebounceStopped = true;
            pending = _pendingModifies.Values.ToList();
            foreach (var p in pending)
            {
                p.Timer!.Dispose();
            }
            _pendingModifies.Clear();
        }

        foreach (var p in pending)
        {
            EmitPending(p);
        }
    }

    // Queues a settled entry: the deferred create (if any), then the modify
    // (if any). ONE hash of the file as it is now (null if it's gone, e.g. a
    // delete flushed this out), however many notifications the burst had,
    // shared by both. A deferred create's size is re-read alongside it, so
    // size and hash describe the same moment.
    private void EmitPending(PendingModify pending)
    {
        var (hash, skipReason) = SafeFileHash(pending.Path);
        var type = FileTypeDetector.Detect(pending.Path);
        if (pending.DeferredCreate is { } create)
        {
            EmitSettled(create with
            {
                FileHash = hash,
                HashSkipReason = skipReason,
                DetectedFileType = type,
                FileSizeBytes = TryGetFileSize(pending.Path) ?? create.FileSizeBytes,
                FileCreatedAt = create.FileCreatedAt ?? TryGetCreatedAt(pending.Path),
            });
        }
        if (pending.Latest is { } modify)
        {
            EmitSettled(modify with { FileHash = hash, HashSkipReason = skipReason, DetectedFileType = type });
        }
    }

    // Never throws: this also runs on a Timer callback, where an escaping
    // exception would take down the process.
    private void EmitSettled(FileEventItem item)
    {
        try
        {
            _queue.Enqueue(item);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to record a {EventType} file event for {Path}.", item.EventType, item.FilePath);
            return;
        }

        try
        {
            DebouncedEventEmitted?.Invoke(item);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "Debounced-event callback threw for {Path}.", item.FilePath);
        }
    }

    public override void Dispose()
    {
        StopModifyDebounce();
        base.Dispose();
    }

    // --- PII / sensitive-data discovery scan hook -----------------------
    //
    // Every check in this method that can run WITHOUT opening the file is
    // deliberately ordered before the one line that does (File.ReadAllText
    // near the bottom). Policy-off, wrong location type, wrong extension,
    // and over-size-cap are all resolved from PolicyStore's cached policy
    // and the filesystem's own metadata (FileInfo.Length) -- none of that
    // is "the file's content". This ordering is what "confirm at the
    // source, not just that reporting is suppressed" (this round's
    // verification standard) actually means in code: the read call itself
    // must not execute, not merely have its output discarded afterward.
    // Debounces a pending PII scan for a given path: if a timer is already
    // running for this path (an earlier qualifying event in the current
    // burst), it's simply reset rather than letting a second one fire --
    // one scan per settled burst, not one per notification. Uses
    // System.Threading.Timer (not the outer BackgroundService poll loop,
    // which ticks every FileActivityPollIntervalSeconds -- far too coarse
    // for a sub-second debounce) so the actual scan runs on its own
    // schedule, independent of that loop. locationType is captured by the
    // closure and doesn't need to be re-resolved when the timer fires,
    // since it's a property of the watcher/root, not of the individual
    // event.
    private void SchedulePiiScan(string path, string locationType)
    {
        lock (_piiDebounceLock)
        {
            if (_pendingPiiScanTimers.TryGetValue(path, out var existing))
            {
                existing.Change(PiiScanDebounceWindow, Timeout.InfiniteTimeSpan);
                return;
            }

            var timer = new Timer(_ => RunScheduledPiiScan(path, locationType), null, PiiScanDebounceWindow, Timeout.InfiniteTimeSpan);
            _pendingPiiScanTimers[path] = timer;
        }
    }

    // Timer callback -- runs on a ThreadPool thread once PiiScanDebounceWindow
    // has elapsed with no further qualifying event for this path. Removes
    // and disposes its own timer entry before scanning (not after): if
    // TryScanForPii throws or takes a while, a fresh event for the same
    // path arriving in that window should be free to schedule its own new
    // timer rather than silently reusing/blocking on this one.
    private void RunScheduledPiiScan(string path, string locationType)
    {
        lock (_piiDebounceLock)
        {
            if (_pendingPiiScanTimers.TryGetValue(path, out var timer))
            {
                timer.Dispose();
                _pendingPiiScanTimers.Remove(path);
            }
        }

        try
        {
            TryScanForPii(path, locationType);
        }
        finally
        {
            // Outside _piiDebounceLock, so a subscriber can't deadlock the
            // watcher; and a throwing subscriber must never escape a Timer
            // callback, where it would take down the process.
            try
            {
                ScheduledPiiScanCompleted?.Invoke(path);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "[PII] Scheduled-scan completion callback threw for {Path}.", path);
            }
        }
    }

    internal void TryScanForPii(string path, string locationType) =>
        ScanFileForPii(path, locationType, ScanTriggers.OnChange);

    // The gated discovery scan of one file (TryScanForPii's callers for
    // on_change, OnDemandFileScanner for on_demand). Every gate is the same
    // whichever way it was triggered. Never throws.
    internal PiiScanOutcome ScanFileForPii(string path, string locationType, string scanTrigger)
    {
        try
        {
            var policy = _policyStore.Load();
            if (policy is null)
            {
                return PiiScanOutcome.NotScanned; // no policy ever fetched -- never scan
            }

            var piiPolicy = policy.Policies.FirstOrDefault(p => p.Type == "pii_discovery" && p.Enabled);
            if (piiPolicy?.DiscoveryConfig is not { } config)
            {
                return PiiScanOutcome.NotScanned; // no active, enabled pii_discovery policy for this device/group -- never scan
            }

            if (!config.LocationTypes.Contains(locationType))
            {
                return PiiScanOutcome.NotScanned; // policy doesn't scope discovery to this location
            }

            var extension = NormalizeExtension(path);
            var opts = _options.CurrentValue;
            if (extension is null || !opts.PiiScanAllowedExtensions.Contains(extension, StringComparer.OrdinalIgnoreCase))
            {
                _logger.LogInformation(
                    "[PII] Skipped {Path}: extension {Extension} is not in the scanned set ({Allowed}).",
                    path, extension ?? "(none)", string.Join(", ", opts.PiiScanAllowedExtensions));
                return PiiScanOutcome.NotScanned;
            }

            long size;
            try
            {
                size = new FileInfo(path).Length;
            }
            catch (Exception)
            {
                // File vanished/inaccessible between the event firing and
                // this check -- same "common and expected" reasoning as
                // TryGetFileSize below. Nothing to scan.
                return PiiScanOutcome.NotScanned;
            }

            // Documents (DOCX/XLSX/PDF) have their own, larger cap: their
            // text is a fraction of their size, and extraction is bounded
            // separately (TextExtractionLimits). Plain text keeps its cap.
            var isDocument = DocumentTextExtractors.IsDocument(extension);
            var sizeCap = isDocument ? opts.PiiDocumentMaxFileSizeBytes : opts.PiiScanMaxFileSizeBytes;
            if (size > sizeCap)
            {
                _logger.LogInformation(
                    "[PII] Skipped {Path}: size {Size} bytes exceeds the {Cap} byte cap.",
                    path, size, sizeCap);
                return PiiScanOutcome.NotScanned;
            }

            // Every gate above this line is metadata-only. This is the
            // one and only place file content is read for discovery, and
            // it only executes once every gate above has passed.
            string text;
            string contentSource;
            if (isDocument)
            {
                // Extract the document's text for the same detector. Any
                // failure (encrypted, malformed, hostile, oversized) just
                // means no scan: the file event is already recorded.
                var extraction = DocumentTextExtractors.Extract(path, extension!);
                if (extraction.Status != TextExtractionStatus.Extracted)
                {
                    _logger.LogInformation("[PII] Could not extract text from {Path} ({Status}): {Reason}. Not scanned.",
                        path, extraction.Status, extraction.Reason);
                    return PiiScanOutcome.NotScanned;
                }
                if (extraction.Truncated)
                {
                    _logger.LogInformation("[PII] {Path}: text extraction stopped at a limit; scanning the first {Chars} characters.",
                        path, extraction.Text.Length);
                }
                text = extraction.Text;
                contentSource = DocumentTextExtractors.SourceFor(extension)!;
            }
            else
            {
                try
                {
                    text = File.ReadAllText(path);
                }
                catch (Exception ex)
                {
                    // Locked/transient -- common for a file mid-write when
                    // "modify" fires. Not scanned this pass; a subsequent
                    // modify event (if any) gets another chance.
                    _logger.LogDebug(ex, "[PII] Could not read {Path} for scanning (likely still open by the writer).", path);
                    return PiiScanOutcome.NotScanned;
                }
                contentSource = "text";
            }

            // De-dupe check (see field doc comment above) -- must happen
            // AFTER the read (we need the actual content to hash) but
            // BEFORE running the detector, so a confirmed duplicate skips
            // the (admittedly cheap) Scan() call too, not just the
            // reporting step.
            var contentHash = ComputePiiScanFingerprint(text);
            lock (_piiDedupeLock)
            {
                if (_recentPiiScans.TryGetValue(path, out var last)
                    && last.ContentHash == contentHash
                    && DateTime.UtcNow - last.ScannedAt < PiiScanDedupeWindow)
                {
                    _logger.LogDebug(
                        "[PII] Skipped re-scan of {Path}: identical content was already scanned {Ms}ms ago -- " +
                        "likely a duplicate FileSystemWatcher notification for the same write, not a real change.",
                        path, (DateTime.UtcNow - last.ScannedAt).TotalMilliseconds);
                    return PiiScanOutcome.Duplicate;
                }

                _recentPiiScans[path] = (contentHash, DateTime.UtcNow);
            }

            var detectorConfig = GetOrBuildDetectorConfig(policy.ResolvedHash, piiPolicy.Id, config);
            var matches = PiiDiscoveryDetector.Scan(text, detectorConfig);
            var reportedMatches = CollapseBulkMatchesForReporting(matches).ToList();
            var now = DateTimeOffset.UtcNow.ToString("O");

            foreach (var match in reportedMatches)
            {
                var item = new PiiScanEventItem(
                    match.DetectionType,
                    match.RuleName,
                    match.MaskedValue,
                    match.Confidence,
                    match.RiskScore,
                    match.HasChecksum,
                    match.ChecksumValid,
                    path,
                    Path.GetFileName(path),
                    extension,
                    locationType,
                    piiPolicy.Id,
                    now,
                    ContentSource: contentSource,
                    ScanTrigger: scanTrigger,
                    EventId: Guid.NewGuid().ToString());

                _piiScanQueue.Enqueue(item);
            }

            if (matches.Count > 0)
            {
                _logger.LogInformation(
                    "[PII] {Count} detection(s) found in {Path} ({ReportedCount} event(s) queued after bulk collapsing).",
                    matches.Count, path, reportedMatches.Count);
            }

            // One summary per completed scan, found something or not.
            var level = FileClassifier.Classify(matches, config.UnmatchedClassification);
            _classificationQueue?.Enqueue(new FileClassificationItem(
                path,
                Path.GetFileName(path),
                extension,
                locationType,
                level.Level,
                level.FindingCount,
                level.MaxRiskScore,
                level.Bulk,
                piiPolicy.Id,
                scanTrigger,
                contentSource,
                now));

            return matches.Count > 0 ? PiiScanOutcome.Findings : PiiScanOutcome.Clean;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "[PII] Discovery scan failed for {Path}.", path);
            return PiiScanOutcome.NotScanned;
        }
    }

    // See PiiDetectorConfigCache (shared with clipboard scanning) and
    // PiiMatchReporting.CollapseBulkMatches.
    private PiiDiscoveryDetector.DetectorConfig GetOrBuildDetectorConfig(
        string resolvedHash, string policyId, DiscoveryConfig config) =>
        (_detectorConfigCache ??= new PiiDetectorConfigCache(_logger)).Get(resolvedHash, policyId, config);

    private static IEnumerable<PiiDiscoveryDetector.DetectionMatch> CollapseBulkMatchesForReporting(
        IReadOnlyList<PiiDiscoveryDetector.DetectionMatch> matches) =>
        PiiMatchReporting.CollapseBulkMatches(matches, "this file");

    // Same cadence and batch size as the PII scan queue: these come from the
    // same scans.
    private async Task MaybeFlushClassificationsAsync(CancellationToken ct)
    {
        if (_classificationQueue is null)
        {
            return;
        }
        var queued = _classificationQueue.Count();
        if (queued == 0)
        {
            return;
        }

        var opts = _options.CurrentValue;
        var batchSize = Math.Max(1, opts.PiiScanBatchSize);
        if (queued < batchSize
            && DateTime.UtcNow - _lastClassificationFlush < TimeSpan.FromSeconds(Math.Max(5, opts.PiiScanFlushIntervalSeconds)))
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            return; // stays queued until registered
        }

        var batch = _classificationQueue.PeekBatch(batchSize);
        if (batch.Count == 0)
        {
            return;
        }

        try
        {
            var response = await _api.UploadFileClassificationsAsync(identity.ApiToken, new FileClassificationBatchRequest(batch), ct);
            _classificationQueue.RemoveFlushed(batch.Count);
            _lastClassificationFlush = DateTime.UtcNow;
            _logger.LogInformation(
                "Flushed {Sent} file classification(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
                batch.Count, response.Inserted, _classificationQueue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Failed to flush {Count} file classification(s); will retry next cycle.", batch.Count);
        }
    }

    // Internal for EndpointDlp.Agent.Tests (PiiScanEventQueueTests) -- see InternalsVisibleTo.cs.
    internal async Task MaybeFlushPiiScanAsync(CancellationToken ct)
    {
        var queued = _piiScanQueue.Count();
        if (queued == 0)
        {
            return;
        }

        var opts = _options.CurrentValue;
        var flushInterval = TimeSpan.FromSeconds(Math.Max(5, opts.PiiScanFlushIntervalSeconds));
        var batchSize = Math.Max(1, opts.PiiScanBatchSize);
        var thresholdHit = queued >= batchSize;
        var intervalElapsed = DateTime.UtcNow - _lastPiiScanFlush >= flushInterval;

        if (!thresholdHit && !intervalElapsed)
        {
            return;
        }

        var identity = _configStore.Load();
        if (identity is null)
        {
            _logger.LogDebug("Not registered with the manager yet -- {Count} PII scan event(s) remain queued locally.", queued);
            return;
        }

        var batch = _piiScanQueue.PeekBatch(batchSize, out var linesRead);
        if (batch.Count == 0)
        {
            // Nothing sendable at the head: only unreadable lines. Drop them
            // so they can't block the queue forever.
            if (linesRead > 0)
            {
                _piiScanQueue.RemoveFlushed(linesRead);
            }
            return;
        }

        try
        {
            var response = await _api.UploadPiiScanEventsAsync(identity.ApiToken, new PiiScanEventBatchRequest(batch), ct);
            _piiScanQueue.RemoveFlushed(linesRead);
            _lastPiiScanFlush = DateTime.UtcNow;
            _logger.LogInformation(
                "Flushed {Sent} PII scan event(s) to the manager ({Accepted} accepted, {Remaining} still queued locally).",
                batch.Count,
                response.Inserted,
                _piiScanQueue.Count());
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _lastPiiScanFlush = DateTime.UtcNow;
            _logger.LogWarning(
                ex,
                "Failed to flush queued PII scan events to the manager -- still buffered locally ({Remaining} events), will retry next cycle.",
                _piiScanQueue.Count());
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

        foreach (var handle in _platformWatchers.Values)
        {
            handle.Dispose();
        }
        _platformWatchers.Clear();

        // Any scan still debouncing when the service stops is simply
        // dropped -- there's no queued item to lose (the scan itself
        // hadn't run yet), and a genuinely still-pending change will fire
        // its own fresh Changed/Created event (and a fresh debounce) once
        // the service is running again.
        lock (_piiDebounceLock)
        {
            foreach (var timer in _pendingPiiScanTimers.Values)
            {
                timer.Dispose();
            }
            _pendingPiiScanTimers.Clear();
        }

        // Unlike a pending scan, a pending modify IS a recorded event (its
        // metadata is already captured), so it's queued rather than dropped.
        // After the watchers above are disposed, so nothing new arrives.
        StopModifyDebounce();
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

    // FOUND DURING HOST TESTING (not anticipated in the original design):
    // Desktop/Downloads/Documents don't reliably sit directly under the
    // profile directory. OneDrive's "Known Folder Backup" (on by default
    // on many Microsoft 365 / Intune-managed machines, and easy to enable
    // manually otherwise) redirects some or all of these to e.g.
    // <profile>\OneDrive\Desktop -- and when it does, the classic
    // <profile>\Desktop folder can be entirely absent (not a
    // symlink/junction pointing at the new location, genuinely gone), so
    // the naive Path.Combine this replaces was silently watching nothing
    // for that user, with only a LogWarning from TryAddWatcher's
    // Directory.Exists check (easy to miss) as any sign of it. Observed
    // live: a real user account where <profile>\Desktop did not exist at
    // all, only <profile>\OneDrive\Desktop -- zero PII detections for
    // that whole session despite the feature otherwise working correctly.
    //
    // valueName is the "User Shell Folders" value to read: "Desktop" and
    // "Personal" (yes, that's the legacy name for Documents) have had
    // stable string names since Windows 95; Downloads has no legacy name
    // (it didn't exist as a shell folder before Vista) and is only ever
    // addressable by its GUID, {374DE290-123F-4565-9164-39C4925E467B}.
    // classicSubfolder is the fallback used whenever the registry read
    // fails for any reason, so a redirection this can't resolve degrades
    // to the old (still correct for the non-redirected common case)
    // behavior rather than watching nothing at all.
    private string ResolveKnownFolder(SecurityIdentifier sid, string profileDir, string valueName, string classicSubfolder)
    {
        var classicPath = Path.Combine(profileDir, classicSubfolder);
        try
        {
            using var key = Registry.Users.OpenSubKey(
                $@"{sid.Value}\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders");
            var raw = key?.GetValue(valueName) as string;
            if (string.IsNullOrEmpty(raw))
            {
                return classicPath;
            }

            // These values are sometimes stored with an unexpanded
            // %USERPROFILE% token, meant to be expanded within the
            // *target user's* own session (normally done by Explorer,
            // running as that user, reading its own environment). This
            // service runs as LocalSystem -- calling
            // Environment.ExpandEnvironmentVariables here would wrongly
            // resolve %USERPROFILE% to SYSTEM's profile, not this user's.
            // Substitute the already-resolved target profileDir by hand
            // instead. Any other token this doesn't recognize is left
            // as-is and treated as a resolution failure (falls back to
            // the classic path) rather than silently trying to watch a
            // literal "%SOMETHING%" string as if it were a real
            // directory.
            var expanded = raw.Replace("%USERPROFILE%", profileDir, StringComparison.OrdinalIgnoreCase);
            if (expanded.Contains('%'))
            {
                _logger.LogWarning(
                    "User Shell Folders value for {ValueName} (SID {Sid}) contains an unrecognized token ({Raw}) -- falling back to the classic path.",
                    valueName,
                    sid.Value,
                    raw);
                return classicPath;
            }

            // FOUND DURING HOST TESTING: on at least one real machine, the
            // Downloads Known Folder registry value wasn't missing (which
            // would already fall back to classicPath above) -- it was
            // present but corrupt, literally storing this service's own
            // (SYSTEM) profile path instead of the target user's, almost
            // certainly inherited from a mis-templated Default profile at
            // account-creation time (a known class of Windows deployment
            // issue, unrelated to anything this service does). No real
            // user's Desktop/Downloads/Documents can legitimately resolve
            // under LocalSystem's own profile, so treat that specific
            // case as a corrupt value and fall back rather than trusting
            // it. GetFolderPath(UserProfile), called from within this
            // SYSTEM-run process, returns exactly that profile -- no
            // hardcoded path needed.
            var thisServicesOwnProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            if (!string.IsNullOrEmpty(thisServicesOwnProfile) &&
                expanded.StartsWith(thisServicesOwnProfile, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogWarning(
                    "User Shell Folders value for {ValueName} (SID {Sid}) resolved to {Expanded}, which is under this service's own profile -- treating as a corrupt registry value and falling back to the classic path.",
                    valueName,
                    sid.Value,
                    expanded);
                return classicPath;
            }

            return expanded;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(
                ex,
                "Failed to read the {ValueName} shell folder for SID {Sid} from the registry -- falling back to the classic path.",
                valueName,
                sid.Value);
            return classicPath;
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