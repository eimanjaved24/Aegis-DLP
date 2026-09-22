using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Minimal fake IOptionsMonitor<T> -- FileActivityWatcher only ever reads
// .CurrentValue, never subscribes via OnChange, so this doesn't need to do
// anything beyond hand back a fixed value.
internal sealed class TestOptionsMonitor<T> : IOptionsMonitor<T>
{
    public TestOptionsMonitor(T value) => CurrentValue = value;
    public T CurrentValue { get; }
    public T Get(string? name) => CurrentValue;
    public IDisposable OnChange(Action<T, string> listener) => NoopDisposable.Instance;

    private sealed class NoopDisposable : IDisposable
    {
        public static readonly NoopDisposable Instance = new();
        public void Dispose() { }
    }
}

// Exercises FileActivityWatcher.OnFsEvent/OnRenamed/TryScanForPii -- made
// `internal` (see agent/InternalsVisibleTo.cs) specifically so these tests
// can call them directly with a hand-built FileSystemEventArgs/
// RenamedEventArgs, instead of standing up a real FileSystemWatcher against
// real Desktop/Downloads/USB paths. No FileSystemWatcher, registry, or USB
// detection code is exercised anywhere in this file -- these tests are
// entirely about the policy-gating branch logic inside TryScanForPii/
// OnRenamed, not about Windows file-system notification plumbing.
//
// PolicyStore/FileEventQueue/PiiScanEventQueue all normally hang off the
// real, shared %ProgramData%\EndpointDLP -- each constructor here points
// them at a fresh temp directory instead (see the configDir overloads
// added alongside this test file), so these tests can never collide with
// a real installed agent's state on the machine running them.
public class FileActivityWatcherPiiGatingTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    public void Dispose()
    {
        foreach (var dir in _tempDirs)
        {
            try { Directory.Delete(dir, recursive: true); }
            catch { /* best-effort cleanup, not the point of the test */ }
        }
    }

    private const string PiiContent = "Call me at 03001234567 after 5pm.";

    // PII gating doesn't depend on who the user is; any value will do.
    private const string TestUser = @"TESTDOMAIN\tester";

    private static readonly AgentOptions DefaultOptions = new()
    {
        PiiScanAllowedExtensions = new[] { "csv", "txt" },
        PiiScanMaxFileSizeBytes = 5 * 1024 * 1024,
    };

    private sealed class Harness
    {
        public required FileActivityWatcher Watcher { get; init; }
        public required PolicyStore PolicyStore { get; init; }
        public required FileEventQueue FileQueue { get; init; }
        public required PiiScanEventQueue PiiQueue { get; init; }
        public required string WatchedDir { get; init; }

        public string WriteFile(string name, string content)
        {
            var path = Path.Combine(WatchedDir, name);
            File.WriteAllText(path, content);
            return path;
        }
    }

    private Harness CreateHarness(AgentOptions? options = null)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpTests_" + Guid.NewGuid());
        Directory.CreateDirectory(tempDir);
        _tempDirs.Add(tempDir);

        var watchedDir = Path.Combine(tempDir, "watched");
        Directory.CreateDirectory(watchedDir);

        var policyStore = new PolicyStore(tempDir);
        var fileQueue = new FileEventQueue(tempDir);
        var piiQueue = new PiiScanEventQueue(tempDir);
        var configStore = new ConfigStore();
        var optionsMonitor = new TestOptionsMonitor<AgentOptions>(options ?? DefaultOptions);
        var api = new ManagerApiClient(new HttpClient(), optionsMonitor);

        var watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance,
            api,
            configStore,
            fileQueue,
            policyStore,
            piiQueue,
            optionsMonitor);

        return new Harness
        {
            Watcher = watcher,
            PolicyStore = policyStore,
            FileQueue = fileQueue,
            PiiQueue = piiQueue,
            WatchedDir = watchedDir,
        };
    }

    private static PolicyResponse BuildPiiPolicy(
        bool enabled, IEnumerable<string> locationTypes, IEnumerable<string> detectors)
    {
        var config = new DiscoveryConfig(
            LocationTypes: locationTypes.ToList(),
            Detectors: detectors.ToList(),
            CustomRegexRules: new List<CustomRegexRuleConfig>(),
            CustomKeywordRules: new List<CustomKeywordRuleConfig>(),
            Trigger: "on_change");

        var policyItem = new PolicyItem(
            Id: "policy-1",
            Type: "pii_discovery",
            Enabled: enabled,
            UpdatedAt: DateTimeOffset.UtcNow.ToString("O"),
            Extensions: null,
            DiscoveryConfig: config);

        return new PolicyResponse(
            Policies: new List<PolicyItem> { policyItem },
            ResolvedHash: "hash-1",
            PollIntervalSeconds: 60);
    }

    private static FileSystemEventArgs FsArgs(WatcherChangeTypes changeType, string path) =>
        new(changeType, Path.GetDirectoryName(path)!, Path.GetFileName(path));

    private static RenamedEventArgs RenameArgsSameDir(string oldPath, string newPath) =>
        new(WatcherChangeTypes.Renamed,
            Path.GetDirectoryName(newPath)!,
            Path.GetFileName(newPath),
            Path.GetFileName(oldPath));

    // --- waiting for the debounced scan ------------------------------------
    //
    // PII scans don't run inside OnFsEvent/OnRenamed: they are debounced
    // (FileActivityWatcher.SchedulePiiScan) and run on a timer once the
    // watcher's debounce window passes with no further event for that path.
    // Asserting right after the event would therefore see an empty PII queue
    // whether or not a scan is coming -- which would make every "never
    // scans" test below pass even if its policy gate were broken. So:
    //   * positive tests poll until the scan's result appears (or time out);
    //   * negative tests wait until a scan that *had* been scheduled would
    //     certainly have run and been recorded, and only then assert none was.
    // The window is read from the watcher itself rather than hard-coded, so
    // these tests stay correct if the debounce is retuned.
    private static readonly TimeSpan PiiDebounceWindow =
        (TimeSpan)typeof(FileActivityWatcher)
            .GetField("PiiScanDebounceWindow", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!
            .GetValue(null)!;

    // Debounce window + generous headroom for the scan itself (policy load,
    // file read, detection, encrypted enqueue) on a slow/loaded test machine.
    private static readonly TimeSpan PiiScanSettleTime = PiiDebounceWindow * 2 + TimeSpan.FromMilliseconds(500);

    private static void WaitForPiiQueueCount(Harness h, int expected)
    {
        var deadline = DateTime.UtcNow + PiiScanSettleTime;
        while (h.PiiQueue.Count() < expected && DateTime.UtcNow < deadline)
        {
            Thread.Sleep(50);
        }
        Assert.Equal(expected, h.PiiQueue.Count());
    }

    private static void WaitPastPiiDebounce() => Thread.Sleep(PiiScanSettleTime);

    // --- create/modify: no policy at all --------------------------------

    [Fact]
    public void OnFsEvent_NoPolicyEverFetched_NeverScans()
    {
        var h = CreateHarness();
        // Deliberately never calling h.PolicyStore.Save(...) -- PolicyStore.Load()
        // returns null, the "no policy ever fetched" branch.
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count()); // plain file-activity recording is unconditional
    }

    // --- create/modify: policy present but disabled ---------------------

    [Fact]
    public void OnFsEvent_PiiDiscoveryPolicyDisabled_NeverScans()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: false, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    [Fact]
    public void OnFsEvent_ModifyEvent_PolicyDisabled_NeverScans()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: false, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Changed, path), "modify", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    // --- create/modify: policy enabled but scoped to a different location ---

    [Fact]
    public void OnFsEvent_LocationNotInPolicyScope_NeverScans()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "usb" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        // Event fires for "desktop", policy only scopes discovery to "usb".
        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    // --- create/modify: policy enabled, right location, wrong extension ---

    [Fact]
    public void OnFsEvent_ExtensionNotInScannedSet_NeverScans()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.exe", PiiContent); // .exe not in DefaultOptions.PiiScanAllowedExtensions

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    // --- create/modify: policy enabled, right location/extension, over size cap ---

    [Fact]
    public void OnFsEvent_FileOverSizeCap_NeverScansAndNeverReadsContent()
    {
        var options = new AgentOptions
        {
            PiiScanAllowedExtensions = new[] { "csv", "txt" },
            PiiScanMaxFileSizeBytes = 5, // PiiContent is far larger than 5 bytes
        };
        var h = CreateHarness(options);
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    // --- create/modify: delete events never scan, regardless of policy ---

    [Fact]
    public void OnFsEvent_DeleteEvent_NeverScansEvenWithPolicyEnabled()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        // The file deliberately still exists, with PII in it: if the
        // delete-event gate were bypassed, the scan would find content and
        // this test would fail. (With no file on disk it could never fail,
        // gate or no gate.)
        var path = h.WriteFile("gone.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Deleted, path), "delete", "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count()); // the delete itself is still recorded as a plain file event
    }

    // --- create/modify: positive control -- every gate passes -----------

    [Fact]
    public void OnFsEvent_AllGatesPass_ScansAndRecordsDetection()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitForPiiQueueCount(h, 1);
        var scanned = h.PiiQueue.PeekBatch(10);
        Assert.Equal("phone", scanned[0].DetectionType);
        Assert.Equal(1, h.FileQueue.Count());
    }

    [Fact]
    public void OnFsEvent_ModifyEvent_AllGatesPass_ScansAndRecordsDetection()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Changed, path), "modify", "desktop", TestUser);

        WaitForPiiQueueCount(h, 1);
    }

    // --- rename/move: extension crossing into the scanned set -----------

    [Fact]
    public void OnRenamed_ExtensionCrossesIntoScannedSet_TriggersScan()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));

        // Simulates "notes.tmp" -> "notes.csv": .tmp was never in the
        // scanned set, .csv is -- this is exactly the gap a
        // create/modify-only hook would leave open.
        var newPath = h.WriteFile("notes.csv", PiiContent);
        var oldPath = Path.Combine(h.WatchedDir, "notes.tmp");

        h.Watcher.OnRenamed(RenameArgsSameDir(oldPath, newPath), "desktop", TestUser);

        WaitForPiiQueueCount(h, 1);
        Assert.Equal(1, h.FileQueue.Count());
    }

    [Fact]
    public void OnRenamed_ExtensionLeavesScannedSet_DoesNotScan()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));

        // "notes.csv" -> "notes.tmp": new extension isn't scanned at all,
        // regardless of what the old extension was.
        var newPath = h.WriteFile("notes.tmp", PiiContent);
        var oldPath = Path.Combine(h.WatchedDir, "notes.csv");

        h.Watcher.OnRenamed(RenameArgsSameDir(oldPath, newPath), "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    // --- rename/move: extension already in the scanned set both sides ---

    [Fact]
    public void OnRenamed_AlreadyScannedExtensionOnBothSides_DoesNotDoubleScan()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));

        // "report.csv" -> "report_final.csv": content was already
        // evaluated at its original create/modify event -- a plain rename
        // between two already-scanned extensions must not re-scan.
        var newPath = h.WriteFile("report_final.csv", PiiContent);
        var oldPath = Path.Combine(h.WatchedDir, "report.csv");

        h.Watcher.OnRenamed(RenameArgsSameDir(oldPath, newPath), "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count()); // still recorded as a plain rename/move event
    }

    [Fact]
    public void OnRenamed_ExtensionCrossing_PolicyDisabled_NeverScans()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: false, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));

        var newPath = h.WriteFile("notes.csv", PiiContent);
        var oldPath = Path.Combine(h.WatchedDir, "notes.tmp");

        h.Watcher.OnRenamed(RenameArgsSameDir(oldPath, newPath), "desktop", TestUser);

        WaitPastPiiDebounce();
        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
    }

    // --- rename/move: same-directory rename vs. cross-directory move ----
    // classified correctly in the plain file-activity record (independent
    // of PII-scan gating, which doesn't care about this distinction).

    [Fact]
    public void OnRenamed_SameDirectory_IsRecordedAsRename()
    {
        var h = CreateHarness();
        var newPath = h.WriteFile("b.txt", "no pii here");
        var oldPath = Path.Combine(h.WatchedDir, "a.txt");

        h.Watcher.OnRenamed(RenameArgsSameDir(oldPath, newPath), "desktop", TestUser);

        var events = h.FileQueue.PeekBatch(10);
        Assert.Equal("rename", Assert.Single(events).EventType);
    }

    [Fact]
    public void OnRenamed_DifferentDirectory_IsRecordedAsMove()
    {
        var h = CreateHarness();
        var subDir = Path.Combine(h.WatchedDir, "sub");
        Directory.CreateDirectory(subDir);
        var newPath = Path.Combine(subDir, "b.txt");
        File.WriteAllText(newPath, "no pii here");

        // Single shared "directory" (the watched root) with relative
        // name/oldName, matching how FileSystemWatcher itself reports a
        // same-watched-root cross-folder move (see FileActivityWatcher's
        // header comment on OnRenamed).
        var args = new RenamedEventArgs(
            WatcherChangeTypes.Renamed,
            h.WatchedDir,
            Path.Combine("sub", "b.txt"),
            "a.txt");

        h.Watcher.OnRenamed(args, "desktop", TestUser);

        var events = h.FileQueue.PeekBatch(10);
        Assert.Equal("move", Assert.Single(events).EventType);
    }
}
