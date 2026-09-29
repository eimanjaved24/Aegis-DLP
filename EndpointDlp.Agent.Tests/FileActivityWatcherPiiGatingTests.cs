using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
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

        // Released once per finished scheduled scan (see CreateHarness). A
        // counting semaphore, so a scan that completes before the test starts
        // waiting is still counted rather than lost. Never disposed: a scan
        // still in flight when the test ends can release it harmlessly.
        public SemaphoreSlim ScanCompletions { get; } = new(0);

        public string WriteFile(string name, string content)
        {
            var path = Path.Combine(WatchedDir, name);
            File.WriteAllText(path, content);
            return path;
        }
    }

    // Real encrypted store whose policy read takes `readDelay` -- makes a
    // scan slow the way the intermittent failure was (a scan that succeeds,
    // just late), deterministically.
    private sealed class SlowPolicyReadStore : ISecureFileStore
    {
        private readonly DpapiSecureFileStore _inner = new(new DpapiEncryptionService());
        private readonly TimeSpan _readDelay;
        public SlowPolicyReadStore(TimeSpan readDelay) => _readDelay = readDelay;

        public byte[]? ReadDecrypted(string path)
        {
            Thread.Sleep(_readDelay);
            return _inner.ReadDecrypted(path);
        }

        public void WriteEncrypted(string path, byte[] data) => _inner.WriteEncrypted(path, data);
        public bool IsEncrypted(string path) => _inner.IsEncrypted(path);
        public bool MigratePlaintextFile(string path) => _inner.MigratePlaintextFile(path);
        public void AppendEncryptedLine(string path, byte[] lineData) => _inner.AppendEncryptedLine(path, lineData);
        public List<byte[]> ReadDecryptedLines(string path, int maxLines = int.MaxValue) => _inner.ReadDecryptedLines(path, maxLines);
        public void RemoveLines(string path, int count) => _inner.RemoveLines(path, count);
        public int CountLines(string path) => _inner.CountLines(path);
        public bool IsLineFileEncrypted(string path) => _inner.IsLineFileEncrypted(path);
        public int MigratePlaintextLinesFile(string path) => _inner.MigratePlaintextLinesFile(path);
    }

    private Harness CreateHarness(AgentOptions? options = null, TimeSpan? policyReadDelay = null)
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpTests_" + Guid.NewGuid());
        Directory.CreateDirectory(tempDir);
        _tempDirs.Add(tempDir);

        var watchedDir = Path.Combine(tempDir, "watched");
        Directory.CreateDirectory(watchedDir);

        var policyStore = policyReadDelay is { } delay
            ? new PolicyStore(tempDir, new SlowPolicyReadStore(delay))
            : new PolicyStore(tempDir);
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

        var harness = new Harness
        {
            Watcher = watcher,
            PolicyStore = policyStore,
            FileQueue = fileQueue,
            PiiQueue = piiQueue,
            WatchedDir = watchedDir,
        };
        // Subscribed before the test can raise any event, so no completion
        // can happen before there is something counting it.
        watcher.ScheduledPiiScanCompleted = _ => harness.ScanCompletions.Release();
        return harness;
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
    //   * positive tests wait for the watcher's own signal that the scheduled
    //     scan attempt has finished (FileActivityWatcher.ScheduledPiiScanCompleted),
    //     then assert on the queue -- no assumption about how long a scan takes;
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

    // Only a guard against a genuinely hung scan, never the expected wait:
    // a scan that completes returns from Wait immediately.
    private static readonly TimeSpan ScanHangSafeguard = TimeSpan.FromSeconds(30);

    private static void WaitForScheduledScanCompletion(Harness h) =>
        Assert.True(h.ScanCompletions.Wait(ScanHangSafeguard),
            $"The scheduled PII scan did not finish within the {ScanHangSafeguard.TotalSeconds}s hang safeguard.");

    // One qualifying event schedules exactly one scan: wait for it to
    // finish, then its result is final.
    private static void WaitForPiiQueueCount(Harness h, int expected)
    {
        WaitForScheduledScanCompletion(h);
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
        // The modify file event is debounced too; disposing queues it now
        // rather than relying on the wait above outlasting its window.
        h.Watcher.Dispose();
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

    // --- scheduled-scan completion signal --------------------------------

    [Fact]
    public void ScheduledScan_EarlyReturnPaths_StillSignalCompletion()
    {
        // No policy ever fetched: TryScanForPii returns at its first gate.
        var h = CreateHarness();
        var path = h.WriteFile("notes.csv", PiiContent);
        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);
        WaitForScheduledScanCompletion(h);
        Assert.Equal(0, h.PiiQueue.Count());

        // Policy passes, but the file is gone by the time the scan runs:
        // returns at the FileInfo step instead.
        var h2 = CreateHarness();
        h2.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var gone = h2.WriteFile("gone.csv", PiiContent);
        h2.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, gone), "create", "desktop", TestUser);
        File.Delete(gone);
        WaitForScheduledScanCompletion(h2);
        Assert.Equal(0, h2.PiiQueue.Count());
    }

    [Fact]
    public void ScheduledScan_SlowerThanTheOldFixedWindow_IsStillObserved()
    {
        // The intermittent failure: a scan that succeeded, but finished after
        // a fixed ~2s polling window had given up. Waiting on completion
        // instead of a duration must not care how long the scan takes.
        var h = CreateHarness(policyReadDelay: PiiScanSettleTime + TimeSpan.FromMilliseconds(500));
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        WaitForPiiQueueCount(h, 1);
        Assert.Equal("phone", Assert.Single(h.PiiQueue.PeekBatch(10)).DetectionType);
    }

    [Fact]
    public void ScheduledScan_TornDownBeforeDebounceElapses_NeverRunsOrSignals()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.csv", PiiContent);
        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);

        // What service stop does (end of ExecuteAsync): disposes pending timers.
        typeof(FileActivityWatcher)
            .GetMethod("TeardownAll", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .Invoke(h.Watcher, null);

        // Asserting an absence needs a bounded wait: well past the point the
        // scan would otherwise have run.
        Assert.False(h.ScanCompletions.Wait(PiiScanSettleTime));
        Assert.Equal(0, h.PiiQueue.Count());
    }

    [Fact]
    public void ScheduledScan_ThrowingCompletionCallback_DoesNotBreakLaterScans()
    {
        var h = CreateHarness();
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var calls = 0;
        h.Watcher.ScheduledPiiScanCompleted = _ =>
        {
            h.ScanCompletions.Release();
            if (Interlocked.Increment(ref calls) == 1)
            {
                throw new ObjectDisposedException("test state");
            }
        };

        var first = h.WriteFile("first.csv", PiiContent);
        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, first), "create", "desktop", TestUser);
        WaitForPiiQueueCount(h, 1);

        var second = h.WriteFile("second.csv", PiiContent);
        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, second), "create", "desktop", TestUser);
        WaitForPiiQueueCount(h, 2);
    }

    // --- documents (DOCX/XLSX/PDF text extraction) ------------------------

    private static readonly AgentOptions DocumentOptions = new()
    {
        PiiScanAllowedExtensions = new[] { "txt", "csv", "docx", "xlsx", "pdf" },
        PiiScanMaxFileSizeBytes = 5 * 1024 * 1024,
        PiiDocumentMaxFileSizeBytes = 25 * 1024 * 1024,
    };

    private static readonly string[] AllDetectors = { "card_number", "iban", "national_id", "phone", "passport_number" };

    [Fact]
    public void Documents_AreExtracted_AndScannedByTheSameDetectors_WithTheirContentSource()
    {
        var h = CreateHarness(DocumentOptions);
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: AllDetectors));
        var docx = Path.Combine(h.WatchedDir, "customer.docx");
        TestDocuments.Docx(docx, TestDocuments.P("Card 4111 1111 1111 1111 on file."));
        var xlsx = Path.Combine(h.WatchedDir, "payroll.xlsx");
        TestDocuments.Xlsx(xlsx, new[] { "GB29NWBK60161331926819" }, new[] { new[] { TestDocuments.SharedCell(0) } });
        var pdf = Path.Combine(h.WatchedDir, "statement.pdf");
        TestDocuments.Pdf(pdf, "CNIC 42101-1234567-1");

        foreach (var path in new[] { docx, xlsx, pdf })
        {
            h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);
            WaitForScheduledScanCompletion(h);
        }

        var found = h.PiiQueue.PeekBatch(10).ToDictionary(e => e.FileName, e => (e.DetectionType, e.ContentSource, e.MaskedValue));
        Assert.Equal(("card_number", "docx"), (found["customer.docx"].DetectionType, found["customer.docx"].ContentSource));
        Assert.Equal(("iban", "xlsx"), (found["payroll.xlsx"].DetectionType, found["payroll.xlsx"].ContentSource));
        Assert.Equal(("national_id", "pdf"), (found["statement.pdf"].DetectionType, found["statement.pdf"].ContentSource));
        Assert.DoesNotContain("4111 1111 1111 1111", found["customer.docx"].MaskedValue); // still only a masked value
    }

    [Fact]
    public void PlainText_IsStillReadAsBefore_AndMarkedAsText()
    {
        var h = CreateHarness(DocumentOptions);
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: new[] { "phone" }));
        var path = h.WriteFile("notes.txt", PiiContent);

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", TestUser);
        WaitForPiiQueueCount(h, 1);

        var e = Assert.Single(h.PiiQueue.PeekBatch(10));
        Assert.Equal("phone", e.DetectionType);
        Assert.Equal("text", e.ContentSource);
    }

    [Fact]
    public void CorruptOrEncryptedDocument_NoScan_ButTheFileEventIsStillRecorded()
    {
        var h = CreateHarness(DocumentOptions);
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: AllDetectors));
        var broken = h.WriteFile("broken.docx", "not really a docx 4111 1111 1111 1111");
        var locked = Path.Combine(h.WatchedDir, "protected.docx");
        File.WriteAllBytes(locked, new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }.Concat(new byte[504]).ToArray());

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, broken), "create", "desktop", TestUser);
        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, locked), "create", "desktop", TestUser);
        WaitForScheduledScanCompletion(h);
        WaitForScheduledScanCompletion(h);

        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(2, h.FileQueue.Count()); // both file events recorded regardless
    }

    [Fact]
    public void DocumentOverTheDocumentSizeCap_IsSkipped()
    {
        var h = CreateHarness(new AgentOptions
        {
            PiiScanAllowedExtensions = DocumentOptions.PiiScanAllowedExtensions,
            PiiDocumentMaxFileSizeBytes = 100,
        });
        h.PolicyStore.Save(BuildPiiPolicy(enabled: true, locationTypes: new[] { "desktop" }, detectors: AllDetectors));
        var docx = Path.Combine(h.WatchedDir, "big.docx");
        TestDocuments.Docx(docx, TestDocuments.P("Card 4111 1111 1111 1111"));

        h.Watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, docx), "create", "desktop", TestUser);
        WaitForScheduledScanCompletion(h);

        Assert.Equal(0, h.PiiQueue.Count());
        Assert.Equal(1, h.FileQueue.Count());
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
