using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// "modify" file-event debounce in FileActivityWatcher: one burst of Changed
// notifications for a path becomes one modify event; create/delete/rename
// are never debounced and keep their per-path order; metadata is what was
// captured at the notification, never re-read or invented.
//
// Two ways these tests wait, neither assuming how long anything takes:
//   * coalescing tests widen the window (so no timer can fire mid-test, even
//     on a stalled machine) and then flush by disposing the watcher, which
//     queues whatever is pending;
//   * timer-path tests wait for the watcher's own "queued" signal
//     (DebouncedEventEmitted), with a hang safeguard only.
public class FileModifyDebounceTests : IDisposable
{
    private const string Alice = @"CONTOSO\alice";
    private static readonly TimeSpan Wide = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan HangSafeguard = TimeSpan.FromSeconds(30);

    private readonly string _tempDir;
    private readonly string _watchedDir;
    private readonly FileEventQueue _queue;
    private readonly FileActivityWatcher _watcher;
    private readonly SemaphoreSlim _emitted = new(0); // never disposed: a late callback must stay harmless

    public FileModifyDebounceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpModifyDebounce_" + Guid.NewGuid());
        _watchedDir = Path.Combine(_tempDir, "watched");
        Directory.CreateDirectory(_watchedDir);

        _queue = new FileEventQueue(_tempDir);
        var optionsMonitor = new TestOptionsMonitor<AgentOptions>(new AgentOptions());
        _watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance,
            new ManagerApiClient(new HttpClient(), optionsMonitor),
            new ConfigStore(_tempDir),
            _queue,
            new PolicyStore(_tempDir), // no policy cached -> PII scanning stays off
            new PiiScanEventQueue(_tempDir),
            optionsMonitor);
        _watcher.DebouncedEventEmitted = _ => _emitted.Release();
    }

    public void Dispose()
    {
        _watcher.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string WriteFile(string name, string content = "hello")
    {
        var path = Path.Combine(_watchedDir, name);
        File.WriteAllText(path, content);
        return path;
    }

    private void Notify(string path, string eventType, string user = Alice)
    {
        var change = eventType switch
        {
            "create" => WatcherChangeTypes.Created,
            "delete" => WatcherChangeTypes.Deleted,
            _ => WatcherChangeTypes.Changed,
        };
        _watcher.OnFsEvent(new FileSystemEventArgs(change, Path.GetDirectoryName(path)!, Path.GetFileName(path)), eventType, "documents", user);
    }

    private void WaitForEmitted() =>
        Assert.True(_emitted.Wait(HangSafeguard), "A debounced modify event was never queued.");

    private List<FileEventItem> Queued() => _queue.PeekBatch(100);

    // --- coalescing ---------------------------------------------------------

    [Fact]
    public void RepeatedNotifications_ForOneSave_BecomeOneModifyEvent()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var a = WriteFile("a.txt");

        Notify(a, "modify");
        Notify(a, "modify");
        Notify(a, "modify");

        Assert.Empty(Queued());                      // held while the burst settles
        Assert.Equal(1, _watcher.PendingModifyCount);
        _watcher.Dispose();                          // flushes what is pending
        var e = Assert.Single(Queued());
        Assert.Equal("modify", e.EventType);
        Assert.Equal(a, e.FilePath);
    }

    [Fact]
    public void DifferentFiles_AreNeverCollapsedTogether()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var a = WriteFile("a.txt");
        var b = WriteFile("b.txt");

        Notify(a, "modify");
        Notify(b, "modify");
        Notify(a, "modify");

        Assert.Equal(2, _watcher.PendingModifyCount);
        _watcher.Dispose();
        var events = Queued();
        Assert.Equal(2, events.Count);
        Assert.All(events, e => Assert.Equal("modify", e.EventType));
        Assert.Equal(new[] { a, b }.OrderBy(p => p), events.Select(e => e.FilePath).OrderBy(p => p));
    }

    [Fact]
    public void SeparateSaves_AfterTheWindow_AreTwoModifyEvents()
    {
        var a = WriteFile("a.txt", "first");

        Notify(a, "modify");
        WaitForEmitted();                            // first save settled and queued
        File.WriteAllText(a, "second save");
        Notify(a, "modify");
        WaitForEmitted();

        var events = Queued();
        Assert.Equal(2, events.Count);
        Assert.All(events, e => Assert.Equal("modify", e.EventType));
        Assert.Equal(new long?[] { 5, 11 }, events.Select(e => e.FileSizeBytes));
    }

    [Fact]
    public void CreateThenModifies_KeepsTheCreate_AndOneModify()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var a = WriteFile("a.txt");

        Notify(a, "create");
        Notify(a, "modify");
        Notify(a, "modify");

        Assert.Equal("create", Assert.Single(Queued()).EventType); // create is never debounced
        _watcher.Dispose();
        Assert.Equal(new[] { "create", "modify" }, Queued().Select(e => e.EventType));
    }

    [Fact]
    public void ModifiesThenDelete_EmitTheModifyFirst_ThenTheDelete()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var a = WriteFile("a.txt", "12345");

        Notify(a, "modify");
        Notify(a, "modify");
        File.Delete(a);
        Notify(a, "delete");

        // No waiting needed: the delete pushed the pending modify out first.
        var events = Queued();
        Assert.Equal(new[] { "modify", "delete" }, events.Select(e => e.EventType));
        Assert.Equal(5, events[0].FileSizeBytes);    // captured while the file existed
        Assert.Null(events[1].FileSizeBytes);
        Assert.Equal(0, _watcher.PendingModifyCount);
    }

    [Fact]
    public void FileVanishesDuringTheWindow_WithNoDeleteSeen_StillEmitsTheCapturedMetadata()
    {
        var a = WriteFile("a.txt", "12345");

        Notify(a, "modify");
        File.Delete(a);                              // e.g. removed from outside any watched root
        WaitForEmitted();

        var e = Assert.Single(Queued());
        Assert.Equal("modify", e.EventType);
        Assert.Equal(5, e.FileSizeBytes);            // what was true at the notification, not re-read
        Assert.Equal(0, _watcher.PendingModifyCount);
    }

    [Fact]
    public void Rename_EmitsThePendingModifyForTheOldPath_ThenTheRename()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var oldPath = WriteFile("draft.txt");
        Notify(oldPath, "modify");
        Notify(oldPath, "modify");

        var newPath = Path.Combine(_watchedDir, "final.txt");
        File.Move(oldPath, newPath);
        _watcher.OnRenamed(new RenamedEventArgs(WatcherChangeTypes.Renamed, _watchedDir, "final.txt", "draft.txt"), "documents", Alice);

        var events = Queued();
        Assert.Equal(new[] { "modify", "rename" }, events.Select(e => e.EventType));
        Assert.Equal(oldPath, events[0].FilePath);
        Assert.Null(events[0].OldPath);
        Assert.Equal(oldPath, events[1].OldPath);
        Assert.Equal(newPath, events[1].FilePath);
        Assert.Equal(0, _watcher.PendingModifyCount);
    }

    // --- metadata -----------------------------------------------------------

    [Fact]
    public void EmittedModify_CarriesTheExistingMetadata_FromTheLastNotification()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var a = WriteFile("Report.TXT", "a");
        var before = DateTimeOffset.UtcNow;

        Notify(a, "modify");
        File.WriteAllText(a, "abcdef");
        Notify(a, "modify");
        _watcher.Dispose();

        var e = Assert.Single(Queued());
        Assert.Equal("modify", e.EventType);
        Assert.Equal(a, e.FilePath);
        Assert.Equal("Report.TXT", e.FileName);
        Assert.Equal("txt", e.Extension);
        Assert.Equal("documents", e.LocationType);
        Assert.Equal(6, e.FileSizeBytes);            // the settled size, from the last notification
        Assert.Equal(Alice, e.UserName);
        Assert.Null(e.OldPath);
        Assert.True(DateTimeOffset.Parse(e.OccurredAt) >= before);
    }

    [Fact]
    public void TimerPath_SingleNotification_IsQueuedWithUserAndNoOldPath()
    {
        var a = WriteFile("a.txt");

        Notify(a, "modify");
        WaitForEmitted();

        var e = Assert.Single(Queued());
        Assert.Equal("modify", e.EventType);
        Assert.Equal(Alice, e.UserName);
        Assert.Null(e.OldPath);
        Assert.Equal(0, _watcher.PendingModifyCount);
    }

    [Fact]
    public void ContinuousWrites_AreEmittedByTheMaxWait_NotHeldForever()
    {
        _watcher.ModifyDebounceWindow = Wide;                        // would hold 30s on its own...
        _watcher.ModifyDebounceMaxWait = TimeSpan.FromMilliseconds(300); // ...but the burst is capped
        var a = WriteFile("app.log");

        Notify(a, "modify");

        Assert.True(_emitted.Wait(TimeSpan.FromSeconds(10)), "The max-wait cap did not emit the pending modify.");
        Assert.Equal("modify", Assert.Single(Queued()).EventType);
    }

    // --- concurrency ----------------------------------------------------------

    [Fact]
    public void ConcurrentNotifications_AcrossFiles_OneEventPerFile()
    {
        _watcher.ModifyDebounceWindow = Wide;
        var files = Enumerable.Range(0, 5).Select(i => WriteFile($"f{i}.txt")).ToArray();

        Parallel.For(0, 400, new ParallelOptions { MaxDegreeOfParallelism = 8 }, i => Notify(files[i % files.Length], "modify"));

        Assert.Equal(5, _watcher.PendingModifyCount);
        _watcher.Dispose();
        var events = Queued();
        Assert.Equal(5, events.Count);
        Assert.Equal(files.OrderBy(p => p), events.Select(e => e.FilePath).OrderBy(p => p));
    }

    // --- shutdown -------------------------------------------------------------

    [Fact]
    public void Dispose_QueuesPendingModifies_StopsTimers_AndLeavesNoState()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromMilliseconds(300);
        var a = WriteFile("a.txt");

        Notify(a, "modify");
        _watcher.Dispose();

        Assert.Equal(0, _watcher.PendingModifyCount);
        Assert.True(_emitted.Wait(HangSafeguard));
        // Whether the timer or the dispose got there first, it is queued
        // exactly once, and nothing fires after disposal.
        Assert.False(_emitted.Wait(TimeSpan.FromSeconds(1)));
        Assert.Single(Queued());

        // A late notification after disposal is queued directly, never left pending.
        Notify(a, "modify");
        Assert.Equal(0, _watcher.PendingModifyCount);
        Assert.Equal(2, Queued().Count);

        _watcher.Dispose();                          // idempotent
    }
}
