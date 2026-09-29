using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// user_name / old_path on file activity events: set correctly per event
// type, never fabricated, carried through the encrypted queue, serialized
// under the names the manager's /api/agents/file-events route reads, and
// backward compatible with events queued by an older agent build.
public class FileActivityMetadataTests : IDisposable
{
    private const string Alice = @"CONTOSO\alice";

    private readonly string _tempDir;
    private readonly string _watchedDir;
    private readonly FileEventQueue _queue;
    private readonly FileActivityWatcher _watcher;
    private readonly Dictionary<string, FileSystemWatcher> _realWatchers = new();

    public FileActivityMetadataTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpFileMetaTests_" + Guid.NewGuid());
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
    }

    public void Dispose()
    {
        foreach (var w in _realWatchers.Values) w.Dispose();
        _watcher.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    private string WriteFile(string relativePath, string content = "hello")
    {
        var path = Path.Combine(_watchedDir, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content);
        return path;
    }

    private static FileSystemEventArgs FsArgs(WatcherChangeTypes changeType, string path) =>
        new(changeType, Path.GetDirectoryName(path)!, Path.GetFileName(path));

    // --- per-event-type fields (synthetic Windows notifications) ----------

    [Fact]
    public void Create_HasPathAndUser_AndNoOldPath()
    {
        var path = WriteFile("report.docx");

        _watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "desktop", Alice);

        var e = Assert.Single(_queue.PeekBatch(10));
        Assert.Equal("create", e.EventType);
        Assert.Equal(path, e.FilePath);
        Assert.Equal(Alice, e.UserName);
        Assert.Null(e.OldPath);
    }

    [Fact]
    public void Modify_HasUser_AndNoOldPath()
    {
        var path = WriteFile("report.docx");
        var emitted = new SemaphoreSlim(0);
        _watcher.DebouncedEventEmitted = _ => emitted.Release();

        _watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Changed, path), "modify", "documents", Alice);

        // modify events are debounced (see FileModifyDebounceTests): wait for
        // the watcher's own "queued" signal, not a duration.
        Assert.True(emitted.Wait(TimeSpan.FromSeconds(30)));
        var e = Assert.Single(_queue.PeekBatch(10));
        Assert.Equal("modify", e.EventType);
        Assert.Equal(Alice, e.UserName);
        Assert.Null(e.OldPath);
    }

    [Fact]
    public void Delete_HasPathAndUser_AndNoOldPath()
    {
        var path = Path.Combine(_watchedDir, "gone.xlsx"); // already deleted

        _watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Deleted, path), "delete", "downloads", Alice);

        var e = Assert.Single(_queue.PeekBatch(10));
        Assert.Equal("delete", e.EventType);
        Assert.Equal(path, e.FilePath);
        Assert.Equal(Alice, e.UserName);
        Assert.Null(e.OldPath);
    }

    [Fact]
    public void Rename_SameFolder_HasOldPathNewPathAndUser()
    {
        var oldPath = Path.Combine(_watchedDir, "draft.docx");
        var newPath = WriteFile("final.docx");
        var args = new RenamedEventArgs(WatcherChangeTypes.Renamed, _watchedDir, "final.docx", "draft.docx");

        _watcher.OnRenamed(args, "desktop", Alice);

        var e = Assert.Single(_queue.PeekBatch(10));
        Assert.Equal("rename", e.EventType);
        Assert.Equal(oldPath, e.OldPath);
        Assert.Equal(newPath, e.FilePath);
        Assert.Equal("final.docx", e.FileName);
        Assert.Equal(Alice, e.UserName);
    }

    [Fact]
    public void RenamedEventAcrossFolders_IsMove_WithOldAndDestinationPaths()
    {
        var newPath = WriteFile(Path.Combine("archive", "report.docx"));
        var args = new RenamedEventArgs(
            WatcherChangeTypes.Renamed, _watchedDir, Path.Combine("archive", "report.docx"), "report.docx");

        _watcher.OnRenamed(args, "desktop", Alice);

        var e = Assert.Single(_queue.PeekBatch(10));
        Assert.Equal("move", e.EventType);
        Assert.Equal(Path.Combine(_watchedDir, "report.docx"), e.OldPath);
        Assert.Equal(newPath, e.FilePath);
        Assert.Equal(Alice, e.UserName);
    }

    [Fact]
    public void NoConsoleUser_UserIsNull_NotFabricated()
    {
        var path = WriteFile("x.txt");

        _watcher.OnFsEvent(FsArgs(WatcherChangeTypes.Created, path), "create", "usb", userName: null);

        Assert.Null(Assert.Single(_queue.PeekBatch(10)).UserName);
    }

    // --- real FileSystemWatcher, end to end into the encrypted queue -------

    private List<FileEventItem> WaitForEvents(int atLeast)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        List<FileEventItem> events;
        do
        {
            Thread.Sleep(100);
            events = _queue.PeekBatch(100);
        } while (events.Count < atLeast && DateTime.UtcNow < deadline);
        Thread.Sleep(300); // let any trailing notifications land
        return _queue.PeekBatch(100);
    }

    [Fact]
    public void RealWatcher_SameFolderRename_RecordsRenameWithOldPathAndCapturedUser()
    {
        var oldPath = WriteFile("q3-draft.txt");
        var newPath = Path.Combine(_watchedDir, "q3-final.txt");
        _watcher.TryAddWatcher(_realWatchers, _watchedDir, "desktop", () => Alice);

        File.Move(oldPath, newPath);

        var rename = Assert.Single(WaitForEvents(1), e => e.EventType == "rename");
        Assert.Equal(oldPath, rename.OldPath);
        Assert.Equal(newPath, rename.FilePath);
        Assert.Equal(Alice, rename.UserName);
    }

    [Fact]
    public void RealWatcher_MoveToAnotherFolder_IsReportedByWindowsAsDeletePlusCreate_WithNoInventedOldPath()
    {
        // Documents actual Windows behavior this feature must not paper
        // over: a cross-folder move -- even inside one watched root --
        // is not a Renamed notification, so there is no old path to give.
        var oldPath = WriteFile("plan.txt");
        Directory.CreateDirectory(Path.Combine(_watchedDir, "archive"));
        var newPath = Path.Combine(_watchedDir, "archive", "plan.txt");
        _watcher.TryAddWatcher(_realWatchers, _watchedDir, "desktop", () => Alice);

        File.Move(oldPath, newPath);

        var events = WaitForEvents(2);
        var delete = Assert.Single(events, e => e.EventType == "delete");
        var create = Assert.Single(events, e => e.EventType == "create");
        Assert.Equal(oldPath, delete.FilePath);
        Assert.Equal(newPath, create.FilePath);
        Assert.All(events, e => Assert.Null(e.OldPath));
        Assert.All(events, e => Assert.Equal(Alice, e.UserName));
    }

    // --- serialization / queue compatibility -------------------------------

    [Fact]
    public void Serialization_UsesTheWireNamesTheManagerRouteReads()
    {
        var item = new FileEventItem("rename", @"C:\b.txt", "b.txt", "txt", "desktop", 1, "2026-01-01T00:00:00Z",
            OldPath: @"C:\a.txt", UserName: Alice);

        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(item));

        Assert.Equal(@"C:\a.txt", doc.RootElement.GetProperty("old_path").GetString());
        Assert.Equal(Alice, doc.RootElement.GetProperty("user_name").GetString());
    }

    [Fact]
    public async Task UploadBody_AsBuiltByManagerApiClient_CarriesBothFieldsUnderSnakeCaseNames()
    {
        // ManagerApiClient.UploadFileEventsAsync sends JsonContent.Create(request),
        // i.e. the web (camelCase) defaults -- prove the explicit
        // JsonPropertyName attributes still win on that exact path.
        var request = new FileEventBatchRequest(new List<FileEventItem>
        {
            new("rename", @"C:\b.txt", "b.txt", "txt", "desktop", 1, "2026-01-01T00:00:00Z",
                OldPath: @"C:\a.txt", UserName: Alice),
        });

        var body = await System.Net.Http.Json.JsonContent.Create(request).ReadAsStringAsync();
        using var doc = JsonDocument.Parse(body);
        var evt = doc.RootElement.GetProperty("events")[0];

        Assert.Equal(@"C:\a.txt", evt.GetProperty("old_path").GetString());
        Assert.Equal(Alice, evt.GetProperty("user_name").GetString());
        Assert.False(evt.TryGetProperty("oldPath", out _));
    }

    [Fact]
    public void OldAgentPayload_WithoutNewFields_DeserializesWithNulls()
    {
        const string legacyJson =
            "{\"event_type\":\"rename\",\"file_path\":\"C:\\\\b.txt\",\"file_name\":\"b.txt\",\"extension\":\"txt\"," +
            "\"location_type\":\"desktop\",\"file_size_bytes\":5,\"occurred_at\":\"2026-01-01T00:00:00Z\"}";

        var item = JsonSerializer.Deserialize<FileEventItem>(legacyJson)!;

        Assert.Equal("rename", item.EventType);
        Assert.Null(item.OldPath);
        Assert.Null(item.UserName);
    }

    [Fact]
    public void OldAgentQueueFile_PlaintextLegacyLines_MigrateAndDrainWithNulls()
    {
        // A queue left on disk by a build from before both encryption and
        // these fields existed.
        File.WriteAllText(Path.Combine(_tempDir, "file-events-queue.jsonl"),
            "{\"event_type\":\"create\",\"file_path\":\"C:\\\\a.txt\",\"file_name\":\"a.txt\",\"extension\":\"txt\"," +
            "\"location_type\":\"desktop\",\"file_size_bytes\":1,\"occurred_at\":\"2026-01-01T00:00:00Z\"}" + Environment.NewLine);

        var e = Assert.Single(new FileEventQueue(_tempDir).PeekBatch(10));

        Assert.Equal(@"C:\a.txt", e.FilePath);
        Assert.Null(e.OldPath);
        Assert.Null(e.UserName);
    }

    [Fact]
    public void QueuedFields_SurviveEncryptionAndRestart()
    {
        _queue.Enqueue(new FileEventItem("rename", @"C:\b.txt", "b.txt", "txt", "desktop", 1, "2026-01-01T00:00:00Z",
            OldPath: @"C:\a.txt", UserName: Alice));

        var raw = File.ReadAllText(Path.Combine(_tempDir, "file-events-queue.jsonl"));
        Assert.DoesNotContain("alice", raw, StringComparison.OrdinalIgnoreCase);

        var restarted = new FileEventQueue(_tempDir, new DpapiSecureFileStore(new DpapiEncryptionService()));
        var e = Assert.Single(restarted.PeekBatch(10));
        Assert.Equal(@"C:\a.txt", e.OldPath);
        Assert.Equal(Alice, e.UserName);
    }
}
