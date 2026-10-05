using System.Net;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// file_hash on file activity events: SHA-256 of the actual file bytes, set
// per event type (create/modify/rename yes, delete never), computed once per
// debounced modify, null -- with the event still recorded -- whenever the
// file can't be hashed, and carried intact through the encrypted queue and
// the upload body the manager reads.
public class FileHashEventTests : IDisposable
{
    private const string Alice = @"CONTOSO\alice";
    private const string HelloWorldSha256 = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";

    private readonly string _tempDir;
    private readonly string _watchedDir;
    private readonly FileEventQueue _queue;
    private readonly AgentOptions _options = new() { ManagerBaseUrl = "http://manager.test" };
    private readonly FileActivityWatcher _watcher;
    private readonly SemaphoreSlim _emitted = new(0);
    private readonly Dictionary<string, FileSystemWatcher> _realWatchers = new();
    private int _hashCalls;

    public FileHashEventTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpFileHash_" + Guid.NewGuid());
        _watchedDir = Path.Combine(_tempDir, "watched");
        Directory.CreateDirectory(_watchedDir);

        _queue = new FileEventQueue(_tempDir);
        var optionsMonitor = new TestOptionsMonitor<AgentOptions>(_options);
        _watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance,
            new ManagerApiClient(new HttpClient(), optionsMonitor),
            new ConfigStore(_tempDir),
            _queue,
            new PolicyStore(_tempDir),
            new PiiScanEventQueue(_tempDir),
            optionsMonitor);
        _watcher.DebouncedEventEmitted = _ => _emitted.Release();

        // Count real hashing calls without changing what they compute.
        var real = _watcher.FileHasher;
        _watcher.FileHasher = path => { Interlocked.Increment(ref _hashCalls); return real(path); };
    }

    public void Dispose()
    {
        foreach (var w in _realWatchers.Values) w.Dispose();
        _watcher.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    private string WriteFile(string name, string content)
    {
        var path = Path.Combine(_watchedDir, name);
        File.WriteAllText(path, content); // UTF-8 without BOM
        return path;
    }

    private static string Sha256Hex(string content) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();

    private void Notify(string path, string eventType)
    {
        var change = eventType switch { "create" => WatcherChangeTypes.Created, "delete" => WatcherChangeTypes.Deleted, _ => WatcherChangeTypes.Changed };
        _watcher.OnFsEvent(new FileSystemEventArgs(change, Path.GetDirectoryName(path)!, Path.GetFileName(path)), eventType, "desktop", Alice);
    }

    private List<FileEventItem> Queued() => _queue.PeekBatch(100);

    // --- per event type ------------------------------------------------------

    [Fact]
    public void Create_KnownContents_CarriesTheIndependentlyKnownDigest()
    {
        var path = WriteFile("hello.txt", "hello world");

        Notify(path, "create");

        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Equal(HelloWorldSha256, e.FileHash);
    }

    [Fact]
    public void IdenticalContents_SameHash_DifferentContents_DifferentHash()
    {
        var a = WriteFile("a.txt", "quarterly figures");
        var b = WriteFile("b.txt", "quarterly figures");
        var c = WriteFile("c.txt", "quarterly figures v2");

        Notify(a, "create");
        Notify(b, "create");
        Notify(c, "create");

        var hashes = Queued().Select(e => e.FileHash).ToList();
        Assert.Equal(hashes[0], hashes[1]);
        Assert.NotEqual(hashes[0], hashes[2]);
        Assert.Equal(Sha256Hex("quarterly figures"), hashes[0]);
    }

    [Fact]
    public void Modify_HashesTheNewContents_WhichDifferFromTheCreateHash()
    {
        var path = WriteFile("doc.txt", "version one");
        Notify(path, "create");

        File.WriteAllText(path, "version two");
        Notify(path, "modify");
        Assert.True(_emitted.Wait(TimeSpan.FromSeconds(30)));

        var events = Queued();
        Assert.Equal(new[] { "create", "modify" }, events.Select(e => e.EventType));
        Assert.Equal(Sha256Hex("version one"), events[0].FileHash);
        Assert.Equal(Sha256Hex("version two"), events[1].FileHash);
        Assert.NotEqual(events[0].FileHash, events[1].FileHash);
    }

    [Fact]
    public void ModifyBurst_IsHashedOnce_AtItsFinalState()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30); // nothing fires mid-test
        var path = WriteFile("burst.txt", "a");

        Notify(path, "modify");
        File.WriteAllText(path, "ab");
        Notify(path, "modify");
        File.WriteAllText(path, "abc");
        Notify(path, "modify");
        Notify(path, "modify");

        Assert.Equal(0, _hashCalls);                 // no hashing per raw notification
        _watcher.Dispose();                          // emits the settled event

        Assert.Equal(1, _hashCalls);
        Assert.Equal(Sha256Hex("abc"), Assert.Single(Queued()).FileHash);
    }

    [Fact]
    public void Delete_NeverCarriesAHash_AndNeverTriesToComputeOne()
    {
        var path = Path.Combine(_watchedDir, "gone.txt");

        Notify(path, "delete");

        Assert.Null(Assert.Single(Queued()).FileHash);
        Assert.Equal(0, _hashCalls);
    }

    [Fact]
    public void ModifyFlushedByDelete_HasNoHash_BecauseTheFileIsGone()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = WriteFile("temp.txt", "draft");

        Notify(path, "modify");
        File.Delete(path);
        Notify(path, "delete");

        var events = Queued();
        Assert.Equal(new[] { "modify", "delete" }, events.Select(e => e.EventType));
        Assert.All(events, e => Assert.Null(e.FileHash)); // no invented or stale value
    }

    [Fact]
    public void Rename_CarriesTheSameHashAsItsUnchangedContents()
    {
        var oldPath = WriteFile("draft.txt", "hello world");
        Notify(oldPath, "create");
        var newPath = Path.Combine(_watchedDir, "final.txt");
        File.Move(oldPath, newPath);

        _watcher.OnRenamed(new RenamedEventArgs(WatcherChangeTypes.Renamed, _watchedDir, "final.txt", "draft.txt"), "desktop", Alice);

        var events = Queued();
        Assert.Equal("rename", events[1].EventType);
        Assert.Equal(HelloWorldSha256, events[1].FileHash);
        Assert.Equal(events[0].FileHash, events[1].FileHash);
    }

    [Fact]
    public void Move_AcrossFolders_HashesTheDestination()
    {
        var oldPath = WriteFile("report.txt", "hello world");
        var sub = Directory.CreateDirectory(Path.Combine(_watchedDir, "archive")).FullName;
        var newPath = Path.Combine(sub, "report.txt");
        File.Move(oldPath, newPath);

        _watcher.OnRenamed(new RenamedEventArgs(WatcherChangeTypes.Renamed, _watchedDir, @"archive\report.txt", "report.txt"), "desktop", Alice);

        var e = Assert.Single(Queued());
        Assert.Equal("move", e.EventType);
        Assert.Equal(HelloWorldSha256, e.FileHash);
    }

    // Copy detection (migration 0027) runs in the database and relies on
    // exactly this: when a small file is copied, the agent's create event
    // for the copy carries the same hash as the source's own events.
    // (Large copies can still be locked by the copy engine when the create
    // is recorded -- then its hash is null and it stays a create; see the
    // migration header.)
    [Fact]
    public void RealWatcher_SmallCopy_CreateEventCarriesTheSourceHash()
    {
        var docs = Directory.CreateDirectory(Path.Combine(_watchedDir, "Documents")).FullName;
        var desktop = Directory.CreateDirectory(Path.Combine(_watchedDir, "Desktop")).FullName;
        _watcher.TryAddWatcher(_realWatchers, _watchedDir, "desktop", () => Alice);
        var content = new byte[64 * 1024];
        new Random(42).NextBytes(content);
        var source = Path.Combine(docs, "report.bin");
        File.WriteAllBytes(source, content);
        var sourceCreate = WaitForCreate(source);

        var copy = Path.Combine(desktop, "report.bin");
        File.Copy(source, copy);
        var copyCreate = WaitForCreate(copy);

        var expected = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(content)).ToLowerInvariant();
        Assert.Equal(expected, sourceCreate.FileHash);
        Assert.Equal(expected, copyCreate.FileHash);
        Assert.Equal("create", copyCreate.EventType); // the agent never claims a copy itself
        Assert.Null(copyCreate.OldPath);
    }

    // Move detection (migration 0028) runs in the database and relies on
    // exactly this: Windows reports a cross-folder move as delete(old) then
    // create(new), and the agent queues them in that order with the new
    // file's hash equal to the one recorded for the old path -- surviving
    // the encrypted queue and a restart.
    [Fact]
    public void RealWatcher_CrossFolderMove_QueuesDeleteThenCreate_WithTheOriginsHash()
    {
        var docs = Directory.CreateDirectory(Path.Combine(_watchedDir, "Documents")).FullName;
        var desktop = Directory.CreateDirectory(Path.Combine(_watchedDir, "Desktop")).FullName;
        _watcher.TryAddWatcher(_realWatchers, _watchedDir, "desktop", () => Alice);
        var content = new byte[64 * 1024];
        new Random(7).NextBytes(content);
        var origin = Path.Combine(docs, "report.bin");
        File.WriteAllBytes(origin, content);
        var originCreate = WaitForCreate(origin);

        var destination = Path.Combine(desktop, "report.bin");
        File.Move(origin, destination);
        var destinationCreate = WaitForCreate(destination);

        var restarted = new FileEventQueue(_tempDir).PeekBatch(100);
        var delete = Assert.Single(restarted, e => e.EventType == "delete" && e.FilePath == origin);
        var create = Assert.Single(restarted, e => e.EventType == "create" && e.FilePath == destination);
        Assert.True(restarted.IndexOf(delete) < restarted.IndexOf(create), "delete must be queued before the create");
        Assert.Null(delete.FileHash);
        Assert.NotNull(originCreate.FileHash);
        Assert.Equal(originCreate.FileHash, destinationCreate.FileHash);
        Assert.Equal(originCreate.FileHash, create.FileHash);
        Assert.Null(create.OldPath); // correlation is the database's job
    }

    // Polls for a real watcher's create event; the limit is only a hang safeguard.
    private FileEventItem WaitForCreate(string path)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (true)
        {
            var e = Queued().FirstOrDefault(x => x.EventType == "create" && x.FilePath == path);
            if (e is not null) return e;
            Assert.True(DateTime.UtcNow < deadline, $"No create event for {path}.");
            Thread.Sleep(50);
        }
    }

    // --- hashing failures never cost the event ------------------------------

    [Fact]
    public void FileStillLockedWhenItSettles_CreateStillRecorded_WithNullHash()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30); // nothing fires mid-test
        var path = WriteFile("locked.txt", "hello world");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Notify(path, "create");
            Assert.Empty(Queued());                  // deferred: hash failed, file still there
            _watcher.Dispose();                      // settles while still locked
        }

        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Null(e.FileHash);                     // never a guess
    }

    // --- deferred create (a file still being written when created) --------

    [Fact]
    public void CreateWhileStillBeingWritten_IsHashedOnceMoreWhenItSettles()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = WriteFile("copying.txt", "hello world");
        var writer = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None); // e.g. a copy engine

        Notify(path, "create");
        Assert.Empty(Queued());
        Assert.Equal(1, _watcher.PendingModifyCount);
        writer.Dispose();                            // the copy finishes
        _watcher.Dispose();                          // the burst settles

        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Equal(HelloWorldSha256, e.FileHash);
        Assert.Equal(11, e.FileSizeBytes);
        Assert.Equal(2, _hashCalls);                 // the failed attempt + exactly one at settle
    }

    [Fact]
    public void DeferredCreate_AndItsModifies_BecomeCreateThenModify_SharingOneSettleHash()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = WriteFile("copying.txt", "hello world");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Notify(path, "create");
            Notify(path, "modify");
            Notify(path, "modify");
        }
        _watcher.Dispose();

        var events = Queued();
        Assert.Equal(new[] { "create", "modify" }, events.Select(e => e.EventType));
        Assert.All(events, e => Assert.Equal(HelloWorldSha256, e.FileHash));
        Assert.Equal(2, _hashCalls);                 // not one per notification, not one per event
    }

    [Fact]
    public void DeferredCreate_ViaTheRealTimer_IsQueuedOnceSettled()
    {
        var path = WriteFile("copying.txt", "hello world");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Notify(path, "create");
        }

        Assert.True(_emitted.Wait(TimeSpan.FromSeconds(30)));
        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Equal(HelloWorldSha256, e.FileHash);
    }

    [Fact]
    public void DeferredCreate_FlushedByADelete_KeepsOrder_AndHasNoHash()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = WriteFile("temp.txt", "hello world");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Notify(path, "create");
        }
        File.Delete(path);
        Notify(path, "delete");

        var events = Queued();
        Assert.Equal(new[] { "create", "delete" }, events.Select(e => e.EventType));
        Assert.All(events, e => Assert.Null(e.FileHash));
        Assert.Equal(0, _watcher.PendingModifyCount);
    }

    [Fact]
    public void FileGoneBeforeHashing_EventStillRecorded_WithNullHash()
    {
        Notify(Path.Combine(_watchedDir, "vanished.txt"), "create");

        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Null(e.FileHash);
        Assert.Null(e.FileSizeBytes);
    }

    [Fact]
    public void FileOverTheConfiguredLimit_EventStillRecorded_WithNullHash()
    {
        _options.FileHashMaxFileSizeBytes = 4;
        var path = WriteFile("big.txt", "hello world");

        Notify(path, "create");

        var e = Assert.Single(Queued());
        Assert.Equal(11, e.FileSizeBytes);
        Assert.Null(e.FileHash);
    }

    [Fact]
    public void HasherThatThrows_EventStillRecorded_WithNullHash()
    {
        _watcher.FileHasher = _ => throw new InvalidOperationException("boom");
        var path = WriteFile("x.txt", "hello world");

        Notify(path, "create");
        _watcher.Dispose(); // the failed hash defers the create once; settle it

        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Null(e.FileHash);
    }

    // --- persistence and transport ----------------------------------------------

    [Fact]
    public void Hash_SurvivesTheEncryptedQueue_AndARestart_WithoutAppearingInPlaintext()
    {
        var path = WriteFile("hello.txt", "hello world");
        Notify(path, "create");

        var raw = File.ReadAllText(Path.Combine(_tempDir, "file-events-queue.jsonl"));
        Assert.DoesNotContain(HelloWorldSha256, raw);

        var restarted = new FileEventQueue(_tempDir);
        Assert.Equal(HelloWorldSha256, Assert.Single(restarted.PeekBatch(10)).FileHash);
    }

    [Fact]
    public void EventQueuedByAnOlderAgent_WithoutFileHash_StillDrains_AsNull()
    {
        var oldLine = Encoding.UTF8.GetBytes(
            "{\"event_type\":\"create\",\"file_path\":\"C:\\\\a.txt\",\"file_name\":\"a.txt\",\"extension\":\"txt\"," +
            "\"location_type\":\"desktop\",\"file_size_bytes\":1,\"occurred_at\":\"2026-01-01T00:00:00Z\",\"user_name\":\"CONTOSO\\\\alice\"}");
        new DpapiSecureFileStore(new DpapiEncryptionService()).AppendEncryptedLine(Path.Combine(_tempDir, "file-events-queue.jsonl"), oldLine);

        var e = Assert.Single(new FileEventQueue(_tempDir).PeekBatch(10));
        Assert.Null(e.FileHash);
        Assert.Equal(Alice, e.UserName);
    }

    // --- hash_skip_reason and file_created_at (migration 0032) -----------------

    [Fact]
    public void HashedEvent_HasNoSkipReason()
    {
        Notify(WriteFile("hello.txt", "hello world"), "create");

        var e = Assert.Single(Queued());
        Assert.Equal(HelloWorldSha256, e.FileHash);
        Assert.Null(e.HashSkipReason);
    }

    [Fact]
    public void FileGoneBeforeHashing_SkipReasonIsGone()
    {
        Notify(Path.Combine(_watchedDir, "vanished.txt"), "create");

        var e = Assert.Single(Queued());
        Assert.Null(e.FileHash);
        Assert.Equal(HashSkipCodes.Gone, e.HashSkipReason);
        Assert.Null(e.FileCreatedAt); // nothing to stat either
    }

    [Fact]
    public void FileOverTheLimit_SkipReasonIsTooLarge_AndTheLimitIsUnchanged()
    {
        _options.FileHashMaxFileSizeBytes = 4;
        Notify(WriteFile("big.txt", "hello world"), "create");

        var e = Assert.Single(Queued());
        Assert.Null(e.FileHash);
        Assert.Equal(HashSkipCodes.TooLarge, e.HashSkipReason);
        Assert.Equal(100L * 1024 * 1024, new AgentOptions().FileHashMaxFileSizeBytes);
    }

    [Fact]
    public void FileStillLockedWhenItSettles_SkipReasonIsLocked()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = WriteFile("locked.txt", "hello world");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Notify(path, "create");
            _watcher.Dispose();
        }

        var e = Assert.Single(Queued());
        Assert.Null(e.FileHash);
        Assert.Equal(HashSkipCodes.Locked, e.HashSkipReason);
    }

    [Fact]
    public void HasherThatThrows_SkipReasonIsError()
    {
        _watcher.FileHasher = _ => throw new InvalidOperationException("boom");
        Notify(WriteFile("x.txt", "hello world"), "create");
        _watcher.Dispose();

        Assert.Equal(HashSkipCodes.Error, Assert.Single(Queued()).HashSkipReason);
    }

    [Fact]
    public void Delete_HasNeitherSkipReasonNorCreationTime()
    {
        Notify(Path.Combine(_watchedDir, "gone.txt"), "delete");

        var e = Assert.Single(Queued());
        Assert.Null(e.HashSkipReason);
        Assert.Null(e.FileCreatedAt);
    }

    [Fact]
    public void Create_CarriesTheFilesOwnCreationTime()
    {
        var path = WriteFile("doc.txt", "hello world");
        var created = new DateTime(2025, 3, 4, 5, 6, 7, DateTimeKind.Utc);
        File.SetCreationTimeUtc(path, created);

        Notify(path, "create");

        var e = Assert.Single(Queued());
        Assert.Equal(created, DateTimeOffset.Parse(e.FileCreatedAt!).UtcDateTime);
    }

    [Fact]
    public void RealMove_KeepsTheCreationTime_RealCopy_GetsAFreshOne()
    {
        var source = WriteFile("report.txt", "hello world");
        var old = DateTime.UtcNow.AddDays(-30);
        File.SetCreationTimeUtc(source, old);
        var otherDir = Directory.CreateDirectory(Path.Combine(_tempDir, "other")).FullName;
        var copied = Path.Combine(otherDir, "copy.txt");
        var moved = Path.Combine(otherDir, "report.txt");

        File.Copy(source, copied);
        File.Move(source, moved);
        Notify(copied, "create");
        Notify(moved, "create");

        var events = Queued();
        var copyCreated = DateTimeOffset.Parse(events[0].FileCreatedAt!).UtcDateTime;
        var moveCreated = DateTimeOffset.Parse(events[1].FileCreatedAt!).UtcDateTime;
        Assert.True(copyCreated > DateTime.UtcNow.AddMinutes(-5), $"copy creation time {copyCreated:O} should be fresh");
        Assert.Equal(old, moveCreated, TimeSpan.FromSeconds(1));
    }

    [Fact]
    public async Task UploadBody_CarriesTheNewFieldsUnderTheirWireNames()
    {
        Notify(Path.Combine(_watchedDir, "vanished.txt"), "create");
        Notify(WriteFile("hello.txt", "hello world"), "create");
        var handler = new CapturingHandler();
        var client = new ManagerApiClient(new HttpClient(handler), new TestOptionsMonitor<AgentOptions>(_options));

        await client.UploadFileEventsAsync("edlp_test", new FileEventBatchRequest(_queue.PeekBatch(10)), CancellationToken.None);

        using var doc = JsonDocument.Parse(handler.Body!);
        var events = doc.RootElement.GetProperty("events");
        Assert.Equal("gone", events[0].GetProperty("hash_skip_reason").GetString());
        Assert.False(string.IsNullOrEmpty(events[1].GetProperty("file_created_at").GetString()));
        Assert.Equal(JsonValueKind.Null, events[1].GetProperty("hash_skip_reason").ValueKind);
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public string? Body { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Body = await request.Content!.ReadAsStringAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"ok\":true,\"inserted\":1}", Encoding.UTF8, "application/json"),
            };
        }
    }

    [Fact]
    public async Task UploadBody_FromTheRealClient_CarriesFileHashUnderItsWireName()
    {
        var path = WriteFile("hello.txt", "hello world");
        Notify(path, "create");
        var handler = new CapturingHandler();
        var client = new ManagerApiClient(new HttpClient(handler), new TestOptionsMonitor<AgentOptions>(_options));

        await client.UploadFileEventsAsync("edlp_test", new FileEventBatchRequest(_queue.PeekBatch(10)), CancellationToken.None);

        using var doc = JsonDocument.Parse(handler.Body!);
        var evt = doc.RootElement.GetProperty("events")[0];
        Assert.Equal(HelloWorldSha256, evt.GetProperty("file_hash").GetString());
        Assert.False(evt.TryGetProperty("fileHash", out _));
    }
}
