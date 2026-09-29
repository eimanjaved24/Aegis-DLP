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

// detected_file_type on file activity events: taken alongside file_hash
// (create, settled modify/deferred create, rename/move; never a delete),
// kept separate from the extension, and carried through the encrypted queue
// and the upload body.
public class FileTypeEventTests : IDisposable
{
    private const string Alice = @"CONTOSO\alice";

    private readonly string _tempDir;
    private readonly string _watchedDir;
    private readonly FileEventQueue _queue;
    private readonly AgentOptions _options = new() { ManagerBaseUrl = "http://manager.test" };
    private readonly FileActivityWatcher _watcher;

    public FileTypeEventTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpFileTypeEvents_" + Guid.NewGuid());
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
    }

    public void Dispose()
    {
        _watcher.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    private string Path_(string name) => Path.Combine(_watchedDir, name);

    private void Notify(string path, string eventType)
    {
        var change = eventType switch { "create" => WatcherChangeTypes.Created, "delete" => WatcherChangeTypes.Deleted, _ => WatcherChangeTypes.Changed };
        _watcher.OnFsEvent(new FileSystemEventArgs(change, Path.GetDirectoryName(path)!, Path.GetFileName(path)), eventType, "desktop", Alice);
    }

    private List<FileEventItem> Queued() => _queue.PeekBatch(100);

    private static string System32(string file) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), file);

    [Fact]
    public void Create_RecordsTheDetectedType_AlongsideTheUnchangedExtension()
    {
        var path = Path_("notes.txt");
        File.WriteAllText(path, "plain meeting notes\n");

        Notify(path, "create");

        var e = Assert.Single(Queued());
        Assert.Equal("txt", e.Extension);
        Assert.Equal("text", e.DetectedFileType);
    }

    [Fact]
    public void RenamedExecutable_ExtensionTxt_DetectedExe()
    {
        var path = Path_("report.txt");
        File.Copy(System32("notepad.exe"), path);

        Notify(path, "create");

        var e = Assert.Single(Queued());
        Assert.Equal("txt", e.Extension);
        Assert.Equal("exe", e.DetectedFileType);
        Assert.NotNull(e.FileHash);
    }

    [Fact]
    public void Delete_HasNoDetectedType()
    {
        Notify(Path_("gone.pdf"), "delete");
        Assert.Null(Assert.Single(Queued()).DetectedFileType);
    }

    [Fact]
    public void Rename_CarriesTheDetectedType()
    {
        var newPath = Path_("final.pdf");
        File.WriteAllBytes(newPath, Encoding.ASCII.GetBytes("%PDF-1.7\n%%EOF\n"));

        _watcher.OnRenamed(new RenamedEventArgs(WatcherChangeTypes.Renamed, _watchedDir, "final.pdf", "draft.tmp"), "desktop", Alice);

        var e = Assert.Single(Queued());
        Assert.Equal("rename", e.EventType);
        Assert.Equal("pdf", e.DetectedFileType);
    }

    [Fact]
    public void SettledModify_ReflectsTheContentAsItSettled()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = Path_("data.bin");
        File.WriteAllText(path, "starts as text");
        Notify(path, "modify");
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes("%PDF-1.7\n%%EOF\n")); // overwritten before it settles
        Notify(path, "modify");

        _watcher.Dispose();

        Assert.Equal("pdf", Assert.Single(Queued()).DetectedFileType);
    }

    [Fact]
    public void DeferredCreate_IsTypedWhenItSettles()
    {
        _watcher.ModifyDebounceWindow = TimeSpan.FromSeconds(30);
        var path = Path_("copying.csv");
        File.WriteAllText(path, "a,b\n1,2\n");
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            Notify(path, "create"); // locked: neither hash nor type readable yet
        }
        _watcher.Dispose();

        var e = Assert.Single(Queued());
        Assert.Equal("create", e.EventType);
        Assert.Equal("csv", e.DetectedFileType);
    }

    [Fact]
    public void FileOverTheHashingLimit_HasNoHash_ButIsStillTyped()
    {
        _options.FileHashMaxFileSizeBytes = 4;
        var path = Path_("scan.pdf");
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes("%PDF-1.7\n" + new string('x', 100)));

        Notify(path, "create");

        var e = Assert.Single(Queued());
        Assert.Null(e.FileHash);
        Assert.Equal("pdf", e.DetectedFileType);
    }

    [Fact]
    public async Task DetectedType_SurvivesTheEncryptedQueue_AndTheUploadBody()
    {
        var path = Path_("report.txt");
        File.Copy(System32("notepad.exe"), path);
        Notify(path, "create");

        var raw = File.ReadAllText(Path.Combine(_tempDir, "file-events-queue.jsonl"));
        Assert.DoesNotContain("detected_file_type", raw); // encrypted at rest
        var restarted = Assert.Single(new FileEventQueue(_tempDir).PeekBatch(10));
        Assert.Equal("exe", restarted.DetectedFileType);

        var handler = new CapturingHandler();
        var client = new ManagerApiClient(new HttpClient(handler), new TestOptionsMonitor<AgentOptions>(_options));
        await client.UploadFileEventsAsync("edlp_test", new FileEventBatchRequest(new List<FileEventItem> { restarted }), CancellationToken.None);
        using var doc = JsonDocument.Parse(handler.Body!);
        var evt = doc.RootElement.GetProperty("events")[0];
        Assert.Equal("exe", evt.GetProperty("detected_file_type").GetString());
        Assert.Equal("txt", evt.GetProperty("extension").GetString());
    }

    [Fact]
    public void EventQueuedByAnOlderAgent_WithoutDetectedType_StillDrains_AsNull()
    {
        var oldLine = Encoding.UTF8.GetBytes(
            "{\"event_type\":\"create\",\"file_path\":\"C:\\\\a.txt\",\"file_name\":\"a.txt\",\"extension\":\"txt\"," +
            "\"location_type\":\"desktop\",\"file_size_bytes\":1,\"occurred_at\":\"2026-01-01T00:00:00Z\"," +
            "\"file_hash\":\"b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9\"}");
        new DpapiSecureFileStore(new DpapiEncryptionService()).AppendEncryptedLine(Path.Combine(_tempDir, "file-events-queue.jsonl"), oldLine);

        var e = Assert.Single(new FileEventQueue(_tempDir).PeekBatch(10));
        Assert.Null(e.DetectedFileType);
        Assert.NotNull(e.FileHash);
    }

    private sealed class CapturingHandler : HttpMessageHandler
    {
        public string? Body { get; private set; }
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Body = await request.Content!.ReadAsStringAsync(ct);
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{\"ok\":true,\"inserted\":1}", Encoding.UTF8, "application/json") };
        }
    }
}
