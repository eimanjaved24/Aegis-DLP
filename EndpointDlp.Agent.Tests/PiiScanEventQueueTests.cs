using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Security;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// PiiScanEventQueue and its flush: encrypted at rest, survives a restart,
// nothing is removed until the manager has acknowledged it, a failed upload
// is retried with the same idempotency keys (event_id -- the manager skips
// rows it already stored, migration 0034), and an unreadable line can
// neither shift what gets removed nor block the queue forever.
public class PiiScanEventQueueTests : IDisposable
{
    private readonly string _tempDir;

    public PiiScanEventQueueTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpPiiQueueTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup */ }
    }

    private string QueuePath => Path.Combine(_tempDir, "pii-scan-events-queue.jsonl");

    private static PiiScanEventItem SampleEvent(string n) => new(
        DetectionType: "email",
        RuleName: null,
        MaskedValue: $"s***@payroll-{n}.contoso.test",
        Confidence: 0.88,
        RiskScore: 88,
        HasChecksum: false,
        ChecksumValid: false,
        FilePath: $@"C:\Users\synthetic\Documents\employee_records_{n}.csv",
        FileName: $"employee_records_{n}.csv",
        Extension: "csv",
        LocationType: "documents",
        PolicyId: "550e8400-e29b-41d4-a716-446655440000",
        OccurredAt: "2026-01-01T00:00:00Z",
        ContentSource: "text",
        ScanTrigger: "on_change",
        EventId: Guid.NewGuid().ToString());

    // --- the queue itself ------------------------------------------------------

    [Fact]
    public void QueuedEvents_AreEncryptedAtRest()
    {
        new PiiScanEventQueue(_tempDir).Enqueue(SampleEvent("1"));

        var raw = File.ReadAllText(QueuePath);
        Assert.DoesNotContain("employee_records_1", raw);
        Assert.DoesNotContain("payroll-1", raw);
        Assert.DoesNotContain("email", raw);
    }

    [Fact]
    public void QueuedEvents_SurviveARestart_WithTheirIdempotencyKey()
    {
        var item = SampleEvent("1");
        new PiiScanEventQueue(_tempDir).Enqueue(item);

        var restarted = new PiiScanEventQueue(_tempDir);

        Assert.Equal(item, Assert.Single(restarted.PeekBatch(10)));
        Assert.Equal(1, restarted.Count());
    }

    [Fact]
    public void PeekBatch_RemovesNothing_UntilRemoveFlushed()
    {
        var queue = new PiiScanEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("1"));
        queue.Enqueue(SampleEvent("2"));

        Assert.Equal(2, queue.PeekBatch(10).Count);
        Assert.Equal(2, queue.PeekBatch(10).Count);

        queue.RemoveFlushed(1);
        Assert.Equal("employee_records_2.csv", Assert.Single(queue.PeekBatch(10)).FileName);
    }

    [Fact]
    public void AnUnreadableLine_IsCountedInLinesRead_SoRemovalStaysAligned()
    {
        var queue = new PiiScanEventQueue(_tempDir);
        queue.Enqueue(SampleEvent("1"));
        // Decrypts fine, but isn't an event (e.g. a write from a future build
        // this one can't parse).
        new DpapiSecureFileStore(new DpapiEncryptionService()).AppendEncryptedLine(QueuePath, Encoding.UTF8.GetBytes("{not json"));
        queue.Enqueue(SampleEvent("3"));
        queue.Enqueue(SampleEvent("4"));

        var batch = queue.PeekBatch(3, out var linesRead);

        Assert.Equal(new[] { "employee_records_1.csv", "employee_records_3.csv" }, batch.Select(e => e.FileName));
        Assert.Equal(3, linesRead);

        // Removing by lines read drops exactly what was covered: event 3 is
        // not left behind to be sent twice, event 4 is not lost.
        queue.RemoveFlushed(linesRead);
        Assert.Equal("employee_records_4.csv", Assert.Single(queue.PeekBatch(10)).FileName);
    }

    // --- the flush (FileActivityWatcher) -----------------------------------------

    private sealed class FakeManager : HttpMessageHandler
    {
        public List<List<JsonElement>> Batches { get; } = new();
        public Queue<HttpStatusCode> ForcedFailures { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.EndsWith("/api/agents/pii-scan-events", request.RequestUri!.AbsolutePath);
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            var events = JsonDocument.Parse(body).RootElement.GetProperty("events").EnumerateArray().Select(e => e.Clone()).ToList();
            Batches.Add(events);
            if (ForcedFailures.Count > 0)
            {
                return new HttpResponseMessage(ForcedFailures.Dequeue());
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { ok = true, inserted = events.Count }) };
        }
    }

    private (FileActivityWatcher Watcher, PiiScanEventQueue Queue, FakeManager Manager) Harness(int batchSize = 2)
    {
        var options = new AgentOptions { ManagerBaseUrl = "http://manager.test", PiiScanBatchSize = batchSize };
        var monitor = new TestOptionsMonitor<AgentOptions>(options);
        var configStore = new ConfigStore(_tempDir);
        configStore.Save(new AgentIdentity("device-1", "token-1", "endpoint-1"));
        var queue = new PiiScanEventQueue(_tempDir);
        var manager = new FakeManager();
        var watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance,
            new ManagerApiClient(new HttpClient(manager), monitor),
            configStore,
            new FileEventQueue(_tempDir),
            new PolicyStore(_tempDir),
            queue,
            monitor);
        return (watcher, queue, manager);
    }

    [Fact]
    public async Task Flush_RemovesEvents_OnlyAfterTheManagerAcknowledges()
    {
        var (watcher, queue, manager) = Harness();
        using var disposeWatcher = watcher;
        queue.Enqueue(SampleEvent("1"));
        queue.Enqueue(SampleEvent("2"));

        await watcher.MaybeFlushPiiScanAsync(CancellationToken.None);

        Assert.Equal(2, Assert.Single(manager.Batches).Count);
        Assert.Equal(0, queue.Count());
    }

    [Fact]
    public async Task FailedFlush_KeepsEverything_AndTheRetrySendsTheSameEventIds()
    {
        var (watcher, queue, manager) = Harness();
        using var disposeWatcher = watcher;
        queue.Enqueue(SampleEvent("1"));
        queue.Enqueue(SampleEvent("2"));
        manager.ForcedFailures.Enqueue(HttpStatusCode.InternalServerError);

        await watcher.MaybeFlushPiiScanAsync(CancellationToken.None);
        Assert.Equal(2, queue.Count()); // nothing lost

        await watcher.MaybeFlushPiiScanAsync(CancellationToken.None);
        Assert.Equal(0, queue.Count());

        Assert.Equal(2, manager.Batches.Count);
        string[] Ids(List<JsonElement> batch) => batch.Select(e => e.GetProperty("event_id").GetString()!).ToArray();
        Assert.All(Ids(manager.Batches[0]), id => Assert.True(Guid.TryParse(id, out _)));
        // Same keys on the retry: if the first attempt had actually been
        // stored, the manager skips these rows instead of duplicating them.
        Assert.Equal(Ids(manager.Batches[0]), Ids(manager.Batches[1]));
    }

    [Fact]
    public async Task AQueueHeadOfOnlyUnreadableLines_IsDropped_AndDoesNotBlockTheQueue()
    {
        var (watcher, queue, manager) = Harness(batchSize: 2);
        using var disposeWatcher = watcher;
        var store = new DpapiSecureFileStore(new DpapiEncryptionService());
        store.AppendEncryptedLine(QueuePath, Encoding.UTF8.GetBytes("{not json"));
        store.AppendEncryptedLine(QueuePath, Encoding.UTF8.GetBytes("[]x"));
        queue.Enqueue(SampleEvent("3"));

        await watcher.MaybeFlushPiiScanAsync(CancellationToken.None); // drops the two unreadable lines, sends nothing
        Assert.Empty(manager.Batches);
        Assert.Equal(1, queue.Count());

        await watcher.MaybeFlushPiiScanAsync(CancellationToken.None);
        Assert.Equal("employee_records_3.csv", Assert.Single(Assert.Single(manager.Batches)).GetProperty("file_name").GetString());
        Assert.Equal(0, queue.Count());
    }

    [Fact]
    public async Task Flush_WithNoIdentityYet_KeepsEventsQueued()
    {
        var options = new AgentOptions { ManagerBaseUrl = "http://manager.test", PiiScanBatchSize = 1 };
        var monitor = new TestOptionsMonitor<AgentOptions>(options);
        var queue = new PiiScanEventQueue(_tempDir);
        var manager = new FakeManager();
        using var watcher = new FileActivityWatcher(
            NullLogger<FileActivityWatcher>.Instance,
            new ManagerApiClient(new HttpClient(manager), monitor),
            new ConfigStore(_tempDir), // never registered
            new FileEventQueue(_tempDir),
            new PolicyStore(_tempDir),
            queue,
            monitor);
        queue.Enqueue(SampleEvent("1"));

        await watcher.MaybeFlushPiiScanAsync(CancellationToken.None);

        Assert.Empty(manager.Batches);
        Assert.Equal(1, queue.Count());
    }
}
