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

// Phishing upload + cooldown reliability:
//   * uploads never exceed what the manager accepts (express.json()'s 100 KB
//     default), however long queued URLs are, and a backlog always drains;
//   * the 30-minute re-detection cooldown starts only after a detection is
//     durably (and encrypted-ly) queued; a failed enqueue gets a short retry
//     instead of silently suppressing the host for 30 minutes.
// Drives the real PhishingUrlDetector flush/record paths against a fake
// manager that enforces the server's real body limit.
public class PhishingUploadReliabilityTests : IDisposable
{
    private const int ExpressJsonDefaultLimitBytes = 100 * 1024; // express.json() default '100kb'

    private readonly string _tempDir;

    public PhishingUploadReliabilityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "AegisDlpPhishingUploadTests_" + Guid.NewGuid());
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, recursive: true); }
        catch { /* best-effort cleanup, not the point of the test */ }
    }

    // --- fakes -----------------------------------------------------------

    // Stands in for POST /api/agents/phishing-url-events behind express.json():
    // 413 for any body over the limit, otherwise 200 with the inserted count.
    private sealed class FakeManager : HttpMessageHandler
    {
        public List<byte[]> Bodies { get; } = new();
        public int TooLargeResponses { get; private set; }
        public Queue<HttpStatusCode> ForcedFailures { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            if (body.Length > ExpressJsonDefaultLimitBytes)
            {
                TooLargeResponses++;
                return new HttpResponseMessage(HttpStatusCode.RequestEntityTooLarge);
            }
            if (ForcedFailures.Count > 0)
            {
                return new HttpResponseMessage(ForcedFailures.Dequeue());
            }
            Bodies.Add(body);
            var n = JsonDocument.Parse(body).RootElement.GetProperty("events").GetArrayLength();
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { ok = true, inserted = n }) };
        }

        public List<JsonElement> UploadedEvents() =>
            Bodies.SelectMany(b => JsonDocument.Parse(b).RootElement.GetProperty("events").EnumerateArray().Select(e => e.Clone())).ToList();
    }

    // The blocklist feed creates its client up front; any actual request fails.
    private sealed class NoHttp : IHttpClientFactory, IDisposable
    {
        private sealed class Refuse : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
                throw new InvalidOperationException("no network in tests");
        }
        public HttpClient CreateClient(string name) => new(new Refuse());
        public void Dispose() { }
    }

    // Real DPAPI underneath, switchable to fail like a broken store would.
    private sealed class SwitchableEncryption : IEncryptionService
    {
        private readonly DpapiEncryptionService _inner = new();
        public bool Fail { get; set; }
        private T Guard<T>(Func<T> f) => Fail ? throw new SecureStorageException("Failed to encrypt protected local storage.") : f();
        public byte[] Protect(byte[] p) => Guard(() => _inner.Protect(p));
        public byte[] Unprotect(byte[] c) => Guard(() => _inner.Unprotect(c));
        public string ProtectString(string p) => Guard(() => _inner.ProtectString(p));
        public string UnprotectString(string c) => Guard(() => _inner.UnprotectString(c));
    }

    private sealed class Harness
    {
        public required PhishingUrlDetector Detector { get; init; }
        public required PhishingUrlEventQueue Queue { get; init; }
        public required FakeManager Manager { get; init; }
        public required SwitchableEncryption Encryption { get; init; }
        public DateTime Now { get; set; } = new(2026, 9, 23, 10, 0, 0, DateTimeKind.Utc);

        // Advances the clock past the flush interval and runs one flush.
        public async Task FlushAsync()
        {
            Now += TimeSpan.FromMinutes(1);
            await Detector.MaybeFlushAsync(CancellationToken.None);
        }
    }

    private Harness CreateHarness()
    {
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions { ManagerBaseUrl = "http://manager.test" });
        var encryption = new SwitchableEncryption();
        var queue = new PhishingUrlEventQueue(_tempDir, new DpapiSecureFileStore(encryption));
        var configStore = new ConfigStore(_tempDir);
        configStore.Save(new AgentIdentity("device-guid", "edlp_test-token", "endpoint-1"));
        var manager = new FakeManager();

        var feeds = new PhishingThreatFeeds(
            new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(), cacheDirectory: null),
            new PhishTankFeed(NullLogger.Instance, new HttpClient(), cacheDirectory: null));
        var detector = new PhishingUrlDetector(
            NullLogger<PhishingUrlDetector>.Instance,
            new ManagerApiClient(new HttpClient(manager), options),
            configStore,
            new PhishingDetectionState(),
            feeds,
            new PhishingAnalyzer(feeds, PhishingMlModel.Shared),
            queue,
            options);

        var h = new Harness { Detector = detector, Queue = queue, Manager = manager, Encryption = encryption };
        detector.UtcNow = () => h.Now;
        return h;
    }

    private static string LongUrl(int length, string host = "secure-paypal-verify.example")
    {
        var sb = new StringBuilder($"https://{host}/signin?");
        while (sb.Length < length) sb.Append("session=abc&next=%2Fx&");
        return sb.ToString(0, length);
    }

    private static PhishingUrlEventItem Event(int n, int urlLength = 120) => new(
        Url: LongUrl(urlLength, $"host-{n}.example"),
        Host: $"host-{n}.example",
        BrowserProcessName: "msedge",
        BrowserProcessId: 4242,
        MatchType: PhishingUrlMatchType.Blocklist,
        BlocklistSource: "urlhaus",
        MatchedBrand: null,
        Notes: $"Host 'host-{n}.example' matches the urlhaus live blocklist (184213 hosts, last refreshed 2026-09-23T10:11:12.1234567+00:00).",
        OccurredAt: "2026-09-23T10:11:12.1234567+00:00");

    private static int RequestBytes(IEnumerable<PhishingUrlEventItem> events) =>
        JsonContent.Create(new PhishingUrlEventBatchRequest(events.ToList())).ReadAsByteArrayAsync().Result.Length;

    // --- size-bounded uploads --------------------------------------------

    [Fact]
    public async Task NormalBatch_UploadsInOneRequest_AndDrainsTheQueue()
    {
        var h = CreateHarness();
        for (var i = 0; i < 10; i++) h.Queue.Enqueue(Event(i));

        await h.FlushAsync();

        Assert.Single(h.Manager.Bodies);
        Assert.Equal(10, h.Manager.UploadedEvents().Count);
        Assert.Equal(0, h.Queue.Count());
        // Normal events are uploaded exactly as queued -- nothing truncated.
        Assert.Equal(Event(0).Url, h.Manager.UploadedEvents()[0].GetProperty("url").GetString());
    }

    [Fact]
    public async Task LongUrlBacklog_NeverProducesAnOversizedRequest_AndDrainsCompletelyInOrder()
    {
        var h = CreateHarness();
        var queued = Enumerable.Range(0, 200).Select(i => Event(i, urlLength: 600)).ToList();
        queued.Insert(57, Event(9999, urlLength: 150_000)); // one pathological URL mid-queue
        foreach (var e in queued) h.Queue.Enqueue(e);

        // Proof this data reproduces the bug: the pre-fix batch (the oldest
        // 200, unmodified) is far over what the server accepts.
        Assert.True(RequestBytes(queued.Take(200)) > ExpressJsonDefaultLimitBytes);

        for (var i = 0; i < 50 && h.Queue.Count() > 0; i++)
        {
            await h.FlushAsync();
        }

        Assert.Equal(0, h.Queue.Count());
        Assert.Equal(0, h.Manager.TooLargeResponses);
        Assert.All(h.Manager.Bodies, b => Assert.True(b.Length <= PhishingUploadBatcher.MaxRequestBytes, $"request of {b.Length} bytes"));
        var uploaded = h.Manager.UploadedEvents();
        Assert.Equal(queued.Select(e => e.Host), uploaded.Select(e => e.GetProperty("host").GetString()));

        var huge = uploaded.Single(e => e.GetProperty("host").GetString() == "host-9999.example");
        Assert.Equal(PhishingUploadBatcher.MaxUrlChars, huge.GetProperty("url").GetString()!.Length);
        Assert.Contains("URL 2048 of 150000 chars kept", huge.GetProperty("notes").GetString());
    }

    [Fact]
    public void WorstCaseEscaping_SingleEvent_StillFitsTheBudget()
    {
        // Every character of every free-text field escapes to 6 bytes (\uXXXX).
        var worst = new PhishingUrlEventItem(
            Url: new string('&', 500_000), Host: new string('<', 50_000), BrowserProcessName: "msedge", BrowserProcessId: 1,
            MatchType: PhishingUrlMatchType.Typosquat, BlocklistSource: null, MatchedBrand: new string('>', 200),
            Notes: new string('+', 50_000), OccurredAt: "2026-09-23T10:11:12Z");

        var batch = PhishingUploadBatcher.TakeBatch(Enumerable.Repeat(worst, 10).ToList());

        // Capped fields keep one worst-case event to a fraction of the budget,
        // so some fit -- but never all ten, and never over the budget.
        Assert.InRange(batch.Count, 1, 9);
        Assert.True(RequestBytes(batch) <= PhishingUploadBatcher.MaxRequestBytes);
        Assert.True(RequestBytes(batch) <= ExpressJsonDefaultLimitBytes);
    }

    [Fact]
    public void Truncation_NeverSplitsASurrogatePair()
    {
        // An emoji (surrogate pair) straddling the URL cap boundary.
        var url = new string('a', PhishingUploadBatcher.MaxUrlChars - 1) + "\U0001F600" + new string('b', 100);
        var item = Event(1) with { Url = url, Notes = new string('n', PhishingUploadBatcher.MaxNotesChars - 1) + "\U0001F600" };

        var upload = PhishingUploadBatcher.ForUpload(item);

        Assert.Equal(PhishingUploadBatcher.MaxUrlChars - 1, upload.Url.Length);
        Assert.False(char.IsHighSurrogate(upload.Url[^1]));
        Assert.False(char.IsHighSurrogate(upload.Notes[^1]));
        // Serializes to valid JSON that round-trips without replacement chars.
        var json = JsonSerializer.Serialize(upload);
        Assert.DoesNotContain("\\uFFFD", json, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(upload.Url, JsonSerializer.Deserialize<PhishingUrlEventItem>(json)!.Url);
    }

    [Fact]
    public async Task LongSubdomainHost_TruncationStaysRecordedInNotes_AndTheQueueKeepsTheOriginal()
    {
        // A deep subdomain chain on a typosquat -- the heuristic's notes quote
        // the full host, so the notes alone exceed the cap.
        var host = string.Join(".", Enumerable.Repeat("secure-login-verify-account", 45)) + ".paypa1.com";
        var typosquat = TyposquatHeuristic.Check(host);
        Assert.True(typosquat.IsMatch);
        var detected = new PhishingUrlEventItem(
            Url: "https://" + host + "/signin?next=" + new string('x', 1000), Host: host, BrowserProcessName: "msedge", BrowserProcessId: 1,
            MatchType: PhishingUrlMatchType.Typosquat, BlocklistSource: null, MatchedBrand: typosquat.MatchedBrand,
            Notes: typosquat.Reason!, OccurredAt: "2026-09-23T10:11:12Z");
        Assert.True(detected.Notes.Length > PhishingUploadBatcher.MaxNotesChars);

        var h = CreateHarness();
        h.Queue.Enqueue(detected);
        h.Manager.ForcedFailures.Enqueue(HttpStatusCode.InternalServerError);
        await h.FlushAsync();
        Assert.Equal(detected, Assert.Single(h.Queue.PeekBatch(10))); // local queue keeps the original
        await h.FlushAsync();

        var notes = Assert.Single(h.Manager.UploadedEvents()).GetProperty("notes").GetString()!;
        Assert.True(notes.Length <= PhishingUploadBatcher.MaxNotesChars, $"notes of {notes.Length} chars");
        Assert.EndsWith(" truncated for upload]", notes);
        Assert.Contains($"URL 2048 of {detected.Url.Length} chars kept", notes);
        Assert.Contains($"host 1024 of {host.Length} chars kept", notes);
        Assert.Contains($"of {detected.Notes.Length} chars kept", notes);
        Assert.StartsWith(detected.Notes[..500], notes);

        // Notes made only of surrogate pairs: whatever the cut point, never split one.
        foreach (var urlLength in new[] { 3000, 30_000 })
        {
            var emojiNotes = string.Concat(Enumerable.Repeat("\U0001F600", 700));
            var upload = PhishingUploadBatcher.ForUpload(Event(1, urlLength) with { Notes = emojiNotes });
            Assert.True(upload.Notes.Length <= PhishingUploadBatcher.MaxNotesChars);
            var kept = upload.Notes[..upload.Notes.IndexOf(" [", StringComparison.Ordinal)];
            Assert.Equal(0, kept.Length % 2);
            Assert.Equal(emojiNotes[..kept.Length], kept);
            Assert.Contains($"notes {kept.Length} of {emojiNotes.Length} chars kept", upload.Notes);
        }
    }

    [Fact]
    public void TakeBatch_SizeAccounting_MatchesTheRealUploadSerializer()
    {
        var events = Enumerable.Range(0, 300).Select(i => Event(i, urlLength: 400)).ToList();

        var batch = PhishingUploadBatcher.TakeBatch(events);
        var next = PhishingUploadBatcher.TakeBatch(events.Take(batch.Count + 1).ToList());

        Assert.True(RequestBytes(batch) <= PhishingUploadBatcher.MaxRequestBytes);
        // The batch is maximal: one more event would have crossed the budget.
        Assert.Equal(batch.Count, next.Count);
        Assert.True(RequestBytes(events.Take(batch.Count + 1)) > PhishingUploadBatcher.MaxRequestBytes);
        Assert.Equal(events.Take(batch.Count), batch); // oldest-first prefix, unmodified
    }

    [Fact]
    public async Task FailedUpload_KeepsTheBatchQueued_AndRetriesTheSameEvents()
    {
        var h = CreateHarness();
        for (var i = 0; i < 5; i++) h.Queue.Enqueue(Event(i));
        h.Manager.ForcedFailures.Enqueue(HttpStatusCode.InternalServerError);

        await h.FlushAsync();
        Assert.Equal(5, h.Queue.Count());
        Assert.Empty(h.Manager.Bodies);

        await h.FlushAsync();
        Assert.Equal(0, h.Queue.Count());
        Assert.Equal(Enumerable.Range(0, 5).Select(i => $"host-{i}.example"), h.Manager.UploadedEvents().Select(e => e.GetProperty("host").GetString()));
    }

    // --- cooldown vs. enqueue --------------------------------------------

    [Fact]
    public void SuccessfulEnqueue_StartsTheFull30MinuteCooldown()
    {
        var h = CreateHarness();

        h.Detector.RecordDetection(Event(1));

        Assert.Equal(1, h.Queue.Count());
        Assert.True(h.Detector.IsRecentlyFlagged("host-1.example"));
        h.Now += PhishingUrlDetector.ReDetectionCooldown - TimeSpan.FromSeconds(1);
        Assert.True(h.Detector.IsRecentlyFlagged("HOST-1.example")); // case-insensitive, still cooling down
        h.Now += TimeSpan.FromSeconds(2);
        Assert.False(h.Detector.IsRecentlyFlagged("host-1.example"));
    }

    [Fact]
    public void FailedEnqueue_DoesNotThrow_WritesNothing_AndDoesNotSuppressFor30Minutes()
    {
        var h = CreateHarness();
        h.Encryption.Fail = true;

        h.Detector.RecordDetection(Event(1)); // must not throw out of the tick

        Assert.False(File.Exists(Path.Combine(_tempDir, "phishing-url-events-queue.jsonl"))); // no plaintext fallback
        Assert.True(h.Detector.IsRecentlyFlagged("host-1.example"));  // short backoff, not a hot loop
        h.Now += PhishingUrlDetector.FailedEnqueueRetryDelay + TimeSpan.FromSeconds(1);
        Assert.False(h.Detector.IsRecentlyFlagged("host-1.example")); // re-detectable after ~1 min, not 30
    }

    [Fact]
    public void FailedEnqueue_ThenRecovery_RecordsTheDetectionOnce_WithTheNormalCooldown()
    {
        var h = CreateHarness();
        h.Encryption.Fail = true;
        h.Detector.RecordDetection(Event(1));

        h.Encryption.Fail = false;
        h.Now += PhishingUrlDetector.FailedEnqueueRetryDelay + TimeSpan.FromSeconds(1);
        Assert.False(h.Detector.IsRecentlyFlagged("host-1.example"));
        h.Detector.RecordDetection(Event(1));

        Assert.Equal(Event(1), Assert.Single(h.Queue.PeekBatch(10)));
        h.Now += TimeSpan.FromMinutes(10);
        Assert.True(h.Detector.IsRecentlyFlagged("host-1.example")); // now the full cooldown applies
        // ...and the queued data is still encrypted at rest.
        Assert.DoesNotContain("host-1.example", File.ReadAllText(Path.Combine(_tempDir, "phishing-url-events-queue.jsonl")), StringComparison.Ordinal);
    }
}
