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

// PhishingUrlDetector end to end inside the agent: an observed address goes
// through the shared analyzer, a detection is queued (encrypted) with its
// scores and evidence, and the flush uploads it -- removing exactly what was
// acknowledged, retrying with the same event ids, and never letting an
// unreadable line block the queue. Synthetic URLs and feeds only.
public class PhishingDetectorIntegrationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisPhishDetector_" + Guid.NewGuid().ToString("N"));

    public PhishingDetectorIntegrationTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { /* best effort */ }
    }

    private sealed class FakeManager : HttpMessageHandler
    {
        public List<List<JsonElement>> Batches { get; } = new();
        public Queue<HttpStatusCode> Failures { get; } = new();
        public int FeedCalls { get; private set; }
        public string UrlhausBody { get; set; } = "http://listed-phish.example/x\n";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (request.RequestUri!.Host == "feeds.test")
            {
                FeedCalls++;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(UrlhausBody) };
            }
            var body = await request.Content!.ReadAsByteArrayAsync(ct);
            var events = JsonDocument.Parse(body).RootElement.GetProperty("events").EnumerateArray().Select(e => e.Clone()).ToList();
            Batches.Add(events);
            if (Failures.Count > 0) return new HttpResponseMessage(Failures.Dequeue());
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { ok = true, inserted = events.Count }) };
        }
    }

    private sealed class Harness
    {
        public required PhishingUrlDetector Detector { get; init; }
        public required PhishingUrlEventQueue Queue { get; init; }
        public required FakeManager Manager { get; init; }
        public required PhishingDetectionState State { get; init; }
        public required PhishingThreatFeeds Feeds { get; init; }
        public DateTime Now { get; set; } = new(2026, 10, 6, 12, 0, 0, DateTimeKind.Utc);
    }

    private Harness Create(int batchSize = 50)
    {
        var options = new TestOptionsMonitor<AgentOptions>(new AgentOptions
        {
            ManagerBaseUrl = "http://manager.test",
            PhishingUrlBatchSize = batchSize,
            PhishingBlocklistFeedUrl = "http://feeds.test/urlhaus.txt",
            PhishTankFeedUrl = "http://feeds.test/phishtank.csv",
        });
        var manager = new FakeManager();
        var configStore = new ConfigStore(_dir);
        configStore.Save(new AgentIdentity("device", "token", "endpoint"));
        var queue = new PhishingUrlEventQueue(_dir);
        var feeds = new PhishingThreatFeeds(
            new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(manager), cacheDirectory: null),
            new PhishTankFeed(NullLogger.Instance, new HttpClient(manager), cacheDirectory: null));
        var state = new PhishingDetectionState { Enabled = true, PolicyId = "33333333-3333-3333-3333-333333333333" };
        var detector = new PhishingUrlDetector(
            NullLogger<PhishingUrlDetector>.Instance,
            new ManagerApiClient(new HttpClient(manager), options),
            configStore, state, feeds, new PhishingAnalyzer(feeds, PhishingMlModel.Shared), queue, options);
        var h = new Harness { Detector = detector, Queue = queue, Manager = manager, State = state, Feeds = feeds };
        detector.UtcNow = () => h.Now;
        return h;
    }

    private static async Task LoadUrlhaus(Harness h) =>
        await h.Feeds.Urlhaus.RefreshAsync("http://feeds.test/urlhaus.txt", CancellationToken.None);

    [Fact]
    public async Task FeedListedUrl_IsQueuedWithScoresEvidenceAndIds()
    {
        var h = Create();
        await LoadUrlhaus(h);

        var analysis = h.Detector.AnalyzeAddress("https://listed-phish.example/login?session=SYNTHETIC", "msedge", 4242);

        Assert.True(analysis!.IsDetection);
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal((PhishingUrlMatchType.Blocklist, "urlhaus", "listed-phish.example"), (e.MatchType, e.BlocklistSource, e.Host));
        Assert.True(e.Confidence >= 0.97);
        Assert.Equal(("critical", PhishingUrlFeatures.FeatureVersion, "33333333-3333-3333-3333-333333333333"), (e.RiskBand, e.FeatureVersion, e.PolicyId));
        Assert.Equal(PhishingRiskBands.For(e.RiskScore!.Value), e.RiskBand);
        Assert.True(Guid.TryParse(e.EventId, out _));
        Assert.Contains(e.Evidence!, x => x.Code == "threat_feed:urlhaus");
        Assert.DoesNotContain("SYNTHETIC", JsonSerializer.Serialize(e.Evidence));
        Assert.Equal("https://listed-phish.example/login?session=*", e.Url); // query values never leave the endpoint
        Assert.Equal(PhishingMlModel.Shared().IsLoaded, e.MlScore is not null);
        Assert.Equal(PhishingMlModel.Shared().ModelVersion, e.ModelVersion);
    }

    [Fact]
    public void TyposquatAndBenignAddresses()
    {
        var h = Create();
        Assert.True(h.Detector.AnalyzeAddress("paypa1.com/signin", "chrome", 1)!.IsDetection);
        var benign = h.Detector.AnalyzeAddress("https://en.wikipedia.org/wiki/Phishing", "chrome", 1)!;
        Assert.False(benign.IsDetection);
        Assert.True(benign.Confidence < 0.5);
        Assert.Equal(PhishingUrlMatchType.Typosquat, Assert.Single(h.Queue.PeekBatch(10)).MatchType);
    }

    [Fact]
    public void TheSameAddress_IsNotReanalyzedEveryTick_AndAFlaggedHostCoolsDown()
    {
        var h = Create();
        Assert.NotNull(h.Detector.AnalyzeAddress("https://en.wikipedia.org/wiki/Phishing", "chrome", 1));
        Assert.Null(h.Detector.AnalyzeAddress("https://en.wikipedia.org/wiki/Phishing", "chrome", 1));
        h.Now += PhishingUrlDetector.ReanalyzeSameAddressAfter;
        Assert.NotNull(h.Detector.AnalyzeAddress("https://en.wikipedia.org/wiki/Phishing", "chrome", 1));

        h.Detector.AnalyzeAddress("https://paypa1.com/a", "chrome", 1);
        Assert.Null(h.Detector.AnalyzeAddress("https://paypa1.com/b", "chrome", 1)); // host in cooldown
        Assert.Single(h.Queue.PeekBatch(10));
    }

    [Fact]
    public async Task ASuspiciousAddress_IsQueuedOncePerCooldown_AndNeverHidesADetection()
    {
        var h = Create();
        var first = h.Detector.AnalyzeAddress(SuspiciousUrl + "?a=1", "chrome", 1)!;
        Assert.True(first.IsSuspicious, $"p={first.MlScore}");
        var e = Assert.Single(h.Queue.PeekBatch(10));
        Assert.Equal((PhishingUrlMatchType.MlSuspicious, "low", null), (e.MatchType, e.RiskBand, e.BlocklistSource));
        Assert.Contains("\"match_type\":\"ml_suspicious\"", JsonSerializer.Serialize(e));

        // Another page on the host is still analyzed, but not reported again.
        Assert.True(h.Detector.AnalyzeAddress(SuspiciousUrl + "?a=2", "chrome", 1)!.IsSuspicious);
        Assert.Single(h.Queue.PeekBatch(10));

        // The host turns up on a live list: reported at once, not as a repeat.
        h.Manager.UrlhausBody = SuspiciousUrl + "\n";
        await LoadUrlhaus(h);
        var listed = h.Detector.AnalyzeAddress(SuspiciousUrl + "?a=3", "chrome", 1)!;
        Assert.Equal((true, PhishingUrlMatchType.Blocklist), (listed.IsDetection, listed.MatchType!.Value));
        Assert.Equal(2, h.Queue.PeekBatch(10).Count);
    }

    [Fact]
    public void ASuspiciousAddress_IsReportedAgainAfterTheCooldown()
    {
        var h = Create();
        h.Detector.AnalyzeAddress(SuspiciousUrl, "chrome", 1);
        h.Now += PhishingUrlDetector.ReDetectionCooldown + TimeSpan.FromMinutes(1);
        h.Detector.AnalyzeAddress(SuspiciousUrl, "chrome", 1);
        Assert.Equal(2, h.Queue.PeekBatch(10).Count);
    }

    // The shipped model scores this between 0.5 and its ML-only threshold.
    private const string SuspiciousUrl = "https://portal-login.example/account";

    [Fact]
    public void ARepeatDetection_RaisesRiskOnTheNextReport()
    {
        var h = Create();
        var first = h.Detector.AnalyzeAddress("https://paypa1.com/a", "chrome", 1)!;
        h.Now += PhishingUrlDetector.ReDetectionCooldown + TimeSpan.FromMinutes(1);
        var second = h.Detector.AnalyzeAddress("https://paypa1.com/a", "chrome", 1)!; // same URL: same confidence
        Assert.Equal(first.RiskScore + 5, second.RiskScore);
    }

    [Fact]
    public void MinConfidenceFromThePolicy_Applies()
    {
        var h = Create();
        h.State.Settings = PhishingAnalysisSettings.Default with { MinConfidence = 0.99 };
        Assert.False(h.Detector.AnalyzeAddress("https://paypa1.com/", "chrome", 1)!.IsDetection);
        Assert.Empty(h.Queue.PeekBatch(10));
    }

    [Fact]
    public async Task PolicyOff_TheTickReadsNothing_RefreshesNothing_QueuesNothing()
    {
        var h = Create();
        h.State.Enabled = false;
        await h.Detector.TickAsync(CancellationToken.None);
        Assert.Equal(0, h.Manager.FeedCalls);
        Assert.Empty(h.Manager.Batches);
        Assert.Equal(0, h.Queue.Count());
    }

    [Fact]
    public async Task Flush_UploadsScoredEvents_RetriesWithTheSameIds_RemovesOnlyAcknowledged()
    {
        var h = Create();
        await LoadUrlhaus(h);
        h.Detector.AnalyzeAddress("https://listed-phish.example/", "msedge", 1);
        h.Detector.AnalyzeAddress("https://paypa1.com/", "msedge", 1);
        h.Manager.Failures.Enqueue(HttpStatusCode.InternalServerError);

        await h.Detector.MaybeFlushAsync(CancellationToken.None);
        Assert.Equal(2, h.Queue.Count());
        h.Now += TimeSpan.FromMinutes(5);
        await h.Detector.MaybeFlushAsync(CancellationToken.None);
        Assert.Equal(0, h.Queue.Count());

        Assert.Equal(2, h.Manager.Batches.Count);
        string Ids(List<JsonElement> b) => string.Join(",", b.Select(e => e.GetProperty("event_id").GetString()));
        Assert.Equal(Ids(h.Manager.Batches[0]), Ids(h.Manager.Batches[1]));
        var sent = h.Manager.Batches[1][0];
        foreach (var field in new[] { "confidence", "risk_score", "risk_band", "feature_version", "evidence", "policy_id", "event_id" })
        {
            Assert.True(sent.TryGetProperty(field, out var v) && v.ValueKind != JsonValueKind.Null, field);
        }
    }

    [Fact]
    public async Task UnreadableQueueLines_NeitherDuplicateNorBlock()
    {
        var h = Create();
        var store = new DpapiSecureFileStore(new DpapiEncryptionService());
        var path = Path.Combine(_dir, "phishing-url-events-queue.jsonl");
        store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("{broken"));
        h.Detector.AnalyzeAddress("https://paypa1.com/", "msedge", 1);
        store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("[1,2"));
        h.Detector.AnalyzeAddress("https://secure-paypal-verify.example/", "msedge", 1);

        var items = h.Queue.PeekBatch(10, out var linesThrough, out var linesRead);
        Assert.Equal(2, items.Count);
        Assert.Equal(new[] { 2, 4 }, linesThrough);
        Assert.Equal(4, linesRead);

        await h.Detector.MaybeFlushAsync(CancellationToken.None);
        Assert.Equal(0, h.Queue.Count());
        Assert.Equal(2, Assert.Single(h.Manager.Batches).Count);

        // A head of nothing but unreadable lines is dropped, not stuck.
        store.AppendEncryptedLine(path, Encoding.UTF8.GetBytes("{x"));
        h.Now += TimeSpan.FromMinutes(5);
        await h.Detector.MaybeFlushAsync(CancellationToken.None);
        Assert.Equal(0, h.Queue.Count());
        Assert.Single(h.Manager.Batches);
    }

    [Fact]
    public void QueuedEvents_AreEncryptedAtRest_AndSurviveARestart()
    {
        var h = Create();
        h.Detector.AnalyzeAddress("https://paypa1.com/login?session=SYNTHETIC-TOKEN", "msedge", 1);
        var raw = File.ReadAllText(Path.Combine(_dir, "phishing-url-events-queue.jsonl"));
        Assert.DoesNotContain("paypa1", raw);
        Assert.DoesNotContain("SYNTHETIC-TOKEN", raw);
        Assert.DoesNotContain("evidence", raw);

        var restarted = new PhishingUrlEventQueue(_dir);
        var e = Assert.Single(restarted.PeekBatch(10));
        var original = h.Queue.PeekBatch(10)[0];
        Assert.Equal(original, e with { Evidence = original.Evidence }); // list fields compare by reference
        Assert.Equal(original.Evidence!, e.Evidence!);
    }
}
