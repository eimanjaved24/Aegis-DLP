using System.Collections.Concurrent;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// The installed service (Session 0) can't see a browser, so the per-session
// helper reads the address bar and file dialogs and the service judges them.
// No real browser or UI Automation here: the sensors get fake readers.
public class BrowserHelperSensingTests : IDisposable
{
    private static readonly InteractiveSessionInfo Alice = new(2, @"CORP\alice");
    private static readonly HelperBrowserPolicy Both = new(true, 5, true);
    private const string PhishingUrl = "https://paypa1.com/signin?token=SYNTHETIC";
    private const string UploadPolicyId = "11111111-1111-1111-1111-111111111111";

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpBrowserHelper_" + Guid.NewGuid());

    public BrowserHelperSensingTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); }
        catch { /* best effort */ }
    }

    private static HelperPolicy Policy(HelperBrowserPolicy? browser) => new(false, false, false, 60, Browser: browser);

    private sealed class RecordingChannel : ISessionHelperChannel
    {
        public ConcurrentQueue<HelperMessage> Sent { get; } = new();
        public Task SendAsync(HelperMessage message, CancellationToken ct)
        {
            SessionHelperProtocol.Encode(message); // what the pipe would refuse is refused here too
            Sent.Enqueue(message);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeWatcher : IDisposable
    {
        public Action<BrowserFileDialogDetection>? Report;
        public int Started;
        public int Stopped;
        public IDisposable Start(Action<BrowserFileDialogDetection> report)
        {
            Started++;
            Report = report;
            return this;
        }
        public void Dispose() => Stopped++;
    }

    private static async Task Until(Func<bool> condition)
    {
        for (var i = 0; i < 200 && !condition(); i++) await Task.Delay(50);
        Assert.True(condition());
    }

    private static BrowserFileDialogDetection Picked(string path) => new()
    {
        TimestampUtc = DateTime.UtcNow,
        BrowserProcessName = "chrome",
        BrowserProcessId = 77,
        SelectedFilePath = path,
        Confidence = BrowserUploadConfidence.Medium,
        Notes = "test",
    };

    // ---- policy ------------------------------------------------------------

    [Fact]
    public void The_helper_is_asked_for_exactly_what_the_policies_need()
    {
        var phishing = new PhishingDetectionState();
        var state = new BrowserSensingPolicyState(phishing, agentHasDesktop: false);
        Assert.Null(state.ToHelperPolicy(10));
        phishing.Enabled = true;
        Assert.Equal(new HelperBrowserPolicy(true, 10, false), state.ToHelperPolicy(10));
        state.UploadsActive = true;
        Assert.Equal(new HelperBrowserPolicy(true, 5, true), state.ToHelperPolicy(1)); // interval clamped
        phishing.Enabled = false;
        Assert.Equal(new HelperBrowserPolicy(false, 10, true), state.ToHelperPolicy(10));

        // An agent that can see the desktop senses it itself: never both.
        var local = new BrowserSensingPolicyState(new PhishingDetectionState { Enabled = true }, agentHasDesktop: true) { UploadsActive = true };
        Assert.Null(local.ToHelperPolicy(10));
    }

    private sealed class OneSession : IInteractiveSessionSource
    {
        public IReadOnlyList<InteractiveSessionInfo> GetActiveSessions() => new[] { Alice };
    }

    private sealed class FakeHelper : IHelperInstance
    {
        public required InteractiveSessionInfo Session { get; init; }
        public Task Completion { get; } = new TaskCompletionSource().Task;
        public required HelperPolicy Policy { get; set; }
        public bool SessionEndingReported => false;
        public bool Stopped { get; private set; }
        public Task UpdatePolicyAsync(HelperPolicy policy, CancellationToken ct) { Policy = policy; return Task.CompletedTask; }
        public Task StopAsync(CancellationToken ct) { Stopped = true; return Task.CompletedTask; }
    }

    private sealed class FakeFactory : IHelperInstanceFactory
    {
        public List<FakeHelper> Started { get; } = new();
        public IHelperInstance Start(InteractiveSessionInfo session, HelperPolicy policy)
        {
            var h = new FakeHelper { Session = session, Policy = policy };
            Started.Add(h);
            return h;
        }
    }

    [Fact]
    public async Task Either_browser_policy_alone_starts_a_helper_and_turning_both_off_stops_it()
    {
        var phishing = new PhishingDetectionState();
        var browser = new BrowserSensingPolicyState(phishing, agentHasDesktop: false);
        var factory = new FakeFactory();
        var supervisor = new SessionHelperSupervisor(new ClipboardPolicyState(), new ScreenTextPolicyState(), new OneSession(), factory,
            new TestOptionsMonitor<AgentOptions>(new AgentOptions()), NullLogger<SessionHelperSupervisor>.Instance, browserPolicy: browser);

        await supervisor.TickAsync(default);
        Assert.Empty(factory.Started);

        phishing.Enabled = true;
        await supervisor.TickAsync(default);
        var helper = Assert.Single(factory.Started);
        Assert.True(helper.Policy.Browser is { ReadAddress: true, WatchFileDialogs: false });
        Assert.Null(helper.Policy.Validate());

        browser.UploadsActive = true;
        phishing.Enabled = false;
        await supervisor.TickAsync(default);
        Assert.Single(factory.Started); // updated in place
        Assert.True(helper.Policy.Browser is { ReadAddress: false, WatchFileDialogs: true });

        browser.UploadsActive = false;
        await supervisor.TickAsync(default);
        Assert.True(helper.Stopped);
    }

    // ---- sensors -----------------------------------------------------------

    [Fact]
    public void The_address_is_sent_on_change_and_as_a_keep_alive_only()
    {
        BrowserHelperSensors.ForegroundAddress? front = null;
        var now = DateTime.UtcNow;
        var sensor = new BrowserHelperSensors(new RecordingChannel(), () => front, d => (d.BrowserProcessId, null), new FakeWatcher().Start, () => now);

        Assert.Null(sensor.SampleAddress()); // no browser in front
        front = new("chrome", 77, "https://a.example/");
        Assert.Equal(new BrowserAddressObserved("chrome", 77, "https://a.example/"), sensor.SampleAddress());
        Assert.Null(sensor.SampleAddress());
        front = front with { Address = "https://b.example/" };
        Assert.Equal("https://b.example/", sensor.SampleAddress()!.Address);
        now += BrowserHelperSensors.KeepAlive;
        Assert.NotNull(sensor.SampleAddress());

        front = front with { Address = "https://c.example/" + new string('a', 10_000) };
        Assert.Null(sensor.SampleAddress()!.Validate()); // cut to the limit, not refused
    }

    [Fact]
    public async Task Sensors_run_only_while_their_policy_is_on()
    {
        var channel = new RecordingChannel();
        var watcher = new FakeWatcher();
        var reads = 0;
        await using var sensor = new BrowserHelperSensors(channel,
            () => { Interlocked.Increment(ref reads); return new("chrome", 77, "https://a.example/"); },
            _ => (78, "mail.example"), watcher.Start);

        Assert.Equal((null, null), sensor.Apply(null));
        Assert.Equal((null, null), sensor.Apply(new HelperBrowserPolicy(true, 5, false)));
        await Until(() => channel.Sent.Any(m => m is BrowserAddressObserved));
        Assert.Equal(0, watcher.Started);

        Assert.Equal((true, null), sensor.Apply(new HelperBrowserPolicy(false, 5, true)));
        sensor.Apply(new HelperBrowserPolicy(false, 5, true));
        Assert.Equal(1, watcher.Started); // the same policy again doesn't start a second one
        var readsWhenOff = Volatile.Read(ref reads);

        watcher.Report!(Picked(@"C:\Users\alice\a.pdf"));
        await Until(() => channel.Sent.Any(m => m is BrowserFilesSelected));
        var sent = channel.Sent.OfType<BrowserFilesSelected>().Single();
        Assert.Equal(("chrome", 78, "mail.example"), (sent.Browser, sent.BrowserProcessId, sent.Host));
        Assert.Equal(new[] { @"C:\Users\alice\a.pdf" }, sent.Paths);
        Assert.Equal(readsWhenOff, Volatile.Read(ref reads));

        sensor.Apply(null);
        Assert.Equal(1, watcher.Stopped);
    }

    [Fact]
    public async Task A_large_selection_is_sent_in_a_few_messages_within_the_rate_limit()
    {
        var channel = new RecordingChannel();
        var watcher = new FakeWatcher();
        await using var sensor = new BrowserHelperSensors(channel, () => null, d => (d.BrowserProcessId, null), watcher.Start);
        sensor.Apply(new HelperBrowserPolicy(false, 5, true));

        var names = Enumerable.Range(0, 200).Select(i => $"file{i}.pdf").ToList();
        foreach (var n in names) watcher.Report!(Picked(n));

        await Until(() => channel.Sent.OfType<BrowserFilesSelected>().Sum(m => m.Paths.Count) == names.Count);
        Assert.Equal(names, channel.Sent.OfType<BrowserFilesSelected>().SelectMany(m => m.Paths));
        Assert.True(channel.Sent.Count < SessionHelperConnection.BurstMessages / 2);
    }

    [Fact]
    public void A_failing_watcher_is_reported_not_hidden()
    {
        var sensor = new BrowserHelperSensors(new RecordingChannel(), () => null, d => (d.BrowserProcessId, null),
            _ => throw new InvalidOperationException("no UI Automation"));
        var (dialogs, reason) = sensor.Apply(new HelperBrowserPolicy(false, 5, true));
        Assert.False(dialogs);
        Assert.Contains("File dialogs cannot be watched", reason);
    }

    // ---- protocol ----------------------------------------------------------

    [Fact]
    public async Task Messages_and_policy_round_trip_and_bad_values_are_refused()
    {
        async Task<HelperMessage?> RoundTrip(HelperMessage m, SessionHelperProtocol.Direction d)
        {
            using var ms = new MemoryStream();
            await SessionHelperProtocol.WriteAsync(ms, m, default);
            ms.Position = 0;
            return await SessionHelperProtocol.ReadAsync(ms, d, default);
        }

        var address = new BrowserAddressObserved("chrome", 7, PhishingUrl);
        Assert.Equal(address, await RoundTrip(address, SessionHelperProtocol.Direction.HelperToService));
        var files = Assert.IsType<BrowserFilesSelected>(await RoundTrip(
            new BrowserFilesSelected("msedge", 7, "drive.google.com", new() { @"C:\a.pdf", "b.docx" }), SessionHelperProtocol.Direction.HelperToService));
        Assert.Equal(new[] { @"C:\a.pdf", "b.docx" }, files.Paths);
        Assert.Equal(Policy(Both), await RoundTrip(Policy(Both), SessionHelperProtocol.Direction.ServiceToHelper));
        await Assert.ThrowsAsync<SessionHelperProtocolException>(() => RoundTrip(address, SessionHelperProtocol.Direction.ServiceToHelper));

        Assert.NotNull(new BrowserAddressObserved("notepad", 7, "x").Validate());
        Assert.NotNull(new BrowserAddressObserved("chrome", 0, "x").Validate());
        Assert.NotNull(new BrowserAddressObserved("chrome", 7, " ").Validate());
        Assert.NotNull(new BrowserAddressObserved("chrome", 7, new string('a', SessionHelperProtocol.MaxAddressChars + 1)).Validate());
        Assert.NotNull(new BrowserFilesSelected("chrome", 7, null, new()).Validate());
        Assert.NotNull(new BrowserFilesSelected("chrome", 7, null, new() { "a\nb.pdf" }).Validate());
        Assert.NotNull(new BrowserFilesSelected("chrome", 7, null, Enumerable.Repeat("a.pdf", SessionHelperProtocol.MaxFiles + 1).ToList()).Validate());
        Assert.NotNull(new HelperBrowserPolicy(false, 10, false).Validate());
        Assert.NotNull(new HelperBrowserPolicy(true, 1, false).Validate());
    }

    private sealed class RecordingHandler : ISessionHelperMessageHandler
    {
        public ConcurrentQueue<HelperMessage> Received { get; } = new();
        public Task OnClipboardChangedAsync(InteractiveSessionInfo s, ClipboardChanged m, ISessionHelperChannel c, CancellationToken ct) => Task.CompletedTask;
        public Task OnPasteAttemptedAsync(InteractiveSessionInfo s, PasteAttempted m, CancellationToken ct) => Task.CompletedTask;
        public Task OnScreenTextAsync(InteractiveSessionInfo s, ScreenTextCaptured m, CancellationToken ct) => Task.CompletedTask;
        public void OnStatus(InteractiveSessionInfo s, HelperStatus m) { }
        public void OnDisconnected(InteractiveSessionInfo s) { }
        public void OnBrowserAddress(InteractiveSessionInfo s, BrowserAddressObserved m) => Received.Enqueue(m);
        public void OnBrowserFiles(InteractiveSessionInfo s, BrowserFilesSelected m) => Received.Enqueue(m);
    }

    // Reads the helper's messages from one stream, discards what is sent back.
    private sealed class ScriptedStream : MemoryStream
    {
        public ScriptedStream(params HelperMessage[] messages) : base(messages.SelectMany(SessionHelperProtocol.Encode).ToArray(), writable: false) { }
        public override bool CanWrite => true;
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) => ValueTask.CompletedTask;
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task The_service_drops_reports_its_policy_does_not_allow(bool addresses, bool dialogs)
    {
        var handler = new RecordingHandler();
        using var stream = new ScriptedStream(new HelperHello(4242, Alice.SessionId),
            new BrowserAddressObserved("chrome", 7, PhishingUrl), new BrowserFilesSelected("chrome", 7, null, new() { "a.pdf" }));
        var policy = Policy(addresses || dialogs ? new HelperBrowserPolicy(addresses, 10, dialogs) : null);
        await new SessionHelperConnection(stream, Alice, 4242, policy, handler, NullLogger.Instance).RunAsync(default);

        Assert.Equal(addresses, handler.Received.Any(m => m is BrowserAddressObserved));
        Assert.Equal(dialogs, handler.Received.Any(m => m is BrowserFilesSelected));
    }

    // ---- service side ------------------------------------------------------

    private sealed class NoNetwork : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            throw new HttpRequestException("no network in tests");
    }

    private static TestOptionsMonitor<AgentOptions> Options() => new(new AgentOptions { ManagerBaseUrl = "http://manager.test" });

    [Fact]
    public void A_reported_phishing_address_is_detected_only_from_that_sessions_browser()
    {
        var queue = new PhishingUrlEventQueue(_dir);
        var feeds = new PhishingThreatFeeds(
            new PhishingBlocklistFeed(NullLogger.Instance, new HttpClient(new NoNetwork()), cacheDirectory: null),
            new PhishTankFeed(NullLogger.Instance, new HttpClient(new NoNetwork()), cacheDirectory: null));
        var state = new PhishingDetectionState();
        var options = Options();
        var detector = new PhishingUrlDetector(NullLogger<PhishingUrlDetector>.Instance, new ManagerApiClient(new HttpClient(new NoNetwork()), options),
            new ConfigStore(_dir), state, feeds, new PhishingAnalyzer(feeds, PhishingMlModel.Shared), queue, options)
        {
            BrowserInSession = (pid, _, session) => pid == 404 ? null : pid == 77 && session == Alice.SessionId,
        };
        var seen = new BrowserAddressObserved("chrome", 77, PhishingUrl);

        detector.OnHelperAddress(Alice, seen);
        Assert.Equal(0, queue.Count()); // policy off

        state.Enabled = true;
        detector.OnHelperAddress(new InteractiveSessionInfo(3, @"CORP\bob"), seen);
        detector.OnHelperAddress(Alice, seen with { BrowserProcessId = 78 });
        detector.OnHelperAddress(Alice, seen with { BrowserProcessId = 404 });
        Assert.Equal(0, queue.Count()); // another session's browser, or none

        detector.OnHelperAddress(Alice, seen);
        var e = Assert.Single(queue.PeekBatch(10));
        Assert.Equal(("paypa1.com", "chrome", 77), (e.Host, e.BrowserProcessName, e.BrowserProcessId));
        Assert.DoesNotContain("SYNTHETIC", e.Url);
    }

    private static PolicyResponse UploadPolicy(bool enabled) => new(new List<PolicyItem>
    {
        new(UploadPolicyId, BrowserUploadPolicyTypes.MonitorBrowserUploads, enabled, "2026-12-19T00:00:00Z"),
    }, "hash", 60);

    [Fact]
    public async Task Reported_files_are_filtered_by_policy_then_analyzed_and_queued()
    {
        var policies = new PolicyStore(_dir);
        var queue = new BrowserUploadEventQueue(_dir);
        var options = Options();
        var detector = new BrowserUploadDetector(NullLogger<BrowserUploadDetector>.Instance, NullLogger<FileDialogWatcher>.Instance,
            new ManagerApiClient(new HttpClient(new NoNetwork()), options), new ConfigStore(_dir), policies, queue, options)
        {
            SenseLocally = false, // as the installed service: no UI Automation here
            BrowserInSession = (pid, _, session) => pid == 404 ? null : session == Alice.SessionId,
        };
        var file = Path.Combine(_dir, "customers.txt");
        File.WriteAllText(file, "nothing special");
        var picked = new BrowserFilesSelected("chrome", 77, "drive.google.com", new() { file, Path.Combine(_dir, "photo.xyz") });

        await detector.StartAsync(default);
        try
        {
            detector.OnHelperFiles(Alice, picked); // no policy at all
            policies.Save(UploadPolicy(false));
            detector.OnHelperFiles(Alice, picked);
            policies.Save(UploadPolicy(true));
            detector.OnHelperFiles(new InteractiveSessionInfo(3, @"CORP\bob"), picked); // not this session's browser

            detector.OnHelperFiles(Alice, picked);
            await Until(() => queue.Count() >= 1);
            detector.OnHelperFiles(Alice, picked with { BrowserProcessId = 404 }); // the dialog's process has exited
            await Until(() => queue.Count() >= 2);
        }
        finally
        {
            await detector.StopAsync(default);
        }

        var events = queue.PeekBatch(10);
        Assert.Equal(2, events.Count); // photo.xyz is out of scope
        Assert.All(events, e =>
        {
            Assert.Equal(("customers.txt", "drive.google.com", UploadPolicyId), (e.SelectedFileName, e.DestinationHost, e.PolicyId));
            Assert.Equal("completed", e.HashStatus);
        });
    }
}
