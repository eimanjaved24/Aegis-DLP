using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Phase 4: clipboard observation end to end inside the agent -- the
// service-side scan handler (policy gates, current-main detectors, phishing
// host checks, sequence handling, privacy), the helper-side sensors and the
// uploader. The pipe itself is covered by SessionHelperIpcTests.
public sealed class ClipboardPipelineTests : IDisposable
{
    private const string MonitorId = "11111111-1111-1111-1111-111111111111";
    private const string BlockId = "22222222-2222-2222-2222-222222222222";
    private const string PiiId = "33333333-3333-3333-3333-333333333333";

    // Never allowed to appear anywhere but the helper's message.
    private const string Canary = "CANARY-7f3a91";

    private static readonly string[] AllDetectors = { "card_number", "iban", "national_id", "phone", "passport_number" };
    private static readonly InteractiveSessionInfo Alice = new(2, "CORP\\alice");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpClipboardTests-" + Guid.NewGuid().ToString("N"));
    private readonly ClipboardEventQueue _queue;
    private readonly ClipboardPolicyState _clipboard = new();
    private readonly PhishingDetectionState _phishing = new();
    private readonly CapturingLogger _log = new();
    private readonly HashSet<string> _blocklist = new(StringComparer.OrdinalIgnoreCase);
    private PolicyResponse? _policy;

    public ClipboardPipelineTests()
    {
        Directory.CreateDirectory(_dir);
        _queue = new ClipboardEventQueue(_dir);
        _clipboard.Apply(new ClipboardPolicySnapshot(true, false));
        _policy = Policies(monitor: true, detectors: AllDetectors);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    private static PolicyResponse Policies(
        bool monitor = false, bool block = false, string[]? detectors = null,
        List<CustomRegexRuleConfig>? regex = null, List<CustomKeywordRuleConfig>? keywords = null, bool piiEnabled = true)
    {
        var items = new List<PolicyItem>();
        if (monitor) items.Add(new PolicyItem(MonitorId, "monitor_clipboard", true, "2026-10-03T00:00:00Z"));
        if (block) items.Add(new PolicyItem(BlockId, "block_sensitive_clipboard", true, "2026-10-03T00:00:00Z"));
        if (detectors is not null || regex is not null || keywords is not null)
        {
            items.Add(new PolicyItem(PiiId, "pii_discovery", piiEnabled, "2026-10-03T00:00:00Z",
                DiscoveryConfig: new DiscoveryConfig(
                    new List<string> { "desktop" },
                    (detectors ?? Array.Empty<string>()).ToList(),
                    regex ?? new(),
                    keywords ?? new(),
                    "on_change")));
        }
        return new PolicyResponse(items, "hash-" + Guid.NewGuid().ToString("N"), 60);
    }

    private ClipboardScanHandler Handler() =>
        new(_clipboard, _phishing, h => _blocklist.Contains(h), () => _policy, _queue, _log,
            () => new DateTimeOffset(2026, 10, 3, 12, 0, 0, TimeSpan.Zero));

    internal sealed class RecordingChannel : ISessionHelperChannel
    {
        public ConcurrentQueue<HelperMessage> Sent { get; } = new();

        public Task SendAsync(HelperMessage message, CancellationToken ct)
        {
            Sent.Enqueue(message);
            return Task.CompletedTask;
        }
    }

    internal sealed class CapturingLogger : ILogger
    {
        public ConcurrentQueue<string> Lines { get; } = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Lines.Enqueue(formatter(state, exception) + (exception is null ? "" : " | " + exception));
    }

    private static ClipboardChanged Text(uint seq, string text) => new(seq, ClipboardContent.Text, text, false, null);

    private async Task<(List<ClipboardEventItem> Events, ClipboardVerdict? Verdict)> Scan(ClipboardChanged change, ClipboardScanHandler? handler = null)
    {
        var channel = new RecordingChannel();
        var before = _queue.Count();
        await (handler ?? Handler()).OnClipboardChangedAsync(Alice, change, channel, default);
        var all = _queue.PeekBatch(10_000);
        return (all.Skip(before).ToList(), channel.Sent.OfType<ClipboardVerdict>().SingleOrDefault());
    }

    private string QueueFileText() => File.Exists(Path.Combine(_dir, ClipboardEventQueue.FileName))
        ? Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(_dir, ClipboardEventQueue.FileName)))
        : "";

    // ------------------------------------------------------------------
    // Ordinary content
    // ------------------------------------------------------------------

    [Fact]
    public async Task OrdinaryText_NoEvents_NotSensitive()
    {
        var (events, verdict) = await Scan(Text(1, "Lunch at 1? The report is on the shared drive."));
        Assert.Empty(events);
        Assert.Equal(new ClipboardVerdict(1, false, null, null), verdict);
    }

    [Fact]
    public async Task NonTextContent_IsNotScanned()
    {
        var (events, verdict) = await Scan(new ClipboardChanged(1, ClipboardContent.Other, null, false, null));
        Assert.Empty(events);
        Assert.False(verdict!.Sensitive);
    }

    // ------------------------------------------------------------------
    // PII -- the current-main detector, the policy's own settings
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("card_number", "Card on file: 4111 1111 1111 1111", "4111 1111 1111 1111")]
    [InlineData("iban", "Beneficiary IBAN: GB29NWBK60161331926819", "GB29NWBK60161331926819")]
    [InlineData("national_id", "CNIC: 42101-1234567-1", "42101-1234567-1")]
    [InlineData("phone", "Contact: +923001234567", "+923001234567")]
    [InlineData("passport_number", "Passport no. AB1234567 issued 2022.", "AB1234567")]
    public async Task EachDetector_ProducesOneMaskedCopyEvent(string detector, string text, string raw)
    {
        _policy = Policies(monitor: true, detectors: new[] { detector });

        var (events, verdict) = await Scan(Text(5, text));

        var e = Assert.Single(events);
        Assert.Equal((ClipboardEventType.Copy, ClipboardContentKind.Text, TextFindingKind.Pii, detector),
            (e.EventType, e.ContentKind, e.FindingKind, e.DetectionType));
        Assert.NotNull(e.MaskedValue);
        Assert.DoesNotContain(raw, e.MaskedValue);
        Assert.DoesNotContain(raw, JsonSerializer.Serialize(e));
        Assert.Null(e.Host);
        Assert.Equal((2, "CORP\\alice", MonitorId), (e.WindowsSessionId, e.UserName, e.PolicyId));

        Assert.True(verdict!.Sensitive);
        Assert.Equal(detector, verdict.DetectionType);
        Assert.Equal(e.MaskedValue, verdict.MaskedValue);
    }

    [Fact]
    public async Task OnlyTheDetectorsThePolicyEnables_Run()
    {
        _policy = Policies(monitor: true, detectors: new[] { "iban" });
        var (events, _) = await Scan(Text(1, "Card 4111 1111 1111 1111, IBAN GB29NWBK60161331926819"));
        Assert.Equal(new[] { "iban" }, events.Select(e => e.DetectionType));
    }

    [Fact]
    public async Task CustomRules_FromThePolicy_AreApplied()
    {
        _policy = Policies(monitor: true, detectors: Array.Empty<string>(),
            regex: new() { new("Employee ID", @"\bEMP-\d{6}\b") },
            keywords: new() { new("Project codename", new List<string> { "Falcon" }) });

        var (events, verdict) = await Scan(Text(1, "Badge EMP-123456 for Project Falcon."));

        Assert.Equal(new[] { ("custom_keyword", "Project codename"), ("custom_regex", "Employee ID") },
            events.Select(e => (e.DetectionType!, e.RuleName!)).OrderBy(x => x.Item1));
        Assert.DoesNotContain("EMP-123456", JsonSerializer.Serialize(events));
        Assert.True(verdict!.Sensitive);
    }

    [Fact]
    public async Task NoPiiDiscoveryPolicy_NoPiiDetectorRuns()
    {
        _policy = Policies(monitor: true);
        var (events, verdict) = await Scan(Text(1, "Card on file: 4111 1111 1111 1111"));
        Assert.Empty(events);
        Assert.False(verdict!.Sensitive);
    }

    [Fact]
    public async Task DisabledPiiDiscoveryPolicy_NoPiiDetectorRuns()
    {
        _policy = Policies(monitor: true, detectors: AllDetectors, piiEnabled: false);
        var (events, _) = await Scan(Text(1, "Card on file: 4111 1111 1111 1111"));
        Assert.Empty(events);
    }

    [Fact]
    public async Task BulkMatches_CollapseIntoOneEvent()
    {
        var cards = string.Join("\n", Enumerable.Range(0, 12).Select(_ => "Card 4111 1111 1111 1111"));
        var (events, _) = await Scan(Text(1, cards));
        var e = Assert.Single(events);
        Assert.Contains("+11 more instances of card_number in this clipboard content", e.MaskedValue);
    }

    // ------------------------------------------------------------------
    // Phishing -- detect_phishing_url, shared feed + typosquat heuristic
    // ------------------------------------------------------------------

    [Fact]
    public async Task KnownBadUrl_IsReportedByHostOnly()
    {
        _phishing.Enabled = true;
        _blocklist.Add("malware.example.net");

        var (events, verdict) = await Scan(Text(1, "open https://malware.example.net/payload?token=s3cr3t-" + Canary));

        var e = Assert.Single(events);
        Assert.Equal((TextFindingKind.PhishingUrl, "malware.example.net", PhishingUrlMatchType.Blocklist, PhishingBlocklistFeed.SourceName),
            (e.FindingKind, e.Host, e.MatchType, e.BlocklistSource));
        Assert.Null(e.MaskedValue);
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain("payload", json);
        Assert.DoesNotContain(Canary, json);
        Assert.False(verdict!.Sensitive); // a URL alone doesn't make a paste sensitive
    }

    [Fact]
    public async Task TyposquatUrl_IsReported()
    {
        _phishing.Enabled = true;
        var (events, _) = await Scan(Text(1, "Please log in at https://paypa1.com/login"));
        var e = Assert.Single(events);
        Assert.Equal((PhishingUrlMatchType.Typosquat, "paypa1.com", "paypal.com"), (e.MatchType!.Value, e.Host, e.MatchedBrand));
    }

    [Fact]
    public async Task PhishingPolicyOff_NoUrlChecks()
    {
        _phishing.Enabled = false;
        _blocklist.Add("malware.example.net");
        var (events, _) = await Scan(Text(1, "https://malware.example.net/ and https://paypa1.com/"));
        Assert.Empty(events);
    }

    [Fact]
    public async Task PiiAndUrl_InOneCopy_AreSeparateEvents()
    {
        _phishing.Enabled = true;
        var (events, _) = await Scan(Text(1, "Card 4111 1111 1111 1111 -> https://paypa1.com/pay"));
        Assert.Equal(new[] { TextFindingKind.Pii, TextFindingKind.PhishingUrl }, events.Select(e => e.FindingKind));
    }

    // ------------------------------------------------------------------
    // Policy gates
    // ------------------------------------------------------------------

    [Fact]
    public async Task MonitoringOff_DroppedUnscanned_NoVerdict()
    {
        _clipboard.Apply(ClipboardPolicySnapshot.Off);
        _phishing.Enabled = true;
        var (events, verdict) = await Scan(Text(1, "Card 4111 1111 1111 1111 https://paypa1.com"));
        Assert.Empty(events);
        Assert.Null(verdict);
    }

    [Fact]
    public async Task BlockingAlone_ImpliesMonitoring_AndIsTheEventsPolicy()
    {
        _clipboard.Apply(new ClipboardPolicySnapshot(false, true));
        _policy = Policies(block: true, detectors: AllDetectors);

        var (events, verdict) = await Scan(Text(1, "Card 4111 1111 1111 1111"));

        var e = Assert.Single(events);
        Assert.Equal(ClipboardEventType.Copy, e.EventType); // observation only -- nothing is blocked in this build
        Assert.Equal(BlockId, e.PolicyId);
        Assert.True(verdict!.Sensitive);
    }

    [Fact]
    public async Task PasteAndScreenReports_AreNotAcceptedInThisBuild()
    {
        var handler = Handler();
        await handler.OnPasteAttemptedAsync(Alice, new PasteAttempted(1, "notepad.exe", true), default);
        await handler.OnScreenTextAsync(Alice, new ScreenTextCaptured("Card 4111 1111 1111 1111", false, "x.exe"), default);
        Assert.Equal(0, _queue.Count());
    }

    // ------------------------------------------------------------------
    // Sequence numbers
    // ------------------------------------------------------------------

    [Fact]
    public async Task DuplicateAndOlderSequences_AreIgnored()
    {
        var handler = Handler();
        const string card = "Card 4111 1111 1111 1111";

        Assert.Single((await Scan(Text(10, card), handler)).Events);
        var dup = await Scan(Text(10, card), handler);
        Assert.Empty(dup.Events);
        Assert.Null(dup.Verdict);
        Assert.Empty((await Scan(Text(9, card), handler)).Events);
        Assert.Single((await Scan(Text(11, card), handler)).Events);
    }

    [Fact]
    public async Task SequenceWraparound_CountsAsNewer()
    {
        var handler = Handler();
        Assert.NotNull((await Scan(Text(uint.MaxValue, "x"), handler)).Verdict);
        Assert.NotNull((await Scan(Text(2, "y"), handler)).Verdict);
    }

    [Fact]
    public async Task SequencesAreTrackedPerSession_AndResetOnDisconnect()
    {
        var handler = Handler();
        var channel = new RecordingChannel();
        await handler.OnClipboardChangedAsync(Alice, Text(5, "a"), channel, default);
        await handler.OnClipboardChangedAsync(new InteractiveSessionInfo(3, "CORP\\bob"), Text(5, "b"), channel, default);
        Assert.Equal(2, channel.Sent.Count);

        handler.OnDisconnected(Alice); // helper restarted
        await handler.OnClipboardChangedAsync(Alice, Text(5, "a"), channel, default);
        Assert.Equal(3, channel.Sent.Count);
    }

    [Fact]
    public async Task RapidChanges_EachNewSequenceIsScannedOnce()
    {
        var handler = Handler();
        var verdicts = 0;
        for (uint seq = 1; seq <= 40; seq++)
        {
            var r = await Scan(Text(seq, seq % 2 == 0 ? "Card 4111 1111 1111 1111" : "nothing here"), handler);
            verdicts += r.Verdict is null ? 0 : 1;
        }
        Assert.Equal(40, verdicts);
        Assert.Equal(20, _queue.Count());
    }

    // ------------------------------------------------------------------
    // Privacy: no raw clipboard text in logs, queue file or exceptions
    // ------------------------------------------------------------------

    [Fact]
    public async Task RawText_NeverReachesLogsOrTheQueueFile()
    {
        _phishing.Enabled = true;
        var text = $"{Canary} card 4111 1111 1111 1111 iban GB29NWBK60161331926819 https://paypa1.com/{Canary}";

        await Scan(Text(1, text));

        Assert.NotEqual(0, _queue.Count());
        var all = string.Join("\n", _log.Lines);
        Assert.DoesNotContain(Canary, all);
        Assert.DoesNotContain("4111", all);
        Assert.DoesNotContain("GB29NWBK", all);

        var file = QueueFileText(); // DPAPI envelopes on disk
        Assert.DoesNotContain(Canary, file);
        Assert.DoesNotContain("paypa1", file);
        Assert.DoesNotContain(Canary, JsonSerializer.Serialize(_queue.PeekBatch(100))); // even decrypted
    }

    private sealed class ThrowingHandler : StatusOnlySessionHelperHandler
    {
        public ThrowingHandler() : base(NullLogger<StatusOnlySessionHelperHandler>.Instance) { }

        public override Task OnClipboardChangedAsync(InteractiveSessionInfo s, ClipboardChanged m, ISessionHelperChannel c, CancellationToken ct) =>
            throw new InvalidOperationException("scan failed on: " + m.Text);
    }

    [Fact]
    public async Task HandlerException_CarryingContent_IsLoggedByTypeOnly()
    {
        var name = "AegisDlpTest." + Guid.NewGuid().ToString("N");
        using var server = new System.IO.Pipes.NamedPipeServerStream(name, System.IO.Pipes.PipeDirection.InOut, 1,
            System.IO.Pipes.PipeTransmissionMode.Byte, System.IO.Pipes.PipeOptions.Asynchronous, 64 * 1024, 64 * 1024);
        using var client = new System.IO.Pipes.NamedPipeClientStream(".", name, System.IO.Pipes.PipeDirection.InOut, System.IO.Pipes.PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(), client.ConnectAsync(5000));

        var connection = new SessionHelperConnection(server, Alice, 4242, new HelperPolicy(true, false, false, 30), new ThrowingHandler(), _log);
        var run = connection.RunAsync(default);
        await SessionHelperProtocol.WriteAsync(client, new HelperHello(4242, 2), default);
        await SessionHelperProtocol.ReadAsync(client, SessionHelperProtocol.Direction.ServiceToHelper, default); // policy
        await SessionHelperProtocol.WriteAsync(client, Text(1, Canary + " 4111 1111 1111 1111"), default);
        await Eventually(() => _log.Lines.Any(l => l.Contains("handling a clipboard_changed message failed")));
        client.Dispose();
        await run.WaitAsync(TimeSpan.FromSeconds(10));

        var all = string.Join("\n", _log.Lines);
        Assert.Contains("InvalidOperationException", all);
        Assert.DoesNotContain(Canary, all);
        Assert.DoesNotContain("4111", all);
    }

    [Fact]
    public async Task OversizedClipboardText_IsAProtocolViolation_AndNeverReachesTheHandler()
    {
        var tooLong = new string('x', SessionHelperProtocol.MaxTextChars + 1);
        Assert.NotNull(Text(1, tooLong).Validate());

        var json = "{\"v\":1,\"type\":\"clipboard_changed\",\"body\":{\"sequence\":1,\"kind\":\"text\",\"text\":\"" + tooLong + "\",\"text_truncated\":false}}";
        var body = Encoding.UTF8.GetBytes(json);
        var frame = new byte[4 + body.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(frame, body.Length);
        body.CopyTo(frame, 4);
        var ex = await Assert.ThrowsAsync<SessionHelperProtocolException>(() =>
            SessionHelperProtocol.ReadAsync(new MemoryStream(frame), SessionHelperProtocol.Direction.HelperToService, default));
        Assert.DoesNotContain("xxxx", ex.Message);
    }

    // ------------------------------------------------------------------
    // Helper-side sensors (real hidden window, fake clipboard)
    // ------------------------------------------------------------------

    private sealed class FakeReader : IClipboardReader
    {
        public uint Sequence;
        public string Kind = ClipboardContent.Text;
        public string? Text = "hello";
        public int Reads;
        public bool Busy;

        public uint CurrentSequence() => Sequence;

        public ClipboardSnapshot? Read(IntPtr owner, int maxTextChars)
        {
            Interlocked.Increment(ref Reads);
            return Busy ? null : new ClipboardSnapshot(Sequence, Kind, Kind == ClipboardContent.Text ? Text : null, false);
        }
    }

    private static async Task Eventually(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException();
            await Task.Delay(20);
        }
    }

    private static void ClipboardUpdate(HelperMessageWindow window) =>
        HelperMessageWindow.SendMessageW(window.Handle, HelperMessageWindow.WM_CLIPBOARDUPDATE, IntPtr.Zero, IntPtr.Zero);

    [Fact]
    public async Task Sensors_ReadNothingUntilPolicyAllows_AndStopWhenItDoesNot()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader { Sequence = 1 };
        var channel = new RecordingChannel();
        await using var sensors = new ClipboardHelperSensors(channel, window, reader);

        ClipboardUpdate(window);
        await Task.Delay(HelperMessageWindow.ClipboardSettleDelay * 3);
        Assert.Equal(0, reader.Reads);

        var status = sensors.Apply(new HelperPolicy(true, false, false, 30));
        Assert.True(status.ClipboardWatching);
        Assert.Null(status.Reason);

        reader.Sequence = 2;
        ClipboardUpdate(window);
        await Eventually(() => channel.Sent.Count == 1);
        var changed = Assert.IsType<ClipboardChanged>(channel.Sent.Single());
        Assert.Equal((2u, ClipboardContent.Text, "hello"), (changed.Sequence, changed.Kind, changed.Text));

        Assert.False(sensors.Apply(HelperPolicy.AllOff).ClipboardWatching);
        reader.Sequence = 3;
        ClipboardUpdate(window);
        await Task.Delay(HelperMessageWindow.ClipboardSettleDelay * 3);
        Assert.Single(channel.Sent);
    }

    [Fact]
    public async Task Sensors_ABurstOfChanges_IsReadOnce()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader { Sequence = 1 };
        var channel = new RecordingChannel();
        await using var sensors = new ClipboardHelperSensors(channel, window, reader);
        sensors.Apply(new HelperPolicy(true, false, false, 30));

        for (uint i = 2; i < 12; i++)
        {
            reader.Sequence = i;
            ClipboardUpdate(window);
        }
        await Eventually(() => channel.Sent.Count == 1);
        await Task.Delay(HelperMessageWindow.ClipboardSettleDelay * 3);

        Assert.Equal(1, reader.Reads);
        Assert.Equal(11u, Assert.IsType<ClipboardChanged>(Assert.Single(channel.Sent)).Sequence);
    }

    [Fact]
    public async Task Sensors_SameSequence_IsNotReportedTwice()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader { Sequence = 7 };
        var channel = new RecordingChannel();
        await using var sensors = new ClipboardHelperSensors(channel, window, reader);
        sensors.Apply(new HelperPolicy(true, false, false, 30));

        ClipboardUpdate(window);
        await Eventually(() => channel.Sent.Count == 1);
        ClipboardUpdate(window); // e.g. a delayed-render notification, same content
        await Task.Delay(HelperMessageWindow.ClipboardSettleDelay * 3);
        Assert.Single(channel.Sent);
    }

    [Fact]
    public async Task Sensors_NonTextContent_IsReportedWithoutContent()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader { Sequence = 4, Kind = ClipboardContent.Other };
        var channel = new RecordingChannel();
        await using var sensors = new ClipboardHelperSensors(channel, window, reader);
        sensors.Apply(new HelperPolicy(true, false, false, 30));

        ClipboardUpdate(window);
        await Eventually(() => channel.Sent.Count == 1);
        var changed = Assert.IsType<ClipboardChanged>(channel.Sent.Single());
        Assert.Equal((ClipboardContent.Other, (string?)null, (List<string>?)null), (changed.Kind, changed.Text, changed.Files));
        Assert.Null(changed.Validate());
    }

    [Fact]
    public async Task Sensors_NeverInterceptPastesOrCaptureScreens_AndSaySo()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        await using var sensors = new ClipboardHelperSensors(new RecordingChannel(), window, new FakeReader());

        var block = sensors.Apply(new HelperPolicy(true, true, false, 30));
        Assert.True(block.ClipboardWatching);
        Assert.False(block.PasteHookInstalled);
        Assert.Equal(ClipboardHelperSensors.NoPasteInterception, block.Reason);

        var screen = sensors.Apply(new HelperPolicy(false, false, true, 30));
        Assert.False(screen.ScreenCaptureActive);
        Assert.Equal(ClipboardHelperSensors.NoScreenCapture, screen.Reason);
    }

    // ------------------------------------------------------------------
    // Uploader
    // ------------------------------------------------------------------

    private sealed class RecordingHttp : HttpMessageHandler
    {
        public HttpStatusCode Status = HttpStatusCode.OK;
        public List<string> Bodies { get; } = new();
        public List<string> Paths { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Paths.Add(request.RequestUri!.AbsolutePath);
            Bodies.Add(await request.Content!.ReadAsStringAsync(ct));
            return new HttpResponseMessage(Status) { Content = new StringContent("""{"ok":true,"inserted":1}""", Encoding.UTF8, "application/json") };
        }
    }

    private sealed class StaticOptions : IOptionsMonitor<AgentOptions>
    {
        public AgentOptions CurrentValue { get; } = new() { ManagerBaseUrl = "http://manager.test" };
        public AgentOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<AgentOptions, string?> listener) => null;
    }

    private ClipboardEventUploader Uploader(RecordingHttp http)
    {
        var config = new ConfigStore(_dir);
        config.Save(new AgentIdentity("device-1", "token-1", "endpoint-1"));
        return new ClipboardEventUploader(new ManagerApiClient(new HttpClient(http), new StaticOptions()), config, _queue,
            new StaticOptions(), NullLogger<ClipboardEventUploader>.Instance);
    }

    [Fact]
    public async Task Uploader_SendsQueuedEvents_AndRemovesThemOnSuccess()
    {
        await Scan(Text(1, "Card 4111 1111 1111 1111"));
        var http = new RecordingHttp();

        await Uploader(http).FlushOnceAsync(default);

        Assert.Equal("/api/agents/clipboard-events", Assert.Single(http.Paths));
        Assert.Contains("\"event_type\":\"copy\"", http.Bodies[0]);
        Assert.DoesNotContain("4111 1111 1111 1111", http.Bodies[0]);
        Assert.Equal(0, _queue.Count());
    }

    [Fact]
    public async Task Uploader_Failure_KeepsEventsQueued()
    {
        await Scan(Text(1, "Card 4111 1111 1111 1111"));
        var http = new RecordingHttp { Status = HttpStatusCode.InternalServerError };

        await Uploader(http).FlushOnceAsync(default);

        Assert.Single(http.Paths);
        Assert.Equal(1, _queue.Count());
    }

    [Fact]
    public async Task Uploader_EmptyQueue_SendsNothing()
    {
        var http = new RecordingHttp();
        await Uploader(http).FlushOnceAsync(default);
        Assert.Empty(http.Paths);
    }
}
