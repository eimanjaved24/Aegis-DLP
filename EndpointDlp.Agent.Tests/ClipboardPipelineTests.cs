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

// Clipboard security end to end inside the agent: the service-side handler
// (policy gates, clipboard's own detectors, classification, risk, the
// destination rules, sequence handling, privacy), the helper-side sensors
// and the uploader. The pipe itself is covered by SessionHelperIpcTests.
//
// Every policy set here is built WITHOUT a pii_discovery policy unless a
// test says otherwise: clipboard security must work with PII discovery off.
// All values are synthetic (generated Luhn/IBAN numbers, made-up names).
public sealed class ClipboardPipelineTests : IDisposable
{
    private const string MonitorId = "11111111-1111-1111-1111-111111111111";
    private const string BlockId = "22222222-2222-2222-2222-222222222222";
    private const string PiiId = "33333333-3333-3333-3333-333333333333";

    // Never allowed to appear anywhere but the helper's message.
    private const string Canary = "CANARY-7f3a91";

    // Synthetic, Luhn-valid, not a published test number.
    internal const string Card = "4532 0151 1283 0366";
    internal const string CardDigits = "4532015112830366";
    internal const string Cnic = "35202-8765432-1";
    internal const string Email = "zara.synthetic@example-corp.test";
    internal const string Phone = "+92 301 7654321";
    // Built at run time so no token-shaped literal sits in the repository.
    internal static readonly string GitHubToken = "gh" + "p_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2";

    private static readonly InteractiveSessionInfo Alice = new(2, "CORP\\alice");

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "AegisDlpClipboardTests-" + Guid.NewGuid().ToString("N"));
    private readonly ClipboardEventQueue _queue;
    private readonly ClipboardPolicyState _clipboard = new();
    private readonly PhishingDetectionState _phishing = new();
    private readonly CapturingLogger _log = new();
    private readonly HashSet<string> _blocklist = new(StringComparer.OrdinalIgnoreCase);

    public ClipboardPipelineTests()
    {
        Directory.CreateDirectory(_dir);
        _queue = new ClipboardEventQueue(_dir);
        UsePolicies(monitor: true);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    // ------------------------------------------------------------------
    // Fixtures
    // ------------------------------------------------------------------

    // Applies a policy set the way PolicyWorker does. pii: add an ENABLED
    // pii_discovery policy too (independence tests).
    private void UsePolicies(bool monitor = false, bool block = false, ClipboardConfig? monitorConfig = null,
        ClipboardConfig? blockConfig = null, bool pii = false, string hash = "hash-1")
    {
        var items = new List<PolicyItem>();
        if (monitor) items.Add(new PolicyItem(MonitorId, "monitor_clipboard", true, "2026-10-03T00:00:00Z", ClipboardConfig: monitorConfig));
        if (block) items.Add(new PolicyItem(BlockId, "block_sensitive_clipboard", true, "2026-10-03T00:00:00Z", ClipboardConfig: blockConfig));
        if (pii)
        {
            items.Add(new PolicyItem(PiiId, "pii_discovery", true, "2026-10-03T00:00:00Z",
                DiscoveryConfig: new DiscoveryConfig(new List<string> { "desktop" }, new List<string> { "iban" }, new(), new(), "on_change")));
        }
        _clipboard.Apply(ClipboardPolicySnapshot.FromPolicies(items, hash));
    }

    private DateTimeOffset _clock = new(2026, 10, 3, 12, 0, 0, TimeSpan.Zero);

    private ClipboardScanHandler Handler() =>
        new(_clipboard, _phishing, h => _blocklist.Contains(h), _queue, _log, () => _clock);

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

    private static ClipboardChanged Text(uint seq, string text) =>
        new(seq, ClipboardContent.Text, text, false, null, new ClipboardFormatInfo(HasUnicodeText: true, FormatCount: 3, TextSource: "unicode"));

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

    private List<ClipboardEventItem> PasteEvents() =>
        _queue.PeekBatch(10_000).Where(e => e.EventType != ClipboardEventType.Copy).ToList();

    private static Task Paste(ClipboardScanHandler handler, uint seq, string exe, bool intercepted, string method = PasteAttempted.Keyboard) =>
        handler.OnPasteAttemptedAsync(Alice, new PasteAttempted(seq, exe, intercepted, method), default);

    // ------------------------------------------------------------------
    // Independence from PII discovery
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("card_number", "Card on file: " + Card, CardDigits)]
    [InlineData("national_id", "CNIC: " + Cnic, "8765432")]
    [InlineData("email", "Reach me at " + Email, "zara.synthetic")]
    [InlineData("phone", "Mobile " + Phone, "7654321")]
    public async Task PiiDiscoveryOff_MonitoringOn_BlockingOff_DetectsAndLogs(string detector, string text, string raw)
    {
        UsePolicies(monitor: true); // no pii_discovery policy at all

        var (events, verdict) = await Scan(Text(5, text));

        var e = Assert.Single(events);
        Assert.Equal((ClipboardEventType.Copy, TextFindingKind.Clipboard, detector, ClipboardDecisions.Logged),
            (e.EventType, e.FindingKind, e.PrimaryDetector, e.Decision));
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain(raw, json);
        Assert.DoesNotContain(raw, json.Replace(" ", "").Replace("-", ""));
        Assert.Equal((2, "CORP\\alice", MonitorId), (e.WindowsSessionId, e.UserName, e.PolicyId));
        Assert.True(verdict!.Sensitive);
        Assert.False(verdict.Block); // blocking is off
    }

    [Fact]
    public async Task PiiDiscoveryOff_MonitoringOn_BlockingOn_BlocksThePaste()
    {
        UsePolicies(monitor: true, block: true);
        var handler = Handler();

        var (copies, verdict) = await Scan(Text(10, "Card " + Card), handler);
        Assert.True(verdict!.Block);
        Assert.Equal("card_number", Assert.Single(copies).PrimaryDetector);

        await Paste(handler, 10, "chrome.exe", intercepted: true);

        var e = Assert.Single(PasteEvents());
        Assert.Equal((ClipboardEventType.PasteBlocked, ClipboardDecisions.Blocked, "default_block", "chrome.exe", "browser"),
            (e.EventType, e.Decision, e.DecisionReason, e.DestinationProcess, e.DestinationCategory));
        Assert.Equal(BlockId, e.PolicyId);
        Assert.DoesNotContain(CardDigits, JsonSerializer.Serialize(e));
    }

    [Fact]
    public async Task PiiDiscoveryPolicy_DoesNotChangeClipboardDetection()
    {
        // pii_discovery on with ONLY the iban detector: clipboard still finds
        // the card, the CNIC and the email -- its own detector set applies.
        UsePolicies(monitor: true, pii: true);
        var (events, _) = await Scan(Text(1, $"Card {Card}; CNIC {Cnic}; {Email}"));
        var detectors = Assert.Single(events).Findings!.Select(f => f.Detector).OrderBy(d => d).ToArray();
        Assert.Equal(new[] { "card_number", "email", "national_id" }, detectors);
    }

    [Fact]
    public async Task ClipboardOff_PiiDiscoveryOn_NothingIsScanned()
    {
        UsePolicies(pii: true);
        var (events, verdict) = await Scan(Text(1, "Card " + Card));
        Assert.Empty(events);
        Assert.Null(verdict);
    }

    // ------------------------------------------------------------------
    // Ordinary content
    // ------------------------------------------------------------------

    [Theory]
    [InlineData("Lunch at 1? The report is on the shared drive.")]
    [InlineData("Order 1234567812345678 shipped")] // 16 digits, not Luhn-valid, no card context
    [InlineData("var password = getPassword();\nif (password == null) return;")]
    [InlineData("See https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard")]
    public async Task OrdinaryText_NoEvents_NotSensitive(string text)
    {
        var (events, verdict) = await Scan(Text(1, text));
        Assert.Empty(events);
        Assert.Equal(new ClipboardVerdict(1, false), verdict);
    }

    [Fact]
    public async Task ImageContent_IsIgnoredByDefault_AndNeverRead()
    {
        var image = new ClipboardChanged(1, ClipboardContent.Other, null, false, null,
            new ClipboardFormatInfo(HasImage: true, FormatCount: 2, ImageFormat: "dibv5", ImageWidth: 800, ImageHeight: 600, ImageBitsPerPixel: 32, ImageBytes: 1_920_124));
        var (events, verdict) = await Scan(image);
        Assert.Empty(events);
        Assert.False(verdict!.Sensitive);
    }

    [Fact]
    public async Task ImageContent_LoggedWhenThePolicySaysSo_MetadataOnly()
    {
        UsePolicies(monitor: true, monitorConfig: new ClipboardConfig(Handling: new() { ["images"] = "log" }));
        var image = new ClipboardChanged(1, ClipboardContent.Other, null, false, null,
            new ClipboardFormatInfo(HasImage: true, FormatCount: 2, ImageFormat: "png", ImageWidth: 800, ImageHeight: 600, ImageBytes: 1000));
        var e = Assert.Single((await Scan(image)).Events);
        Assert.Equal((ClipboardContentKinds.Image, "image", ClipboardSensitivityLevels.Internal), (e.ContentKind, e.PrimaryDetector, e.Sensitivity));
        Assert.Equal((800, 600, "png"), (e.ContentMeta!.ImageWidth, e.ContentMeta.ImageHeight, e.ContentMeta.ImageFormat));
    }

    [Fact]
    public async Task ExcludedContent_IsNeverScanned()
    {
        var excluded = new ClipboardChanged(1, ClipboardContent.Other, null, false, null,
            new ClipboardFormatInfo(Excluded: true, ExtractionStatus: ClipboardExtractionStatus.Excluded));
        var (events, verdict) = await Scan(excluded);
        Assert.Empty(events);
        Assert.False(verdict!.Sensitive);
    }

    // ------------------------------------------------------------------
    // Detection categories and the event shape
    // ------------------------------------------------------------------

    [Fact]
    public async Task Secret_IsRestricted_WithMaskedEvidence_AndAnExplainedRisk()
    {
        var (events, _) = await Scan(Text(1, "export GITHUB_TOKEN=" + GitHubToken));

        var e = Assert.Single(events);
        Assert.Equal((ClipboardDetectors.ApiKey, ClipboardSensitivityLevels.Restricted, ClipboardTextTypes.ApiKey),
            (e.PrimaryDetector, e.Sensitivity, e.TextType));
        var finding = Assert.Single(e.Findings!);
        Assert.StartsWith("ghp_****", finding.MaskedValue);
        Assert.DoesNotContain(GitHubToken, JsonSerializer.Serialize(e));
        Assert.DoesNotContain(GitHubToken[4..12], JsonSerializer.Serialize(e));
        Assert.True(e.RiskScore >= 50);
        Assert.Equal(ClipboardRiskScorer.BandOf(e.RiskScore!.Value), e.RiskBand);
        Assert.Contains(e.RiskReasons!, r => r.Code == "content:api_key");
        Assert.Equal(e.RiskScore, Math.Clamp(e.RiskReasons!.Sum(r => r.Points), 0, 100));
    }

    [Fact]
    public async Task Event_HasAUniqueId_PolicyHash_AndContentMetadata()
    {
        UsePolicies(monitor: true, hash: "resolved-hash-abc");
        var handler = Handler();
        var a = Assert.Single((await Scan(Text(1, "Card " + Card), handler)).Events);
        var b = Assert.Single((await Scan(Text(2, "Card " + Card), handler)).Events);

        Assert.True(Guid.TryParse(a.EventId, out _));
        Assert.NotEqual(a.EventId, b.EventId);
        Assert.Equal("resolved-hash-abc", a.PolicyHash);
        Assert.Equal(("Card ".Length + Card.Length, "unicode", "ok"), (a.ContentMeta!.SizeChars, a.ContentMeta.TextSource, a.ContentMeta.ExtractionStatus));
    }

    [Fact]
    public async Task CopiedFiles_AreJudgedByNameOnly_AndNamesAreOmittedByDefault()
    {
        var change = new ClipboardChanged(1, ClipboardContent.Files, null, false, new List<string> { "id_rsa", "notes.txt", "prod-backup.sql" },
            new ClipboardFormatInfo(HasFiles: true, FormatCount: 4));
        var e = Assert.Single((await Scan(change)).Events);
        Assert.Equal((ClipboardContentKinds.Files, ClipboardDetectors.SensitiveFile), (e.ContentKind, e.PrimaryDetector));
        Assert.Equal(3, e.ContentMeta!.FileCount);
        Assert.Equal(new[] { "(none)", "sql", "txt" }, e.ContentMeta.FileExtensions);
        Assert.Null(e.ContentMeta.FileNames);
        Assert.DoesNotContain("prod-backup", JsonSerializer.Serialize(e));
    }

    [Fact]
    public async Task CopiedFiles_NamesIncluded_OnlyWhenThePolicyAllows()
    {
        UsePolicies(monitor: true, monitorConfig: new ClipboardConfig(IncludeFileNames: true));
        var change = new ClipboardChanged(1, ClipboardContent.Files, null, false, new List<string> { "vault.kdbx" }, new ClipboardFormatInfo(HasFiles: true));
        var e = Assert.Single((await Scan(change)).Events);
        Assert.Equal(new[] { "vault.kdbx" }, e.ContentMeta!.FileNames);
    }

    [Fact]
    public async Task HtmlCopy_IsClassifiedAsHtml()
    {
        var change = new ClipboardChanged(1, ClipboardContent.Text, "IBAN GB02NWBK60161331926820", false, null,
            new ClipboardFormatInfo(HasHtml: true, FormatCount: 5, TextSource: "html"));
        var e = Assert.Single((await Scan(change)).Events);
        Assert.Equal((ClipboardContentKinds.Html, ClipboardDetectors.Iban, ClipboardTextTypes.Iban), (e.ContentKind, e.PrimaryDetector, e.TextType));
    }

    // ------------------------------------------------------------------
    // Suspicious URLs: the shared analyzer, through clipboard's own detector
    // ------------------------------------------------------------------

    [Fact]
    public async Task KnownBadUrl_IsReportedByHostOnly_EvenWithPhishingPolicyOff()
    {
        _phishing.Enabled = false; // clipboard's suspicious_url detector does not need detect_phishing_url
        _blocklist.Add("malware.example.net");

        var (events, verdict) = await Scan(Text(1, "open https://malware.example.net/payload?token=s3cr3t-" + Canary));

        var e = Assert.Single(events);
        var finding = Assert.Single(e.Findings!);
        Assert.Equal((ClipboardDetectors.SuspiciousUrl, "malware.example.net/****"), (finding.Detector, finding.MaskedValue));
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain("payload", json);
        Assert.DoesNotContain(Canary, json);
        Assert.True(verdict!.Sensitive);
        Assert.False(verdict.Block); // URLs are logged, not blocked, by default
    }

    [Fact]
    public async Task UrlDetector_CanBeSwitchedOff()
    {
        UsePolicies(monitor: true, monitorConfig: new ClipboardConfig(Handling: new() { ["urls"] = "ignore" }));
        _blocklist.Add("malware.example.net");
        Assert.Empty((await Scan(Text(1, "https://malware.example.net/"))).Events);
    }

    // ------------------------------------------------------------------
    // Clipboard policy settings
    // ------------------------------------------------------------------

    [Fact]
    public async Task OnlyTheDetectorsThePolicyEnables_Run()
    {
        UsePolicies(monitor: true, monitorConfig: new ClipboardConfig(Detectors: new() { "iban" }));
        var e = Assert.Single((await Scan(Text(1, $"Card {Card}, IBAN GB02NWBK60161331926820"))).Events);
        Assert.Equal(new[] { "iban" }, e.Findings!.Select(f => f.Detector));
    }

    [Fact]
    public async Task MinConfidence_DropsWeakFindings()
    {
        // An email address alone is 0.6 confidence.
        UsePolicies(monitor: true, monitorConfig: new ClipboardConfig(MinConfidence: 0.7));
        Assert.Empty((await Scan(Text(1, "Reach me at " + Email))).Events);
    }

    [Fact]
    public async Task MinRisk_DropsLowRiskEvents()
    {
        UsePolicies(monitor: true, monitorConfig: new ClipboardConfig(MinRisk: 40));
        var (events, verdict) = await Scan(Text(1, "Reach me at " + Email)); // risk ~12
        Assert.Empty(events);
        Assert.False(verdict!.Sensitive);
        Assert.Single((await Scan(Text(2, "Card " + Card))).Events);
    }

    [Fact]
    public async Task HandlingLog_ReportsButDoesNotBlock()
    {
        UsePolicies(monitor: true, block: true, monitorConfig: new ClipboardConfig(Handling: new() { ["financial"] = "log" }));
        var (_, verdict) = await Scan(Text(1, "Card " + Card));
        Assert.True(verdict!.Sensitive);
        Assert.False(verdict.Block);
    }

    [Fact]
    public async Task IdentityData_IsLoggedNotBlocked_ByDefault()
    {
        UsePolicies(monitor: true, block: true);
        var (_, verdict) = await Scan(Text(1, "Reach me at " + Email));
        Assert.True(verdict!.Sensitive);
        Assert.False(verdict.Block);
    }

    [Fact]
    public void Settings_FromTheTwoPolicies_DetectionFromMonitor_DestinationRulesFromBlock()
    {
        var s = ClipboardSecuritySettings.From(
            new ClipboardConfig(Detectors: new() { "card_number" }, MinConfidence: 0.8, BlockedApps: new() { "ignored.exe" }),
            new ClipboardConfig(PasteBlockMode: "listed_apps_only", BlockedApps: new() { "Slack.exe", "C:\\Tools\\PuTTY.EXE" }, AllowedApps: new() { "code" }));
        Assert.Equal(new[] { "card_number" }, s.Detection.EnabledDetectors);
        Assert.Equal(0.8, s.Detection.MinConfidence);
        Assert.Equal(ClipboardBlockModes.ListedAppsOnly, s.BlockMode);
        Assert.Equal(new[] { "putty.exe", "slack.exe" }, s.BlockedApps);
        Assert.Equal(new[] { "code.exe" }, s.AllowedApps);
        Assert.Equal(ClipboardEnforcement.KeyboardAndClipboard, s.Enforcement);
    }

    [Fact]
    public void Settings_Equality_IsByValue()
    {
        var a = ClipboardSecuritySettings.From(new ClipboardConfig(BlockedApps: new() { "slack.exe" }), null);
        var b = ClipboardSecuritySettings.From(new ClipboardConfig(BlockedApps: new() { "SLACK.EXE" }), null);
        var c = ClipboardSecuritySettings.From(new ClipboardConfig(BlockedApps: new() { "teams.exe" }), null);
        Assert.Equal(a, b);
        Assert.NotEqual(a, c);
    }

    // ------------------------------------------------------------------
    // Policy gates
    // ------------------------------------------------------------------

    [Fact]
    public async Task MonitoringOff_DroppedUnscanned_NoVerdict()
    {
        _clipboard.Apply(ClipboardPolicySnapshot.Off);
        var (events, verdict) = await Scan(Text(1, "Card " + Card));
        Assert.Empty(events);
        Assert.Null(verdict);
    }

    [Fact]
    public async Task BlockingAlone_ImpliesMonitoring_AndAttributesCopiesToIt()
    {
        UsePolicies(block: true);
        var (events, verdict) = await Scan(Text(1, "Card " + Card));
        var e = Assert.Single(events);
        Assert.Equal(ClipboardEventType.Copy, e.EventType);
        Assert.Equal(BlockId, e.PolicyId);
        Assert.True(verdict!.Block);
    }

    [Fact]
    public async Task ScreenReports_AreNotAcceptedInThisBuild()
    {
        var handler = Handler();
        await handler.OnScreenTextAsync(Alice, new ScreenTextCaptured("Card " + Card, false, "x.exe"), default);
        Assert.Equal(0, _queue.Count());
    }

    // ------------------------------------------------------------------
    // Pastes: allowed and blocked, validated against the service's record
    // ------------------------------------------------------------------

    private void BlockingOn(ClipboardConfig? blockConfig = null) => UsePolicies(monitor: true, block: true, blockConfig: blockConfig);

    [Fact]
    public async Task BlockingOff_SensitivePaste_IsAllowedAndLogged()
    {
        var handler = Handler(); // monitor_clipboard only
        await Scan(Text(10, "Card " + Card), handler);

        await Paste(handler, 10, "notepad.exe", intercepted: false);

        var e = Assert.Single(PasteEvents());
        Assert.Equal((ClipboardEventType.Paste, ClipboardDecisions.Allowed, "blocking_off", PasteAttempted.Keyboard),
            (e.EventType, e.Decision, e.DecisionReason, e.PasteMethod));
        Assert.Equal(MonitorId, e.PolicyId);
    }

    [Fact]
    public async Task BlockedReport_WhileOnlyMonitoring_IsDropped()
    {
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Empty(PasteEvents());
    }

    [Fact]
    public async Task BlockedPaste_CarriesTheServicesOwnFindings_AndNoRawContent()
    {
        BlockingOn();
        var handler = Handler();
        var (copies, _) = await Scan(Text(10, Canary + " Card " + Card), handler);

        await Paste(handler, 10, "notepad.exe", intercepted: true);

        var e = Assert.Single(PasteEvents());
        Assert.Equal(copies.Single().Findings!.Select(f => f.MaskedValue), e.Findings!.Select(f => f.MaskedValue));
        Assert.Equal((2, "CORP\\alice", BlockId), (e.WindowsSessionId, e.UserName, e.PolicyId));
        Assert.True(e.RiskScore > copies.Single().RiskScore); // a blocked paste adds operation risk
        var json = JsonSerializer.Serialize(e);
        Assert.DoesNotContain(Canary, json);
        Assert.DoesNotContain(CardDigits, json);
        Assert.DoesNotContain(Canary, string.Join("\n", _log.Lines));
    }

    [Fact]
    public async Task BlockedApp_TakesPrecedence_OverAllowedApp()
    {
        BlockingOn(new ClipboardConfig(BlockedApps: new() { "slack.exe" }, AllowedApps: new() { "slack.exe", "code.exe" }));
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        await Paste(handler, 10, "slack.exe", intercepted: true);
        await Paste(handler, 10, "code.exe", intercepted: false);

        var events = PasteEvents();
        Assert.Equal(new[] { ("paste_blocked", "blocked_app"), ("paste", "allowed_app") },
            events.Select(e => (e.EventType, e.DecisionReason!)));
        Assert.Contains(events[0].RiskReasons!, r => r.Code == "destination:blocked_app");
        Assert.Contains(events[1].RiskReasons!, r => r.Code == "destination:allowed_app");
    }

    [Fact]
    public async Task ListedAppsOnlyMode_AllowsUnlistedDestinations()
    {
        BlockingOn(new ClipboardConfig(PasteBlockMode: "listed_apps_only", BlockedApps: new() { "chrome.exe" }));
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        await Paste(handler, 10, "notepad.exe", intercepted: false);
        Assert.Equal("default_allow", Assert.Single(PasteEvents()).DecisionReason);
    }

    [Fact]
    public async Task HandlingLog_PasteIsAllowed_WithReason()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Reach me at " + Email), handler); // identity: logged by default

        await Paste(handler, 10, "chrome.exe", intercepted: false);
        Assert.Equal("handling_log", Assert.Single(PasteEvents()).DecisionReason);
    }

    [Fact]
    public async Task ClipboardReadPaste_IsRecordedWithItsMethod()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        await Paste(handler, 10, "winword.exe", intercepted: true, PasteAttempted.ClipboardRead);
        var e = Assert.Single(PasteEvents());
        Assert.Equal((PasteAttempted.ClipboardRead, "office"), (e.PasteMethod, e.DestinationCategory));
    }

    [Fact]
    public async Task PasteReport_ForContentNotFoundSensitive_IsDropped()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "nothing sensitive here"), handler);

        await Paste(handler, 10, "notepad.exe", intercepted: true);
        await Paste(handler, 99, "notepad.exe", intercepted: true); // never seen
        await Paste(handler, 10, "notepad.exe", intercepted: false);
        Assert.Empty(PasteEvents());
    }

    [Fact]
    public async Task PasteReport_ForReplacedSensitiveContent_IsDropped()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);
        await Scan(Text(11, "plain text"), handler); // replaced

        await Paste(handler, 10, "notepad.exe", intercepted: true);
        await Paste(handler, 11, "notepad.exe", intercepted: true);
        Assert.Empty(PasteEvents());
    }

    [Fact]
    public async Task PasteReport_IsSessionBound()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        await handler.OnPasteAttemptedAsync(new InteractiveSessionInfo(3, "CORP\\bob"), new PasteAttempted(10, "notepad.exe", true), default);
        Assert.Empty(PasteEvents());
    }

    [Fact]
    public async Task PasteReport_AfterBlockingTurnedOff_IsDropped()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        UsePolicies(monitor: true);
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Empty(PasteEvents());
    }

    // A finding from an earlier blocking period must never back a blocked
    // report after blocking was switched off and on again.
    [Fact]
    public async Task PasteReport_AfterBlockingToggledOffAndOn_IsDropped_UntilNewContent()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        UsePolicies(monitor: true);               // blocking off
        UsePolicies(monitor: true, block: true);  // and on again
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Empty(PasteEvents());

        await Scan(Text(11, "Card " + Card), handler); // copied in this period
        await Paste(handler, 11, "notepad.exe", intercepted: true);
        Assert.Single(PasteEvents());
    }

    [Fact]
    public async Task BlockedReport_ForAFindingMadeWhileOnlyMonitoring_IsDropped()
    {
        var handler = Handler(); // monitor_clipboard only
        await Scan(Text(10, "Card " + Card), handler);

        BlockingOn();
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Empty(PasteEvents());
    }

    [Fact]
    public async Task MonitoringToggled_WhileBlockingStaysOn_DoesNotInvalidate()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        UsePolicies(block: true); // monitor_clipboard off, blocking still on
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Single(PasteEvents());
    }

    [Fact]
    public async Task PasteReport_AfterHelperReconnect_IsDropped()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        handler.OnDisconnected(Alice); // helper restarted: nothing carried over
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Empty(PasteEvents());
    }

    [Fact]
    public async Task RepeatedReports_AreOneEventPerInterval()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        for (var i = 0; i < 5; i++)
        {
            await Paste(handler, 10, "notepad.exe", intercepted: true);
        }
        Assert.Single(PasteEvents());

        _clock += ClipboardScanHandler.PasteEventInterval;
        await Paste(handler, 10, "notepad.exe", intercepted: true);
        Assert.Equal(2, PasteEvents().Count);
    }

    [Theory]
    [InlineData("slack.exe", "Slack")]
    [InlineData("SLACK.EXE", "Slack")]
    [InlineData("ms-teams.exe", "Microsoft Teams")]
    [InlineData("Teams.exe", "Microsoft Teams")]
    [InlineData("WhatsApp.exe", "WhatsApp Desktop")]
    [InlineData("OUTLOOK.EXE", "Outlook")]
    [InlineData("Telegram.exe", "Telegram Desktop")]
    [InlineData("chrome.exe", "Browser (chrome)")]
    [InlineData("msedge.exe", "Browser (msedge)")]
    [InlineData("firefox", "Browser (firefox)")]
    [InlineData("notepad.exe", null)]           // unknown: no label, the process name stays
    [InlineData("notslack.exe", null)]          // exact match only, never a substring
    [InlineData("slackware-tool.exe", null)]
    [InlineData("unknown", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void DestinationLabel_ComesFromTheExecutableNameOnly(string? process, string? expected) =>
        Assert.Equal(expected, PasteDestinationLabels.ForProcess(process));

    [Fact]
    public async Task BlockedPaste_IntoAKnownApp_CarriesItsLabelAndCategory()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        await Paste(handler, 10, "slack.exe", intercepted: true);

        var e = Assert.Single(PasteEvents());
        Assert.Equal(("slack.exe", "Slack", "messaging"), (e.DestinationProcess, e.DestinationLabel, e.DestinationCategory));
    }

    [Fact]
    public async Task DestinationName_FromTheHelper_IsSanitizedAndNormalized()
    {
        BlockingOn();
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);

        await Paste(handler, 10, "Bad\r\nName.EXE", intercepted: true);
        Assert.Equal("badname.exe", Assert.Single(PasteEvents()).DestinationProcess);
    }

    [Fact]
    public async Task RapidCopyThenPaste_AddsBehaviourRisk()
    {
        var handler = Handler();
        await Scan(Text(10, "Card " + Card), handler);
        _clock += TimeSpan.FromSeconds(3);
        await Paste(handler, 10, "powershell.exe", intercepted: false);

        var e = Assert.Single(PasteEvents());
        Assert.Contains(e.RiskReasons!, r => r.Code == "behavior:rapid_copy_paste");
        Assert.Contains(e.RiskReasons!, r => r.Code == "destination:terminal");
    }

    [Fact]
    public async Task RepeatedSensitiveCopies_AddBehaviourRisk()
    {
        var handler = Handler();
        ClipboardEventItem? last = null;
        for (uint seq = 1; seq <= 3; seq++)
        {
            last = Assert.Single((await Scan(Text(seq, "Card " + Card), handler)).Events);
            _clock += TimeSpan.FromMinutes(1);
        }
        Assert.Contains(last!.RiskReasons!, r => r.Code == "behavior:repeated_sensitive_copies");
    }

    // ------------------------------------------------------------------
    // Sequence numbers
    // ------------------------------------------------------------------

    [Fact]
    public async Task DuplicateAndOlderSequences_AreIgnored()
    {
        var handler = Handler();
        var card = "Card " + Card;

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
            var r = await Scan(Text(seq, seq % 2 == 0 ? "Card " + Card : "nothing here"), handler);
            verdicts += r.Verdict is null ? 0 : 1;
        }
        Assert.Equal(40, verdicts);
        Assert.Equal(20, _queue.Count());
    }

    // ------------------------------------------------------------------
    // Privacy: no raw clipboard text in logs, queue file or exceptions
    // ------------------------------------------------------------------

    [Fact]
    public async Task RawSecrets_NeverReachLogsOrTheQueueFile()
    {
        _blocklist.Add("malware.example.net");
        var privateKey = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA" + Canary + "q8\n-----END RSA PRIVATE KEY-----";
        var text = $"{Canary} card {Card} iban GB02NWBK60161331926820 password: Hunter{Canary}!9 token={GitHubToken}\n{privateKey}\nhttps://malware.example.net/{Canary}";

        await Scan(Text(1, text));

        Assert.NotEqual(0, _queue.Count());
        var all = string.Join("\n", _log.Lines);
        foreach (var secret in new[] { Canary, CardDigits, "4532", "GB02NWBK", GitHubToken, "MIIEow" })
        {
            Assert.DoesNotContain(secret, all);
        }

        var file = QueueFileText(); // DPAPI envelopes on disk
        Assert.DoesNotContain(Canary, file);
        Assert.DoesNotContain("malware", file);
        var decrypted = JsonSerializer.Serialize(_queue.PeekBatch(100)); // even decrypted
        foreach (var secret in new[] { Canary, CardDigits, Card, "GB02NWBK6016", GitHubToken, "MIIEow", "Hunter" })
        {
            Assert.DoesNotContain(secret, decrypted);
        }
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
        await SessionHelperProtocol.WriteAsync(client, Text(1, Canary + " " + Card), default);
        await Eventually(() => _log.Lines.Any(l => l.Contains("handling a clipboard_changed message failed")));
        client.Dispose();
        await run.WaitAsync(TimeSpan.FromSeconds(10));

        var all = string.Join("\n", _log.Lines);
        Assert.Contains("InvalidOperationException", all);
        Assert.DoesNotContain(Canary, all);
        Assert.DoesNotContain("4532", all);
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

    [Theory]
    [InlineData("C:\\Users\\alice\\secret.txt")]
    [InlineData("../secret.txt")]
    [InlineData("D:secret.txt")]
    public void FilePaths_AreProtocolViolations_OnlyBaseNamesCross(string path)
    {
        var change = new ClipboardChanged(1, ClipboardContent.Files, null, false, new List<string> { path });
        Assert.Equal("invalid file name", change.Validate());
        Assert.Null(new ClipboardChanged(1, ClipboardContent.Files, null, false, new List<string> { "secret.txt" }).Validate());
    }

    [Fact]
    public void FormatInfo_IsValidated()
    {
        Assert.NotNull(new ClipboardChanged(1, ClipboardContent.Other, null, false, null, new ClipboardFormatInfo(TextSource: "ole")).Validate());
        Assert.NotNull(new ClipboardChanged(1, ClipboardContent.Other, null, false, null, new ClipboardFormatInfo(ExtractionStatus: "weird")).Validate());
        Assert.Null(new ClipboardChanged(1, ClipboardContent.Text, "x", false, new List<string> { "a.txt" },
            new ClipboardFormatInfo(HasUnicodeText: true, HasFiles: true, TextSource: "unicode")).Validate()); // mixed
    }

    // ------------------------------------------------------------------
    // Helper-side sensors (real hidden window, fake clipboard)
    // ------------------------------------------------------------------

    private sealed class FakeReader : IClipboardReader
    {
        public uint Sequence;
        public string Kind = ClipboardContent.Text;
        public string? Text = "hello";
        public List<string>? Files;
        public ClipboardFormatInfo? Formats;
        public int Reads;
        public bool Busy;

        public uint CurrentSequence() => Sequence;

        public ClipboardSnapshot? Read(IntPtr owner, int maxTextChars)
        {
            Interlocked.Increment(ref Reads);
            return Busy ? null : new ClipboardSnapshot(Sequence, Kind, Kind == ClipboardContent.Text ? Text : null, false, Files, Formats);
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

    private sealed class NoHook : IPasteHook
    {
        public bool IsInstalled => true;
        public bool TryStart(out string? error) { error = null; return true; }
        public void Dispose() { }
    }

    private static ClipboardHelperSensors Sensors(RecordingChannel channel, HelperMessageWindow window, FakeReader reader) =>
        new(channel, window, reader, (_, _) => new NoHook(), enableGuard: false);

    [Fact]
    public async Task Sensors_ReadNothingUntilPolicyAllows_AndStopWhenItDoesNot()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader { Sequence = 1 };
        var channel = new RecordingChannel();
        await using var sensors = Sensors(channel, window, reader);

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
        Assert.Equal(1, reader.Reads); // nothing read while off
    }

    [Fact]
    public async Task Sensors_ABurstOfChanges_IsReadOnce()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader { Sequence = 1 };
        var channel = new RecordingChannel();
        await using var sensors = Sensors(channel, window, reader);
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
        await using var sensors = Sensors(channel, window, reader);
        sensors.Apply(new HelperPolicy(true, false, false, 30));

        ClipboardUpdate(window);
        await Eventually(() => channel.Sent.Count == 1);
        ClipboardUpdate(window); // e.g. a delayed-render notification, same content
        await Task.Delay(HelperMessageWindow.ClipboardSettleDelay * 3);
        Assert.Single(channel.Sent);
    }

    [Fact]
    public async Task Sensors_ForwardFileNamesAndFormatMetadata()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var reader = new FakeReader
        {
            Sequence = 4, Kind = ClipboardContent.Files, Files = new() { "report.xlsx" },
            Formats = new ClipboardFormatInfo(HasFiles: true, FormatCount: 6),
        };
        var channel = new RecordingChannel();
        await using var sensors = Sensors(channel, window, reader);
        sensors.Apply(new HelperPolicy(true, false, false, 30));

        ClipboardUpdate(window);
        await Eventually(() => channel.Sent.Count == 1);
        var changed = Assert.IsType<ClipboardChanged>(channel.Sent.Single());
        Assert.Equal((ClipboardContent.Files, (string?)null), (changed.Kind, changed.Text));
        Assert.Equal(new[] { "report.xlsx" }, changed.Files);
        Assert.Equal(6, changed.Formats!.FormatCount);
        Assert.Null(changed.Validate());
    }

    [Fact]
    public async Task Sensors_NeverCaptureScreens_AndSaySo()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        await using var sensors = Sensors(new RecordingChannel(), window, new FakeReader());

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
        await Scan(Text(1, "Card " + Card));
        var http = new RecordingHttp();

        await Uploader(http).FlushOnceAsync(default);

        Assert.Equal("/api/agents/clipboard-events", Assert.Single(http.Paths));
        Assert.Contains("\"event_type\":\"copy\"", http.Bodies[0]);
        Assert.Contains("\"finding_kind\":\"clipboard\"", http.Bodies[0]);
        Assert.Contains("\"event_id\":", http.Bodies[0]);
        Assert.DoesNotContain(CardDigits, http.Bodies[0]);
        Assert.DoesNotContain(Card, http.Bodies[0]);
        Assert.Equal(0, _queue.Count());
    }

    [Fact]
    public async Task Uploader_Failure_KeepsEventsQueued()
    {
        await Scan(Text(1, "Card " + Card));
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
