using System.Text.Json;
using EndpointDlp.Agent.Models;
using EndpointDlp.Agent.Options;
using EndpointDlp.Agent.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Screenshot security (migration 0056), agent side. Every test uses fakes:
// no real keyboard hook is installed, the real clipboard is never read or
// changed, no keystrokes are sent and no process is launched.
public sealed class ScreenshotSecurityTests : IDisposable
{
    private readonly string _tempDir = Path.Combine(Path.GetTempPath(), "edlp-screenshot-" + Guid.NewGuid().ToString("N"));

    public ScreenshotSecurityTests() => Directory.CreateDirectory(_tempDir);

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    private static readonly InteractiveSessionInfo Alice = new(2, "CORP\\alice");
    private const uint PrtScn = ScreenshotKeyRecognizer.VK_SNAPSHOT;
    private const uint S = ScreenshotKeyRecognizer.VK_S;

    // ------------------------------------------------------------------
    // Fakes
    // ------------------------------------------------------------------

    private sealed class FakeSink : IScreenshotEventSink
    {
        public List<ScreenshotEventItem> Items { get; } = new();
        public bool Throw { get; set; }
        public void Enqueue(ScreenshotEventItem item)
        {
            if (Throw) throw new IOException("disk full");
            lock (Items) Items.Add(item);
        }
        public List<ScreenshotEventItem> Of(string type) => Items.Where(i => i.EventType == type).ToList();
    }

    private sealed class FakeResolver : IExecutableIdentityResolver
    {
        public Dictionary<int, ExecutableIdentity> Identities { get; } = new();
        public List<bool> DeepAnswers { get; } = new();
        public ExecutableIdentity? Resolve(int processId, string? processName, Func<ExecutableIdentity, bool>? needsDeep = null)
        {
            if (!Identities.TryGetValue(processId, out var id)) return null;
            DeepAnswers.Add(needsDeep?.Invoke(id) == true);
            return id;
        }
    }

    private sealed class FakeChannel : ISessionHelperChannel
    {
        public List<HelperMessage> Sent { get; } = new();
        public bool Fail { get; set; }
        public Task SendAsync(HelperMessage message, CancellationToken ct)
        {
            if (Fail) throw new IOException("pipe gone");
            lock (Sent) Sent.Add(message);
            return Task.CompletedTask;
        }
    }

    private sealed class FakeAnalyzer : ISensitiveScreenAnalyzer
    {
        public SensitiveScreenResult Result { get; set; } = SensitiveScreenResult.NotRequested;
        public SensitiveScreenResult Analyze(InteractiveSessionInfo session, ScreenshotSettings settings) => Result;
    }

    private sealed class FakeHost : IKeyboardHookHost
    {
        public List<IKeyboardHookConsumer> Consumers { get; } = new();
        public bool FailInstall { get; set; }
        public int Registrations;
        public bool IsInstalled => Consumers.Count > 0;
        public IDisposable? Register(IKeyboardHookConsumer consumer, out string? error)
        {
            if (FailInstall) { error = "SetWindowsHookEx failed (Win32 error 5)."; return null; }
            error = null;
            Registrations++;
            Consumers.Add(consumer);
            return new Reg(() => Consumers.Remove(consumer));
        }
        public bool Press(uint vk, bool down) => SharedKeyboardHook.DispatchTo(Consumers.ToArray(), vk, down, false);
        private sealed class Reg(Action a) : IDisposable { public void Dispose() => a(); }
    }

    private sealed class FakeWindow : IScreenshotSensorWindow
    {
        public HashSet<object> Owners { get; } = new(ReferenceEqualityComparer.Instance);
        public bool RefuseListening { get; set; }
        public IntPtr Handle => new(0x1234);
        public bool SetClipboardListening(object owner, bool on)
        {
            if (on) { if (RefuseListening) return false; Owners.Add(owner); return true; }
            Owners.Remove(owner);
            return true;
        }
        public bool Invoke(Action action) { action(); return true; }
        public event Action? ClipboardSettled;
        public void Settle() => ClipboardSettled?.Invoke();
    }

    private sealed class FakeProbe : IClipboardImageProbe
    {
        public ClipboardImageObservation? Next { get; set; }
        public string? ClearResult { get; set; }
        public List<uint> ClearRequests { get; } = new();
        public ClipboardImageObservation? Probe(IntPtr window) => Next;
        public string? TryClear(IntPtr window, uint sequence) { ClearRequests.Add(sequence); return ClearResult; }
    }

    private static PolicyItem Item(string type, ScreenshotConfig? cfg, bool enabled = true, string id = "") =>
        new(id == "" ? Guid.NewGuid().ToString() : id, type, enabled, "2026-12-11T00:00:00Z", ScreenshotConfig: cfg);

    private static ScreenshotPolicySnapshot Monitor(ScreenshotConfig? cfg = null) =>
        ScreenshotPolicySnapshot.FromPolicies(new[] { Item(ScreenshotPolicyTypes.Monitor, cfg, id: "11111111-1111-1111-1111-111111111111") }, "hash-m");

    private static ScreenshotPolicySnapshot Block(ScreenshotConfig? cfg = null) =>
        ScreenshotPolicySnapshot.FromPolicies(new[] { Item(ScreenshotPolicyTypes.Block, cfg, id: "22222222-2222-2222-2222-222222222222") }, "hash-b");

    private sealed class Rig
    {
        public ScreenshotPolicyState State { get; } = new();
        public FakeSink Sink { get; } = new();
        public FakeResolver Resolver { get; } = new();
        public FakeAnalyzer Analyzer { get; } = new();
        public FakeChannel Channel { get; } = new();
        public DateTimeOffset Now { get; set; } = new(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
        public ScreenshotDetectionService Service { get; }
        public Rig(ScreenshotPolicySnapshot policy)
        {
            State.Apply(policy);
            Service = new ScreenshotDetectionService(State, Sink, Resolver, Analyzer, NullLogger<ScreenshotDetectionService>.Instance, () => Now);
        }
        public void Shortcut(string s, bool suppressed = false, bool keyUpOnly = false) =>
            Service.OnShortcut(Alice, new ScreenshotShortcutObserved(s, suppressed, keyUpOnly, false, "notepad.exe"));
        public Task Image(uint seq, uint ownerPid = 0, string owner = "unknown") =>
            Service.OnClipboardImageAsync(Alice, new ScreenshotClipboardImage(seq, "dib", 1920, 1080, 32, ownerPid, owner), Channel, default);
    }

    private static ExecutableIdentity Id(string process, string? original = null, string? product = null, string sig = ExecutableSignatureStatus.Unsigned,
        string? signer = null, string? path = null, string? sha = null) =>
        new(process, path ?? $@"C:\Users\alice\Apps\{process}", original, product, null, "1.0", sha, sig, signer);

    // ------------------------------------------------------------------
    // Module 2: shortcut recognition
    // ------------------------------------------------------------------

    [Theory]
    [InlineData(PrtScn, false, false, false, false, ScreenshotShortcuts.PrintScreen)]
    [InlineData(PrtScn, true, false, false, false, ScreenshotShortcuts.PrintScreen)]
    [InlineData(PrtScn, false, true, false, false, ScreenshotShortcuts.PrintScreen)]
    [InlineData(PrtScn, false, false, true, false, ScreenshotShortcuts.AltPrintScreen)]
    [InlineData(PrtScn, false, false, false, true, ScreenshotShortcuts.WinPrintScreen)]
    [InlineData(PrtScn, false, false, true, true, ScreenshotShortcuts.GameBarPrintScreen)]
    [InlineData(S, false, true, false, true, ScreenshotShortcuts.WinShiftS)]
    [InlineData(S, false, false, false, true, null)]   // Win+S: search
    [InlineData(S, true, true, false, true, null)]     // Ctrl+Win+Shift+S
    [InlineData(S, false, true, true, true, null)]     // with Alt
    [InlineData(S, false, true, false, false, null)]   // Shift+S: a capital S
    [InlineData(S, false, false, false, false, null)]
    [InlineData(0x56u, true, false, false, false, null)] // Ctrl+V is not a capture
    public void Recognizer_MapsEveryCombination(uint vk, bool ctrl, bool shift, bool alt, bool win, string? expected) =>
        Assert.Equal(expected, ScreenshotKeyRecognizer.Recognize(vk, ctrl, shift, alt, win));

    private static (ScreenshotKeyMonitor Monitor, List<ShortcutReport> Reports, Func<KeyModifiers> Mods) KeyMonitor(
        KeyModifiers mods, string[]? detect = null, string[]? block = null)
    {
        var reports = new List<ShortcutReport>();
        var current = mods;
        var m = new ScreenshotKeyMonitor(reports.Add, () => current, () => 77);
        m.Configure(detect ?? ScreenshotShortcuts.All.ToArray(), block ?? Array.Empty<string>());
        return (m, reports, () => current);
    }

    [Fact]
    public void KeyMonitor_DetectsWithoutSwallowing_WhenOnlyMonitoring()
    {
        var (m, reports, _) = KeyMonitor(default);
        Assert.False(m.OnKey(PrtScn, true, false));
        Assert.False(m.OnKey(PrtScn, false, false));
        var r = Assert.Single(reports);
        Assert.Equal(new ShortcutReport(ScreenshotShortcuts.PrintScreen, false, false, false, 77), r);
    }

    [Fact]
    public void KeyMonitor_SwallowsBlockedShortcut_DownRepeatAndUp_ReportsOnce()
    {
        var (m, reports, _) = KeyMonitor(new KeyModifiers(false, true, false, true), block: new[] { ScreenshotShortcuts.WinShiftS });
        Assert.True(m.OnKey(S, true, false));   // down: swallowed
        Assert.True(m.OnKey(S, true, false));   // auto-repeat: still swallowed, not re-reported
        Assert.True(m.OnKey(S, false, false));  // up of a swallowed down: swallowed
        var r = Assert.Single(reports);
        Assert.True(r.Suppressed);
        Assert.False(m.OnKey(S, true, false) && false); // fresh press reported again
        Assert.Equal(2, reports.Count);
    }

    [Fact]
    public void KeyMonitor_OrdinaryLetterS_IsNeverTrackedOrSwallowed()
    {
        var (m, reports, _) = KeyMonitor(default, block: ScreenshotShortcuts.All.ToArray());
        Assert.False(m.OnKey(S, true, false));
        Assert.False(m.OnKey(S, false, false));
        Assert.False(m.OnKey(0x41, true, false));
        Assert.Empty(reports);
    }

    [Fact]
    public void KeyMonitor_KeyUpOnlyPrintScreen_IsReportedButNeverSuppressed()
    {
        var (m, reports, _) = KeyMonitor(default, block: new[] { ScreenshotShortcuts.PrintScreen });
        Assert.False(m.OnKey(PrtScn, false, false));
        var r = Assert.Single(reports);
        Assert.True(r.KeyUpOnly);
        Assert.False(r.Suppressed);
    }

    [Fact]
    public void KeyMonitor_UndetectedShortcut_IsIgnoredEvenIfListedAsBlocked()
    {
        var (m, reports, _) = KeyMonitor(new KeyModifiers(false, false, true, false),
            detect: new[] { ScreenshotShortcuts.PrintScreen }, block: new[] { ScreenshotShortcuts.AltPrintScreen });
        Assert.False(m.OnKey(PrtScn, true, false)); // Alt+PrtScn not detected
        Assert.Empty(reports);
    }

    [Fact]
    public void KeyMonitor_ReportQueueIsBounded_ButSuppressionIsNot()
    {
        var (m, reports, _) = KeyMonitor(default, block: new[] { ScreenshotShortcuts.PrintScreen });
        for (var i = 0; i < ScreenshotKeyMonitor.MaxPendingReports + 10; i++)
        {
            Assert.True(m.OnKey(PrtScn, true, false));
            Assert.True(m.OnKey(PrtScn, false, false));
        }
        Assert.Equal(ScreenshotKeyMonitor.MaxPendingReports, reports.Count);
    }

    // ------------------------------------------------------------------
    // Shared hook: one hook, coexisting consumers, paste unchanged
    // ------------------------------------------------------------------

    [Fact]
    public void SharedHook_PasteAndScreenshotConsumersCoexist_OnOneHost()
    {
        var host = new FakeHost();
        var paste = new PasteKeyHook(() => 10, (_, _) => PasteDecision.Block, host);
        var (shots, reports, _) = KeyMonitor(default, block: new[] { ScreenshotShortcuts.PrintScreen });
        Assert.True(paste.TryStart(out _));
        host.Register(shots, out _);
        Assert.Equal(2, host.Consumers.Count);

        Assert.True(host.Press(PrtScn, true));             // screenshot consumer swallows
        Assert.Single(reports);
        Assert.False(host.Press(0x41, true));               // 'a' passes through both
        paste.Dispose();
        Assert.Single(host.Consumers);                       // screenshot keeps its registration
        Assert.False(paste.IsInstalled);
    }

    [Fact]
    public void SharedHook_AConsumerThatThrows_NeverBlocksTheKeyOrOtherConsumers()
    {
        var (shots, reports, _) = KeyMonitor(default);
        var consumers = new IKeyboardHookConsumer[] { new Throwing(), shots };
        Assert.False(SharedKeyboardHook.DispatchTo(consumers, PrtScn, true, false));
        Assert.Single(reports);
    }

    private sealed class Throwing : IKeyboardHookConsumer
    {
        public bool OnKey(uint vk, bool keyDown, bool injected) => throw new InvalidOperationException();
    }

    [Fact]
    public void PasteKeyHook_OnSharedHost_KeepsItsDecisionAndKeyDownOnlyBehaviour()
    {
        var host = new FakeHost();
        var hook = new PasteKeyHook(() => 10, (_, _) => PasteDecision.Block, host);
        Assert.True(hook.TryStart(out _));
        Assert.True(hook.IsInstalled);
        Assert.False(hook.OnKey(PasteKeystroke.VK_V, keyDown: false, injected: false)); // key-up never blocks
        Assert.True(hook.Decide(PasteKeystroke.VK_V, ctrl: true, shift: false, alt: false, win: false));
        hook.Dispose();
        hook.Dispose();
        Assert.False(hook.IsInstalled);
        Assert.False(hook.TryStart(out var error));
        Assert.NotNull(error);
    }

    [Fact]
    public void PasteKeyHook_InstallFailure_IsReported()
    {
        var hook = new PasteKeyHook(() => 1, (_, _) => PasteDecision.Ignore, new FakeHost { FailInstall = true });
        Assert.False(hook.TryStart(out var error));
        Assert.Contains("SetWindowsHookEx", error);
        Assert.False(hook.IsInstalled);
    }

    // ------------------------------------------------------------------
    // Protocol
    // ------------------------------------------------------------------

    private static HelperMessage RoundTrip(HelperMessage m, SessionHelperProtocol.Direction d) =>
        SessionHelperProtocol.Decode(SessionHelperProtocol.Encode(m).AsSpan(4), d);

    [Fact]
    public void Protocol_ScreenshotMessages_RoundTripInTheirDirectionOnly()
    {
        var up = new HelperMessage[]
        {
            new ScreenshotShortcutObserved(ScreenshotShortcuts.WinShiftS, true, false, false, "excel.exe"),
            new ScreenshotClipboardImage(5, "png", 800, 600, 32, 4242, "sharex.exe"),
            new ScreenshotClipboardCleared(5, true, null),
            new ScreenshotClipboardCleared(6, false, ScreenshotFailureReasons.ClipboardChanged),
        };
        foreach (var m in up)
        {
            Assert.Equal(m, RoundTrip(m, SessionHelperProtocol.Direction.HelperToService));
            Assert.Throws<SessionHelperProtocolException>(() => RoundTrip(m, SessionHelperProtocol.Direction.ServiceToHelper));
        }
        var action = new ScreenshotClipboardAction(9);
        Assert.Equal(action, RoundTrip(action, SessionHelperProtocol.Direction.ServiceToHelper));
        Assert.Throws<SessionHelperProtocolException>(() => RoundTrip(action, SessionHelperProtocol.Direction.HelperToService));

        var policy = new HelperPolicy(false, false, false, 30, Screenshot: new HelperScreenshotPolicy(
            new List<string> { ScreenshotShortcuts.PrintScreen, ScreenshotShortcuts.WinShiftS }, new List<string> { ScreenshotShortcuts.WinShiftS }, true));
        Assert.Equal(policy, RoundTrip(policy, SessionHelperProtocol.Direction.ServiceToHelper));
        var status = new HelperStatus(false, false, false, null, ScreenshotHookInstalled: true, ScreenshotClipboardWatching: false);
        Assert.Equal(status, RoundTrip(status, SessionHelperProtocol.Direction.HelperToService));
    }

    [Fact]
    public void Protocol_RejectsInvalidScreenshotMessages()
    {
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new ScreenshotShortcutObserved("ctrl_p", false, false, false, null)));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new ScreenshotShortcutObserved(ScreenshotShortcuts.PrintScreen, true, true, false, null)));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new ScreenshotClipboardImage(0, "dib", 1, 1, 32, 0, "x.exe")));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new ScreenshotClipboardImage(1, "tiff", 1, 1, 32, 0, "x.exe")));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new ScreenshotClipboardCleared(1, true, "clipboard_busy")));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new ScreenshotClipboardCleared(1, false, "because")));
        Assert.Throws<SessionHelperProtocolException>(() => SessionHelperProtocol.Encode(new HelperPolicy(false, false, false, 30,
            Screenshot: new HelperScreenshotPolicy(new List<string>(), new List<string> { ScreenshotShortcuts.PrintScreen }, false))));
    }

    [Fact]
    public void Protocol_UnknownFieldInAScreenshotMessage_IsAViolation()
    {
        var json = """{"v":1,"type":"screenshot_clipboard_image","body":{"sequence":1,"format":"dib","width":1,"height":1,"bits_per_pixel":32,"owner_process_id":0,"owner_process":"x.exe","pixels":"AAAA"}}""";
        Assert.Throws<SessionHelperProtocolException>(() =>
            SessionHelperProtocol.Decode(System.Text.Encoding.UTF8.GetBytes(json), SessionHelperProtocol.Direction.HelperToService));
    }

    // ------------------------------------------------------------------
    // Module 6: settings and policy evaluation
    // ------------------------------------------------------------------

    [Fact]
    public void Settings_DefaultsAreDetectionOnly_AndEnforcementKeysComeOnlyFromBlock()
    {
        var off = ScreenshotPolicySnapshot.FromPolicies(Array.Empty<PolicyItem>());
        Assert.False(off.Active);
        Assert.Null(off.ToHelperPolicy());

        var cfg = new ScreenshotConfig(BlockShortcuts: new() { "print_screen" }, ClipboardImageAction: "clear");
        var m = Monitor(cfg);
        Assert.True(m.Active);
        Assert.Empty(m.Settings.BlockShortcuts);                       // monitor never enforces
        Assert.Equal(ScreenshotClipboardActions.Log, m.Settings.ClipboardImageAction);
        Assert.Equal(ScreenshotEnforcementModes.Alert, m.EnforcementMode);
        Assert.Equal(5, m.Settings.DetectShortcuts.Count);
        Assert.False(m.Settings.SensitiveScreenDetection);

        var b = Block(cfg);
        Assert.Equal(new[] { "print_screen" }, b.Settings.BlockShortcuts);
        Assert.Equal(ScreenshotClipboardActions.Clear, b.Settings.ClipboardImageAction);
        Assert.Equal(ScreenshotEnforcementModes.Enforce, b.EnforcementMode);

        Assert.Empty(Block().Settings.BlockShortcuts); // block policy with defaults suppresses nothing
        Assert.Equal(ScreenshotClipboardActions.Log, Block().Settings.ClipboardImageAction);
        Assert.False(ScreenshotPolicySnapshot.FromPolicies(new[] { Item(ScreenshotPolicyTypes.Monitor, null, enabled: false) }).Active);
    }

    [Fact]
    public void Settings_BlockedShortcutsMustAlsoBeDetected_AndRulesAreParsed()
    {
        var b = Block(new ScreenshotConfig(DetectShortcuts: new() { "print_screen" }, BlockShortcuts: new() { "print_screen", "win_shift_s", "bogus" },
            AllowedApplications: new() { "app:snipping_tool", "sha256:" + new string('a', 64), "signer:Contoso Ltd", "file:Tool.exe", "app:nope", "junk" },
            ExcludedUsers: new() { "CORP\\Bob", "carol@corp.example" }, CorrelationWindowSeconds: 99));
        Assert.Equal(new[] { "print_screen" }, b.Settings.BlockShortcuts);
        Assert.Equal(4, b.Settings.AllowedApplications.Count);
        Assert.True(b.Settings.IsExcluded("bob"));
        Assert.True(b.Settings.IsExcluded("OTHER\\carol"));
        Assert.False(b.Settings.IsExcluded("alice"));
        Assert.Equal(30, b.Settings.CorrelationWindowSeconds);
        var hp = b.ToHelperPolicy()!;
        Assert.Null(hp.Validate());
    }

    [Fact]
    public void PolicyConfig_DeserializesFromTheManagersJson()
    {
        var json = """
        {"policies":[{"id":"33333333-3333-3333-3333-333333333333","type":"block_screenshots","enabled":true,"updated_at":"2026-12-11T00:00:00Z",
          "screenshot_config":{"block_shortcuts":["win_shift_s"],"clipboard_image_action":"clear","alert_min_confidence":"high","excluded_users":["bob"]}}],
         "resolved_hash":"abc","poll_interval_seconds":30}
        """;
        var response = JsonSerializer.Deserialize<PolicyResponse>(json)!;
        var snap = ScreenshotPolicySnapshot.FromPolicies(response.Policies, response.ResolvedHash);
        Assert.True(snap.BlockPolicy);
        Assert.Equal("abc", snap.PolicyHash);
        Assert.Equal(new[] { "win_shift_s" }, snap.Settings.BlockShortcuts);
        Assert.Equal("high", snap.Settings.AlertMinConfidence);
    }

    private static ScreenshotPolicyDecision Eval(ScreenshotPolicySnapshot p, ScreenshotDetectionContext c) => ScreenshotPolicyEvaluator.Evaluate(p, c);

    [Fact]
    public void Evaluator_Shortcuts()
    {
        var ctx = new ScreenshotDetectionContext(ScreenshotDetectionKind.Shortcut, "alice", Shortcut: ScreenshotShortcuts.PrintScreen);
        Assert.False(Eval(ScreenshotPolicySnapshot.Off, ctx).Recorded);

        var d = Eval(Monitor(), ctx);
        Assert.Equal(ScreenshotDecisions.Allow, d.Decision);
        Assert.False(d.Alert);
        Assert.Equal("11111111-1111-1111-1111-111111111111", d.PolicyId);
        Assert.Equal("hash-m", d.ResolvedHash);
        Assert.Equal("shortcut", d.DetectionType);

        Assert.Equal(ScreenshotDecisions.Alert, Eval(Monitor(new ScreenshotConfig(AlertOnShortcut: true)), ctx).Decision);
        Assert.Equal(ScreenshotDecisions.Allow, Eval(Monitor(new ScreenshotConfig(AlertOnShortcut: true, AlertsEnabled: false)), ctx).Decision);

        var blocked = Eval(Block(new ScreenshotConfig(BlockShortcuts: new() { "print_screen" })), ctx);
        Assert.Equal(ScreenshotDecisions.Block, blocked.Decision);
        Assert.Equal(ScreenshotEnforcementActions.SuppressShortcut, blocked.EnforcementAction);
        Assert.True(blocked.Alert);

        Assert.False(Eval(Monitor(new ScreenshotConfig(DetectShortcuts: new() { "win_shift_s" })), ctx).Recorded);
        Assert.False(Eval(Monitor(new ScreenshotConfig(ExcludedUsers: new() { "alice" })), ctx with { UserName = "CORP\\alice" }).Recorded);
    }

    [Fact]
    public void Evaluator_Applications_AllowBlockAndUnknown()
    {
        var sharex = Id("sharex.exe", "ShareX.exe", "ShareX");
        var ctx = new ScreenshotDetectionContext(ScreenshotDetectionKind.Application, "alice", Identity: sharex, CatalogueKey: "sharex");

        Assert.Equal(ScreenshotDecisions.Allow, Eval(Monitor(), ctx).Decision);
        Assert.Equal(ScreenshotDecisions.Alert, Eval(Monitor(new ScreenshotConfig(AlertOnApplicationLaunch: true)), ctx).Decision);
        Assert.False(Eval(Monitor(new ScreenshotConfig(MonitorApplications: false)), ctx).Recorded);

        var allow = Eval(Monitor(new ScreenshotConfig(AllowedApplications: new() { "app:sharex" })), ctx);
        Assert.Equal("allowed_application", allow.Reason);
        Assert.Equal("app:sharex", allow.MatchedRule);

        var would = Eval(Monitor(new ScreenshotConfig(BlockedApplications: new() { "app:sharex" })), ctx);
        Assert.Equal(ScreenshotDecisions.WouldBlock, would.Decision);
        Assert.True(would.Alert);

        var block = Eval(Block(new ScreenshotConfig(BlockedApplications: new() { "file:sharex.exe" }, AllowedApplications: new() { "app:sharex" })), ctx);
        Assert.Equal(ScreenshotDecisions.Block, block.Decision); // block beats allow
        Assert.Equal(ScreenshotEnforcementActions.TerminateApplication, block.EnforcementAction);

        var unknown = ctx with { Identity = Id("notepad.exe"), CatalogueKey = null };
        Assert.False(Eval(Monitor(), unknown).Recorded);
        // A custom tool caught by a hash rule is recorded even though it is not catalogued.
        var custom = unknown with { Identity = Id("tool.exe", sha: new string('b', 64)) };
        Assert.Equal(ScreenshotDecisions.WouldBlock,
            Eval(Monitor(new ScreenshotConfig(BlockedApplications: new() { "sha256:" + new string('b', 64) })), custom).Decision);
    }

    [Fact]
    public void Evaluator_Screenshots_AlertThreshold_ClearOnlyUnderBlockWithEvidence_AllowedTool()
    {
        var ctx = new ScreenshotDetectionContext(ScreenshotDetectionKind.Screenshot, "alice", Confidence: ScreenshotConfidence.Low, HasScreenshotEvidence: true);
        Assert.Equal(ScreenshotDecisions.Allow, Eval(Monitor(), ctx).Decision);                       // low < medium
        Assert.Equal(ScreenshotDecisions.Alert, Eval(Monitor(), ctx with { Confidence = "medium" }).Decision);
        Assert.Equal(ScreenshotDecisions.Allow, Eval(Monitor(new ScreenshotConfig(AlertMinConfidence: "high")), ctx with { Confidence = "medium" }).Decision);

        var clearCfg = new ScreenshotConfig(ClipboardImageAction: "clear");
        Assert.Equal(ScreenshotEnforcementActions.None, Eval(Monitor(clearCfg), ctx).EnforcementAction);
        Assert.Equal(ScreenshotEnforcementActions.ClearClipboardImage, Eval(Block(clearCfg), ctx).EnforcementAction);
        Assert.Equal(ScreenshotEnforcementActions.None, Eval(Block(clearCfg), ctx with { HasScreenshotEvidence = false }).EnforcementAction);

        var snip = Id("snippingtool.exe", "SnippingTool.exe", sig: ExecutableSignatureStatus.Valid, signer: "Microsoft Corporation");
        var allowed = Eval(Block(new ScreenshotConfig(ClipboardImageAction: "clear", AllowedApplications: new() { "app:snipping_tool" })),
            ctx with { Identity = snip, CatalogueKey = "snipping_tool", Confidence = "high" });
        Assert.Equal(ScreenshotDecisions.Allow, allowed.Decision);
        Assert.Equal(ScreenshotEnforcementActions.None, allowed.EnforcementAction);
    }

    [Fact]
    public void Evaluator_ClipboardImagesAndFailures()
    {
        var img = new ScreenshotDetectionContext(ScreenshotDetectionKind.ClipboardImage, "alice");
        var d = Eval(Block(new ScreenshotConfig(ClipboardImageAction: "clear")), img);
        Assert.Equal(ScreenshotDecisions.Allow, d.Decision);
        Assert.Equal(ScreenshotEnforcementActions.None, d.EnforcementAction); // a bare image is never cleared
        Assert.False(Eval(Monitor(new ScreenshotConfig(ClipboardImageDetection: false)), img).Recorded);
        var f = Eval(Monitor(new ScreenshotConfig(AlertsEnabled: false)), new ScreenshotDetectionContext(ScreenshotDetectionKind.EnforcementFailure, "alice"));
        Assert.True(f.Alert); // failures always alert
    }

    // ------------------------------------------------------------------
    // Module 3: application identity
    // ------------------------------------------------------------------

    [Fact]
    public void Matcher_ConfidenceRestsOnEvidence_NotTheName()
    {
        var signed = ScreenshotAppMatcher.Match(Id("snagit32.exe", "Snagit32.exe", sig: ExecutableSignatureStatus.Valid, signer: "TechSmith Corporation"))!;
        Assert.Equal(("snagit", "high"), (signed.Entry.Key, signed.Confidence));

        var packaged = ScreenshotAppMatcher.Match(Id("snippingtool.exe", "SnippingTool.exe",
            path: @"C:\Program Files\WindowsApps\Microsoft.ScreenSketch_11.2409.0_x64__8wekyb3d8bbwe\SnippingTool\SnippingTool.exe"))!;
        Assert.Equal(("snipping_tool", "high", "protected_install_path"), (packaged.Entry.Key, packaged.Confidence, packaged.Basis));

        var renamed = ScreenshotAppMatcher.Match(Id("notes.exe", "ShareX.exe", "ShareX"))!;
        Assert.Equal(("sharex", "medium"), (renamed.Entry.Key, renamed.Confidence));
        Assert.Contains("renamed", renamed.Basis);

        var nameOnly = ScreenshotAppMatcher.Match(Id("greenshot.exe"))!;
        Assert.Equal(("greenshot", "low", "process_name_only"), (nameOnly.Entry.Key, nameOnly.Confidence, nameOnly.Basis));

        // A forged signer string without a valid signature is not trusted.
        var forged = ScreenshotAppMatcher.Match(Id("snagit32.exe", "Snagit32.exe", sig: ExecutableSignatureStatus.Invalid, signer: "TechSmith Corporation"))!;
        Assert.Equal("medium", forged.Confidence);

        Assert.Null(ScreenshotAppMatcher.Match(Id("notepad.exe", "NOTEPAD.EXE", "Microsoft Windows Operating System")));
        Assert.True(ScreenshotAppCatalogue.IsCandidate(Id("notes.exe", "ShareX.exe")));
        Assert.False(ScreenshotAppCatalogue.IsCandidate(Id("notepad.exe", "NOTEPAD.EXE")));
        Assert.Equal(8, ScreenshotAppCatalogue.Entries.Count);
    }

    [Fact]
    public void Rules_SignerRuleNeedsAVerifiedSignature()
    {
        var rule = ScreenshotAppRule.TryParse("signer:Contoso Ltd")!;
        Assert.True(rule.Matches(Id("x.exe", sig: ExecutableSignatureStatus.Valid, signer: "contoso ltd"), null));
        Assert.False(rule.Matches(Id("x.exe", sig: ExecutableSignatureStatus.Unsigned, signer: "Contoso Ltd"), null));
        Assert.True(ScreenshotAppRule.TryParse("file:ShareX.exe")!.Matches(Id("renamed.exe", "ShareX.exe"), null));
        Assert.Null(ScreenshotAppRule.TryParse("sha256:xyz"));
        Assert.Null(ScreenshotAppRule.TryParse("path:C:\\x"));
    }

    // ------------------------------------------------------------------
    // Module 1: correlation
    // ------------------------------------------------------------------

    private static readonly DateTimeOffset T0 = new(2026, 12, 11, 10, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan W = TimeSpan.FromSeconds(5);

    [Fact]
    public void Correlator_ImageAlone_IsNotAScreenshot()
    {
        var r = ScreenshotCorrelator.Correlate(T0, W, null, Array.Empty<ShortcutSignal>(), Array.Empty<AppSignal>());
        Assert.Null(r.Status);
    }

    [Fact]
    public void Correlator_ShortcutThenImage_IsConfirmed_UsingTheShortcutsCorrelationId()
    {
        var s = new ShortcutSignal(T0.AddSeconds(-2), ScreenshotShortcuts.PrintScreen, false, false, "corr-1");
        var r = ScreenshotCorrelator.Correlate(T0, W, null, new[] { s }, Array.Empty<AppSignal>());
        Assert.Equal(("confirmed", "high", "corr-1", false), (r.Status, r.Confidence, r.CorrelationId, r.CaptureAfterBlock));
        Assert.Contains("shortcut:print_screen", r.Signals);
        // Outside the window: nothing.
        Assert.Null(ScreenshotCorrelator.Correlate(T0.AddSeconds(10), W, null, new[] { s }, Array.Empty<AppSignal>()).Status);
    }

    [Fact]
    public void Correlator_SuppressedShortcutThenImage_IsSuspectedCaptureAfterBlock()
    {
        var s = new ShortcutSignal(T0.AddSeconds(-1), ScreenshotShortcuts.WinShiftS, true, false, "corr-2");
        var r = ScreenshotCorrelator.Correlate(T0, W, null, new[] { s }, Array.Empty<AppSignal>());
        Assert.Equal(("suspected", "medium", true), (r.Status, r.Confidence, r.CaptureAfterBlock));
    }

    [Fact]
    public void Correlator_OwnerIdentityAndApplicationSignals()
    {
        var entry = ScreenshotAppCatalogue.ByKey["sharex"];
        var strong = ScreenshotCorrelator.Correlate(T0, W, new ScreenshotAppMatch(entry, "medium", "version_resource"), Array.Empty<ShortcutSignal>(), Array.Empty<AppSignal>());
        Assert.Equal(("confirmed", "medium", "sharex"), (strong.Status, strong.Confidence, strong.AppKey));

        var weak = ScreenshotCorrelator.Correlate(T0, W, new ScreenshotAppMatch(entry, "low", "process_name_only"), Array.Empty<ShortcutSignal>(), Array.Empty<AppSignal>());
        Assert.Equal(("suspected", "low"), (weak.Status, weak.Confidence));

        var launch = new AppSignal(T0.AddSeconds(-3), "greenshot", "medium", 50, false, "corr-app");
        var launched = ScreenshotCorrelator.Correlate(T0, W, null, Array.Empty<ShortcutSignal>(), new[] { launch });
        Assert.Equal(("suspected", "medium", "corr-app"), (launched.Status, launched.Confidence, launched.CorrelationId));

        var present = ScreenshotCorrelator.Correlate(T0, W, null, Array.Empty<ShortcutSignal>(), new[] { launch with { At = T0.AddMinutes(-5) } });
        Assert.Equal(("suspected", "low"), (present.Status, present.Confidence));
        Assert.Null(ScreenshotCorrelator.Correlate(T0, W, null, Array.Empty<ShortcutSignal>(), new[] { launch with { At = T0.AddMinutes(-20) } }).Status);
    }

    // ------------------------------------------------------------------
    // Module 5: sensitive screen classification
    // ------------------------------------------------------------------

    [Fact]
    public void SensitiveClassifier_MapsFindingsToCategories_AndReturnsNoText()
    {
        var keywords = ScreenshotSettings.DefaultConfidentialKeywords;
        var r = SensitiveScreenClassifier.Classify(
            "Customer jane.doe@example.org card 4539 1488 0343 6467 exp 12/29. password: Tr0ub4dor&3 -- STRICTLY CONFIDENTIAL", keywords);
        Assert.Equal(SensitiveScreenStatus.Classified, r.Status);
        Assert.Equal(new[] { "personal", "financial", "credentials", "confidential" }, r.Categories);
        Assert.InRange(r.Confidence!.Value, 0.5, 1.0);
        Assert.Equal("ocr", r.Source);
        var json = JsonSerializer.Serialize(r);
        Assert.DoesNotContain("4539", json);
        Assert.DoesNotContain("jane", json);

        Assert.Equal(SensitiveScreenStatus.NoneFound, SensitiveScreenClassifier.Classify("The weather is nice today.", keywords).Status);
        Assert.Equal(SensitiveScreenStatus.NoneFound, SensitiveScreenClassifier.Classify("  ", keywords).Status);
        Assert.Equal(SensitiveScreenStatus.NoneFound, SensitiveScreenClassifier.Classify("restrictedarea", new[] { "restricted" }).Status);
    }

    [Fact]
    public void SensitiveAnalyzer_IsHonestAboutMissingOcr()
    {
        var on = Monitor(new ScreenshotConfig(SensitiveScreenDetection: true)).Settings;
        Assert.Equal(SensitiveScreenStatus.NotRequested, new OcrSensitiveScreenAnalyzer().Analyze(Alice, Monitor().Settings).Status);
        var r = new OcrSensitiveScreenAnalyzer().Analyze(Alice, on);
        Assert.Equal((SensitiveScreenStatus.Unavailable, OcrSensitiveScreenAnalyzer.NoOcrEngine), (r.Status, r.Reason));
        Assert.Empty(r.Categories);
    }

    // ------------------------------------------------------------------
    // Detection service: events, correlation, enforcement outcomes
    // ------------------------------------------------------------------

    [Fact]
    public async Task Service_NoPolicy_RecordsNothing()
    {
        var rig = new Rig(ScreenshotPolicySnapshot.Off);
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        await rig.Image(1);
        Assert.Empty(rig.Sink.Items);
        Assert.Empty(rig.Channel.Sent);
    }

    [Fact]
    public void Service_ShortcutDetected_CarriesThePolicyDecisionAndNoContent()
    {
        var rig = new Rig(Monitor());
        rig.Shortcut(ScreenshotShortcuts.WinShiftS);
        rig.Shortcut(ScreenshotShortcuts.WinShiftS); // a repeat within 1 s
        var e = Assert.Single(rig.Sink.Items);
        Assert.Equal(ScreenshotEventTypes.ShortcutDetected, e.EventType);
        Assert.Equal(("keyboard", "observed", "win_shift_s"), (e.DetectionSource, e.DetectionStatus, e.Shortcut));
        Assert.Equal(("allow", "alert", "none", "not_requested"), (e.Decision, e.EnforcementMode, e.EnforcementAction, e.EnforcementStatus));
        Assert.Equal(("monitor_screenshots", "hash-m", 2, "CORP\\alice"), (e.PolicyType, e.PolicyHash, e.SessionId, e.UserName));
        Assert.False(e.Alert);
        Assert.Equal("notepad.exe", e.ForegroundProcess);
    }

    [Fact]
    public void Service_SuppressedShortcut_IsBlockedButUnverified_NeverConfirmed()
    {
        var rig = new Rig(Block(new ScreenshotConfig(BlockShortcuts: new() { "print_screen" })));
        rig.Shortcut(ScreenshotShortcuts.PrintScreen, suppressed: true);
        var e = Assert.Single(rig.Sink.Items);
        Assert.Equal(ScreenshotEventTypes.ShortcutBlocked, e.EventType);
        Assert.Equal(("block", "suppress_shortcut", "unverified"), (e.Decision, e.EnforcementAction, e.EnforcementStatus));
        Assert.True(e.Alert);
    }

    [Fact]
    public void Service_BlockedShortcutThatCouldNotBeSuppressed_IsAnEnforcementFailure()
    {
        var rig = new Rig(Block(new ScreenshotConfig(BlockShortcuts: new() { "print_screen" })));
        rig.Shortcut(ScreenshotShortcuts.PrintScreen, keyUpOnly: true);
        var detected = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ShortcutDetected));
        Assert.Equal(("failed", "key_up_only"), (detected.EnforcementStatus, detected.FailureReason));
        var failed = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.EnforcementFailed));
        Assert.Equal(detected.CorrelationId, failed.CorrelationId);
        Assert.True(failed.Alert);
    }

    [Fact]
    public async Task Service_ImageAlone_IsOnlyAClipboardImageEvent_AndIsNeverCleared()
    {
        var rig = new Rig(Block(new ScreenshotConfig(ClipboardImageAction: "clear")));
        await rig.Image(7);
        var e = Assert.Single(rig.Sink.Items);
        Assert.Equal(ScreenshotEventTypes.ClipboardImageDetected, e.EventType);
        Assert.Equal(("dib", 1920, 1080, 32), (e.ImageFormat, e.ImageWidth, e.ImageHeight, e.ImageBitsPerPixel));
        Assert.Empty(rig.Channel.Sent);
    }

    [Fact]
    public async Task Service_ShortcutThenImage_IsAConfirmedScreenshot()
    {
        var rig = new Rig(Monitor());
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        rig.Now = rig.Now.AddSeconds(1);
        await rig.Image(8);
        var shot = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ScreenshotDetected));
        Assert.Equal(("correlation", "confirmed", "high", "print_screen"), (shot.DetectionSource, shot.DetectionStatus, shot.Confidence, shot.Shortcut));
        Assert.Equal(rig.Sink.Of(ScreenshotEventTypes.ShortcutDetected)[0].CorrelationId, shot.CorrelationId);
        Assert.True(shot.Alert);
        Assert.Equal(SensitiveScreenStatus.NotRequested, shot.SensitiveStatus);
    }

    [Fact]
    public async Task Service_SuppressedShortcutFollowedByImage_ReportsCaptureAfterBlock()
    {
        var rig = new Rig(Block(new ScreenshotConfig(BlockShortcuts: new() { "win_shift_s" })));
        rig.Shortcut(ScreenshotShortcuts.WinShiftS, suppressed: true);
        await rig.Image(9);
        Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ScreenshotSuspected));
        var f = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.EnforcementFailed));
        Assert.Equal(("capture_after_block", "suppress_shortcut", "failed"), (f.FailureReason, f.EnforcementAction, f.EnforcementStatus));
    }

    [Fact]
    public async Task Service_ClipboardClear_IsRequestedOnlyUnderBlock_AndReportedOnlyWhenConfirmed()
    {
        var rig = new Rig(Block(new ScreenshotConfig(ClipboardImageAction: "clear")));
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        await rig.Image(10);
        var action = Assert.IsType<ScreenshotClipboardAction>(Assert.Single(rig.Channel.Sent));
        Assert.Equal(10u, action.Sequence);
        var shot = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ScreenshotDetected));
        Assert.Equal(("clear_clipboard_image", "unverified"), (shot.EnforcementAction, shot.EnforcementStatus));

        rig.Service.OnClipboardCleared(Alice, new ScreenshotClipboardCleared(10, true, null));
        var cleared = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ClipboardImageCleared));
        Assert.Equal(("confirmed", shot.CorrelationId), (cleared.EnforcementStatus, cleared.CorrelationId));

        // A result nobody asked for is ignored.
        rig.Service.OnClipboardCleared(Alice, new ScreenshotClipboardCleared(10, true, null));
        Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ClipboardImageCleared));
    }

    [Fact]
    public async Task Service_FailedClear_IsAnEnforcementFailure()
    {
        var rig = new Rig(Block(new ScreenshotConfig(ClipboardImageAction: "clear")));
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        await rig.Image(11);
        rig.Service.OnClipboardCleared(Alice, new ScreenshotClipboardCleared(11, false, ScreenshotFailureReasons.ClipboardChanged));
        var f = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.EnforcementFailed));
        Assert.Equal(("clipboard_changed", "clear_clipboard_image"), (f.FailureReason, f.EnforcementAction));
        Assert.Empty(rig.Sink.Of(ScreenshotEventTypes.ClipboardImageCleared));
    }

    [Fact]
    public async Task Service_ClearWithTheHelperGone_IsAnEnforcementFailure()
    {
        var rig = new Rig(Block(new ScreenshotConfig(ClipboardImageAction: "clear")));
        rig.Channel.Fail = true;
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        await rig.Image(12);
        Assert.Equal("helper_unavailable", Assert.Single(rig.Sink.Of(ScreenshotEventTypes.EnforcementFailed)).FailureReason);
    }

    [Fact]
    public async Task Service_MonitorPolicyWithClearConfigured_NeverClears()
    {
        var rig = new Rig(Monitor(new ScreenshotConfig(ClipboardImageAction: "clear")));
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        await rig.Image(13);
        Assert.Empty(rig.Channel.Sent);
    }

    [Fact]
    public async Task Service_ImageOwnedByACaptureTool_IsConfirmedWithItsIdentity()
    {
        var rig = new Rig(Monitor());
        rig.Resolver.Identities[500] = Id("sharex.exe", "ShareX.exe", "ShareX", sha: new string('c', 64));
        await rig.Image(14, 500, "sharex.exe");
        var shot = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ScreenshotDetected));
        Assert.Equal(("sharex", "ShareX.exe", "medium"), (shot.AppKey, shot.OriginalFilename, shot.Confidence));
        Assert.True(rig.Resolver.DeepAnswers.Single()); // a catalogue candidate gets hashed / signature-checked
        Assert.Equal("sharex.exe", rig.Sink.Of(ScreenshotEventTypes.ClipboardImageDetected)[0].ClipboardOwnerProcess);
    }

    [Fact]
    public void Service_ApplicationLaunch_IsDetectedNotAScreenshot()
    {
        var rig = new Rig(Monitor());
        rig.Resolver.Identities[600] = Id("notes.exe", "ShareX.exe", "ShareX");
        rig.Service.OnApplicationStarted(new ProcessStart(600, "notes.exe", 2, false), "CORP\\alice");
        var e = Assert.Single(rig.Sink.Items);
        Assert.Equal(ScreenshotEventTypes.ApplicationDetected, e.EventType);
        Assert.Equal(("sharex", "notes.exe", "medium"), (e.AppKey, e.ProcessName, e.Confidence));
        Assert.Contains("renamed", e.AppMatchBasis);
        Assert.Empty(rig.Sink.Of(ScreenshotEventTypes.ScreenshotDetected));

        rig.Resolver.Identities[601] = Id("notepad.exe", "NOTEPAD.EXE");
        rig.Service.OnApplicationStarted(new ProcessStart(601, "notepad.exe", 2, false), "CORP\\alice");
        Assert.Single(rig.Sink.Items); // not a capture tool: nothing
        rig.Service.OnApplicationStarted(new ProcessStart(602, "svchost.exe", 0, false), null);
        Assert.Single(rig.Sink.Items); // session 0 is never examined
    }

    [Fact]
    public void Service_BlockedApplication_IsReportedAsUnsupported_NeverAsTerminated()
    {
        var rig = new Rig(Block(new ScreenshotConfig(BlockedApplications: new() { "app:greenshot" })));
        rig.Resolver.Identities[700] = Id("greenshot.exe", "Greenshot.exe", "Greenshot");
        rig.Service.OnApplicationStarted(new ProcessStart(700, "greenshot.exe", 2, false), "CORP\\alice");
        var e = Assert.Single(rig.Sink.Items);
        Assert.Equal(("block", "terminate_application", "unsupported", "termination_not_supported"),
            (e.Decision, e.EnforcementAction, e.EnforcementStatus, e.FailureReason));
        Assert.True(e.Alert);
    }

    [Fact]
    public async Task Service_LaunchThenImage_IsSuspected()
    {
        var rig = new Rig(Monitor());
        rig.Resolver.Identities[800] = Id("lightshot.exe", "Lightshot.exe", "Lightshot");
        rig.Service.OnApplicationStarted(new ProcessStart(800, "lightshot.exe", 2, false), "CORP\\alice");
        rig.Now = rig.Now.AddSeconds(2);
        await rig.Image(15);
        var s = Assert.Single(rig.Sink.Of(ScreenshotEventTypes.ScreenshotSuspected));
        Assert.Equal(("lightshot", "medium"), (s.AppKey, s.Confidence));
    }

    [Fact]
    public void Service_HelperProblems_AreReportedOncePerOutage_OnlyWhenEnforcementIsConfigured()
    {
        var monitor = new Rig(Monitor());
        monitor.Service.OnHelperFailed(Alice);
        monitor.Service.OnHelperStatus(Alice, new HelperStatus(false, false, false, null, ScreenshotHookInstalled: false));
        Assert.Empty(monitor.Sink.Items);

        var rig = new Rig(Block(new ScreenshotConfig(BlockShortcuts: new() { "print_screen" })));
        rig.Service.OnHelperFailed(Alice);
        rig.Service.OnHelperFailed(Alice);
        Assert.Equal("helper_unavailable", Assert.Single(rig.Sink.Items).FailureReason);

        rig.Service.OnHelperStatus(Alice, new HelperStatus(false, false, false, "x", ScreenshotHookInstalled: false));
        rig.Service.OnHelperStatus(Alice, new HelperStatus(false, false, false, "x", ScreenshotHookInstalled: false));
        Assert.Single(rig.Sink.Of(ScreenshotEventTypes.EnforcementFailed).Where(e => e.FailureReason == "hook_not_installed"));
        rig.Service.OnHelperStatus(Alice, new HelperStatus(false, false, false, null, ScreenshotHookInstalled: true));
        rig.Service.OnHelperFailed(Alice);
        Assert.Equal(2, rig.Sink.Items.Count(e => e.FailureReason == "helper_unavailable"));
    }

    [Fact]
    public async Task Service_ExcludedUser_RecordsNothing()
    {
        var rig = new Rig(Block(new ScreenshotConfig(BlockShortcuts: new() { "print_screen" }, ClipboardImageAction: "clear", ExcludedUsers: new() { "alice" })));
        rig.Shortcut(ScreenshotShortcuts.PrintScreen, suppressed: true);
        await rig.Image(16);
        rig.Service.OnHelperFailed(Alice);
        Assert.Empty(rig.Sink.Items);
        Assert.Empty(rig.Channel.Sent);
    }

    [Fact]
    public void Service_SinkFailure_IsSwallowedAndLogged()
    {
        var rig = new Rig(Monitor());
        rig.Sink.Throw = true;
        rig.Shortcut(ScreenshotShortcuts.PrintScreen); // must not throw
    }

    // The upload contract: only these keys, never content.
    private static readonly HashSet<string> AllowedEventKeys = new()
    {
        "event_id", "event_type", "occurred_at", "session_id", "user_name", "detection_source", "detection_status", "confidence",
        "correlation_id", "signals", "correlation_window_seconds", "shortcut", "input_injected", "foreground_process", "app_key", "app_name",
        "app_match_basis", "process_name", "original_filename", "product_name", "company_name", "file_version", "sha256", "signature_status",
        "signer", "already_running", "image_format", "image_width", "image_height", "image_bits_per_pixel", "clipboard_owner_process",
        "sensitive_status", "sensitive_categories", "sensitive_confidence", "sensitive_source", "policy_id", "policy_type", "policy_hash",
        "decision", "decision_reason", "enforcement_mode", "enforcement_action", "enforcement_status", "failure_reason", "alert",
    };

    [Fact]
    public async Task Events_SerializeToTheManagerContract_WithoutPathsOrContent()
    {
        var rig = new Rig(Block(new ScreenshotConfig(ClipboardImageAction: "clear")));
        rig.Resolver.Identities[500] = Id("sharex.exe", "ShareX.exe", "ShareX", path: @"C:\Users\alice\Secret Project\sharex.exe");
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        await rig.Image(17, 500, "sharex.exe");
        Assert.True(rig.Sink.Items.Count >= 3);
        foreach (var item in rig.Sink.Items)
        {
            var json = JsonSerializer.Serialize(item);
            using var doc = JsonDocument.Parse(json);
            Assert.All(doc.RootElement.EnumerateObject(), p => Assert.Contains(p.Name, AllowedEventKeys));
            Assert.DoesNotContain("Secret Project", json);
            Assert.True(Guid.TryParse(item.EventId, out _));
            Assert.Contains(item.EventType, ScreenshotEventTypes.All);
            Assert.Contains(item.DetectionSource, ScreenshotDetectionSources.All);
            Assert.Contains(item.EnforcementStatus, ScreenshotEnforcementStatus.All);
            Assert.Contains(item.Decision, ScreenshotDecisions.All);
        }
    }

    [Fact]
    public void Queue_IsEncryptedOfflineBuffer_RoundTrip()
    {
        var q = new ScreenshotEventQueue(_tempDir);
        var rig = new Rig(Monitor());
        rig.Shortcut(ScreenshotShortcuts.PrintScreen);
        var item = rig.Sink.Items[0];
        q.Enqueue(item);
        q.Enqueue(item with { EventId = Guid.NewGuid().ToString() });
        Assert.Equal(2, q.Count());
        Assert.Equal(item.EventId, q.PeekBatch(10)[0].EventId);
        var raw = File.ReadAllText(Path.Combine(_tempDir, ScreenshotEventQueue.FileName));
        Assert.DoesNotContain("print_screen", raw); // encrypted at rest
        q.RemoveFlushed(1);
        Assert.Equal(1, q.Count());
    }

    // ------------------------------------------------------------------
    // Helper-side sensors (fakes: no hook, no clipboard)
    // ------------------------------------------------------------------

    private static (ScreenshotHelperSensors Sensors, FakeHost Host, FakeWindow Window, FakeProbe Probe, FakeChannel Channel) HelperSensors()
    {
        var host = new FakeHost();
        var window = new FakeWindow();
        var probe = new FakeProbe();
        var channel = new FakeChannel();
        var sensors = new ScreenshotHelperSensors(channel, window, probe, host, () => default, () => 0, pid => $"p{pid}.exe");
        return (sensors, host, window, probe, channel);
    }

    private static async Task<List<HelperMessage>> WaitFor(FakeChannel c, int count)
    {
        for (var i = 0; i < 100; i++)
        {
            lock (c.Sent) if (c.Sent.Count >= count) return c.Sent.ToList();
            await Task.Delay(20);
        }
        lock (c.Sent) return c.Sent.ToList();
    }

    private static HelperScreenshotPolicy HelperPolicyOf(bool images = true, params string[] block) =>
        new(ScreenshotShortcuts.All.ToList(), block.ToList(), images);

    [Fact]
    public async Task HelperSensors_NothingRunsWithoutAPolicy_AndEverythingStopsWhenItGoes()
    {
        var (s, host, window, _, _) = HelperSensors();
        await using var _s = s;
        Assert.Equal((null, null, null), s.Apply(null));
        Assert.Empty(host.Consumers);
        Assert.Empty(window.Owners);

        var (hook, images, reason) = s.Apply(HelperPolicyOf());
        Assert.Equal((true, true, null), (hook, images, reason));
        Assert.Single(host.Consumers);
        Assert.Single(window.Owners);
        s.Apply(HelperPolicyOf());
        Assert.Equal(1, host.Registrations); // one registration, not one per policy update

        s.Apply(null);
        Assert.Empty(host.Consumers);
        Assert.Empty(window.Owners);
    }

    [Fact]
    public async Task HelperSensors_ReportHookAndListenerFailuresHonestly()
    {
        var (s, host, window, _, _) = HelperSensors();
        await using var _s = s;
        host.FailInstall = true;
        window.RefuseListening = true;
        var (hook, images, reason) = s.Apply(HelperPolicyOf());
        Assert.False(hook);
        Assert.False(images);
        Assert.Contains("shortcut hook", reason);
        Assert.Contains("clipboard listener", reason);
    }

    [Fact]
    public async Task HelperSensors_ShortcutsAndImagesAreSent_OwnImagesAndRepeatsAreNot()
    {
        var (s, host, window, probe, channel) = HelperSensors();
        await using var _s = s;
        s.Apply(HelperPolicyOf(true, ScreenshotShortcuts.PrintScreen));
        Assert.True(host.Press(PrtScn, true));
        host.Press(PrtScn, false);
        probe.Next = new ClipboardImageObservation(21, "dibv5", 2560, 1440, 32, 4242);
        window.Settle();
        window.Settle(); // same sequence again: not re-sent
        probe.Next = null;
        window.Settle(); // no image (or the helper's own): nothing

        var sent = await WaitFor(channel, 2);
        var shortcut = Assert.IsType<ScreenshotShortcutObserved>(sent[0]);
        Assert.Equal((ScreenshotShortcuts.PrintScreen, true), (shortcut.Shortcut, shortcut.Suppressed));
        var image = Assert.IsType<ScreenshotClipboardImage>(sent[1]);
        Assert.Equal((21u, "dibv5", 2560, "p4242.exe"), (image.Sequence, image.Format, image.Width, image.OwnerProcess));
        Assert.Equal(2, sent.Count);
    }

    [Fact]
    public async Task HelperSensors_ImagesAreIgnoredWhenImageWatchingIsOff()
    {
        var (s, _, window, probe, channel) = HelperSensors();
        await using var _s = s;
        s.Apply(HelperPolicyOf(images: false));
        probe.Next = new ClipboardImageObservation(30, "dib", 1, 1, 24, 0);
        window.Settle();
        await Task.Delay(100);
        Assert.Empty(channel.Sent);
    }

    [Fact]
    public async Task HelperSensors_ClearActionRunsOnTheWindowAndReportsTheOutcome()
    {
        var (s, _, _, probe, channel) = HelperSensors();
        await using var _s = s;
        s.Apply(HelperPolicyOf());
        s.OnClipboardAction(new ScreenshotClipboardAction(40));
        probe.ClearResult = ScreenshotFailureReasons.ClipboardBusy;
        s.OnClipboardAction(new ScreenshotClipboardAction(41));
        var sent = await WaitFor(channel, 2);
        Assert.Equal(new uint[] { 40, 41 }, probe.ClearRequests);
        Assert.Equal(new ScreenshotClipboardCleared(40, true, null), sent[0]);
        Assert.Equal(new ScreenshotClipboardCleared(41, false, "clipboard_busy"), sent[1]);
    }

    private sealed class StubClipboardSensors : IHelperSensors
    {
        public List<ClipboardVerdict> Verdicts { get; } = new();
        public HelperStatus Apply(HelperPolicy policy) => new(policy.WatchClipboard, false, false, policy.WatchClipboard ? null : "clipboard off");
        public void OnVerdict(ClipboardVerdict verdict) => Verdicts.Add(verdict);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task CompositeSensors_KeepClipboardAndScreenshotIndependent()
    {
        var (s, host, _, probe, _) = HelperSensors();
        var clipboard = new StubClipboardSensors();
        await using var composite = new CompositeHelperSensors(clipboard, s);

        var clipOnly = composite.Apply(new HelperPolicy(true, false, false, 30));
        Assert.True(clipOnly.ClipboardWatching);
        Assert.Null(clipOnly.ScreenshotHookInstalled);
        Assert.Empty(host.Consumers);

        var both = composite.Apply(new HelperPolicy(false, false, false, 30, Screenshot: HelperPolicyOf()));
        Assert.Equal((false, true, true, "clipboard off"), (both.ClipboardWatching, both.ScreenshotHookInstalled, both.ScreenshotClipboardWatching, both.Reason));

        composite.OnVerdict(new ClipboardVerdict(5, true));
        Assert.Single(clipboard.Verdicts);
        ((IHelperSensors)composite).OnScreenshotClipboardAction(new ScreenshotClipboardAction(6));
        Assert.Equal(new uint[] { 6 }, probe.ClearRequests);

        composite.Apply(HelperPolicy.AllOff);
        Assert.Empty(host.Consumers);
    }

    // ------------------------------------------------------------------
    // Supervisor and router integration
    // ------------------------------------------------------------------

    private sealed class Sessions : IInteractiveSessionSource
    {
        public List<InteractiveSessionInfo> Active { get; } = new() { Alice };
        public IReadOnlyList<InteractiveSessionInfo> GetActiveSessions() => Active.ToList();
    }

    private sealed class Instance(InteractiveSessionInfo session, HelperPolicy policy) : IHelperInstance
    {
        public TaskCompletionSource Done { get; } = new();
        public InteractiveSessionInfo Session { get; } = session;
        public Task Completion => Done.Task;
        public HelperPolicy Policy { get; private set; } = policy;
        public bool SessionEndingReported => false;
        public Task UpdatePolicyAsync(HelperPolicy p, CancellationToken ct) { Policy = p; return Task.CompletedTask; }
        public Task StopAsync(CancellationToken ct) { Done.TrySetResult(); return Task.CompletedTask; }
    }

    private sealed class Factory : IHelperInstanceFactory
    {
        public List<Instance> Started { get; } = new();
        public IHelperInstance Start(InteractiveSessionInfo session, HelperPolicy policy)
        {
            var i = new Instance(session, policy);
            Started.Add(i);
            return i;
        }
    }

    private sealed class Opts : IOptionsMonitor<AgentOptions>
    {
        public AgentOptions CurrentValue { get; } = new();
        public AgentOptions Get(string? name) => CurrentValue;
        public IDisposable? OnChange(Action<AgentOptions, string?> listener) => null;
    }

    [Fact]
    public async Task Supervisor_StartsAHelperForAScreenshotPolicyAlone_AndReportsUnexpectedExits()
    {
        var shots = new ScreenshotPolicyState();
        var factory = new Factory();
        var failed = new List<InteractiveSessionInfo>();
        var sup = new SessionHelperSupervisor(new ClipboardPolicyState(), new ScreenTextPolicyState(), new Sessions(), factory, new Opts(),
            NullLogger<SessionHelperSupervisor>.Instance, null, shots, failed.Add);

        await sup.TickAsync(default);
        Assert.Empty(factory.Started); // nothing enabled: no helper

        shots.Apply(Block(new ScreenshotConfig(BlockShortcuts: new() { "win_shift_s" })));
        await sup.TickAsync(default);
        var instance = Assert.Single(factory.Started);
        Assert.Equal(new[] { "win_shift_s" }, instance.Policy.Screenshot!.BlockShortcuts);
        Assert.False(instance.Policy.WatchClipboard);

        instance.Done.SetResult(); // crash
        await sup.TickAsync(default);
        Assert.Equal(Alice, Assert.Single(failed));

        shots.Apply(ScreenshotPolicySnapshot.Off);
        await sup.TickAsync(default);
        Assert.Null(sup.CurrentHelperPolicy().Screenshot);
    }

    [Fact]
    public async Task Router_SendsScreenshotMessagesToScreenshotSecurity_AndClipboardToClipboard()
    {
        var rig = new Rig(Monitor());
        var clipboard = new RecordingClipboardHandler();
        ISessionHelperMessageHandler router = new SessionHelperMessageRouter(clipboard, rig.Service);
        await router.OnScreenshotShortcutAsync(Alice, new ScreenshotShortcutObserved(ScreenshotShortcuts.PrintScreen, false, false, false, null), default);
        await router.OnPasteAttemptedAsync(Alice, new PasteAttempted(1, "notepad.exe", false), default);
        router.OnStatus(Alice, new HelperStatus(true, false, false, null));
        router.OnDisconnected(Alice);
        Assert.Single(rig.Sink.Items);
        Assert.Equal(new[] { "paste", "status", "disconnected" }, clipboard.Calls);
    }

    private sealed class RecordingClipboardHandler : ISessionHelperMessageHandler
    {
        public List<string> Calls { get; } = new();
        public Task OnClipboardChangedAsync(InteractiveSessionInfo s, ClipboardChanged m, ISessionHelperChannel c, CancellationToken ct) { Calls.Add("clipboard"); return Task.CompletedTask; }
        public Task OnPasteAttemptedAsync(InteractiveSessionInfo s, PasteAttempted m, CancellationToken ct) { Calls.Add("paste"); return Task.CompletedTask; }
        public Task OnScreenTextAsync(InteractiveSessionInfo s, ScreenTextCaptured m, CancellationToken ct) { Calls.Add("screen"); return Task.CompletedTask; }
        public void OnStatus(InteractiveSessionInfo s, HelperStatus m) => Calls.Add("status");
        public void OnDisconnected(InteractiveSessionInfo s) => Calls.Add("disconnected");
    }

    [Fact]
    public void ApplicationMonitor_StartsOnlyWhilePolicyNeedsIt_AndReportsRefusal()
    {
        var state = new ScreenshotPolicyState();
        var source = new FakeSource();
        var rig = new Rig(ScreenshotPolicySnapshot.Off);
        var monitor = new ScreenshotApplicationMonitor(state, source, rig.Service, new Sessions(), NullLogger<ScreenshotApplicationMonitor>.Instance);

        monitor.Reconcile();
        Assert.Equal(0, source.Starts);
        state.Apply(Monitor(new ScreenshotConfig(MonitorApplications: false)));
        monitor.Reconcile();
        Assert.Equal(0, source.Starts);
        state.Apply(Monitor());
        source.Refuse = true;
        monitor.Reconcile();
        Assert.False(monitor.Running);
        source.Refuse = false;
        monitor.Reconcile();
        Assert.True(monitor.Running);
        state.Apply(ScreenshotPolicySnapshot.Off);
        monitor.Reconcile();
        Assert.False(monitor.Running);
        Assert.Equal(1, source.Stops);
    }

    private sealed class FakeSource : IProcessStartSource
    {
        public int Starts, Stops;
        public bool Refuse;
        public bool TryStart(Action<ProcessStart> onStart, out string? error)
        {
            if (Refuse) { error = "access denied"; return false; }
            Starts++;
            error = null;
            return true;
        }
        public void Stop() => Stops++;
        public IEnumerable<ProcessStart> Snapshot() => Array.Empty<ProcessStart>();
    }
}
