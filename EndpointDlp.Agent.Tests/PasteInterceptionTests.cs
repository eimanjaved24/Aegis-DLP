using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text.Json;
using EndpointDlp.Agent.Services;
using Xunit;

namespace EndpointDlp.Agent.Tests;

// Helper-side paste interception: which keystrokes count, when the hook
// blocks, the real hook's install/remove lifecycle, the sensors' gating of
// the hook on policy, and reporting of blocks. No test sends real
// keystrokes -- that needs the interactive manual test.
public class PasteInterceptionTests
{
    private const uint V = PasteKeystroke.VK_V;
    private const uint Insert = PasteKeystroke.VK_INSERT;
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    // ------------------------------------------------------------------
    // Which keystrokes are a paste
    // ------------------------------------------------------------------

    [Theory]
    [InlineData(V, true, false, false, false, true)]       // Ctrl+V
    [InlineData(V, true, true, false, false, true)]        // Ctrl+Shift+V
    [InlineData(Insert, false, true, false, false, true)]  // Shift+Insert
    [InlineData(V, true, false, true, false, false)]       // Ctrl+Alt+V = AltGr+V: types a character on some layouts
    [InlineData(V, true, true, true, false, false)]        // Ctrl+Shift+Alt+V
    [InlineData(V, true, false, false, true, false)]       // Win held
    [InlineData(V, false, false, false, false, false)]     // ordinary v
    [InlineData(V, false, true, false, false, false)]      // ordinary V
    [InlineData(Insert, true, false, false, false, false)] // Ctrl+Insert = copy
    [InlineData(Insert, true, true, false, false, false)]  // Ctrl+Shift+Insert
    [InlineData(Insert, false, false, false, false, false)]// Insert (overtype toggle)
    [InlineData(Insert, false, true, true, false, false)]  // Alt+Shift+Insert
    [InlineData(0x43u, true, false, false, false, false)]  // Ctrl+C
    public void PasteKeystrokes(uint vk, bool ctrl, bool shift, bool alt, bool win, bool expected) =>
        Assert.Equal(expected, PasteKeystroke.IsPaste(vk, ctrl, shift, alt, win));

    // ------------------------------------------------------------------
    // When to block: only a paste, only for the current sensitive sequence
    // ------------------------------------------------------------------

    private static ClipboardSensitivityTracker SensitiveAt(uint seq)
    {
        var t = new ClipboardSensitivityTracker();
        t.ObserveChange(seq);
        t.RecordVerdict(seq, new ClipboardSensitivity(seq));
        return t;
    }

    [Fact]
    public void ShouldBlock_OnlyAPasteOfTheCurrentSensitiveContent()
    {
        Assert.True(PasteKeystroke.ShouldBlock(true, 10, SensitiveAt(10)));
        Assert.False(PasteKeystroke.ShouldBlock(false, 10, SensitiveAt(10)));   // not a paste
        Assert.False(PasteKeystroke.ShouldBlock(true, 11, SensitiveAt(10)));    // clipboard changed since
    }

    [Fact]
    public void ShouldBlock_NoPendingNonSensitiveStaleOrClearedVerdict_Allows()
    {
        Assert.False(PasteKeystroke.ShouldBlock(true, 10, new ClipboardSensitivityTracker())); // none

        var pending = new ClipboardSensitivityTracker();
        pending.ObserveChange(10);
        Assert.False(PasteKeystroke.ShouldBlock(true, 10, pending));

        var plain = new ClipboardSensitivityTracker();
        plain.ObserveChange(10);
        plain.RecordVerdict(10, null);
        Assert.False(PasteKeystroke.ShouldBlock(true, 10, plain));

        var replaced = SensitiveAt(10);
        replaced.ObserveChange(11); // sensitive replaced by new content, not yet scanned
        Assert.False(PasteKeystroke.ShouldBlock(true, 11, replaced));
        Assert.False(PasteKeystroke.ShouldBlock(true, 10, replaced));

        var cleared = SensitiveAt(10);
        cleared.Clear();
        Assert.False(PasteKeystroke.ShouldBlock(true, 10, cleared));
    }

    // ------------------------------------------------------------------
    // The hook's decision path (what its callback runs), no real keys
    // ------------------------------------------------------------------

    private sealed class HookProbe
    {
        public uint Sequence = 10;
        public int SequenceReads;
        public PasteDecision Answer = PasteDecision.Block;
        public List<uint> Asked { get; } = new();
        public PasteKeyHook Hook() =>
            new(() => { SequenceReads++; return Sequence; }, (s, _) => { Asked.Add(s); return Answer; });
    }

    [Fact]
    public void HookDecision_SwallowsOnlyWhenTheSensorsSayBlock()
    {
        var probe = new HookProbe();
        var hook = probe.Hook();

        Assert.True(hook.Decide(V, ctrl: true, shift: false, alt: false, win: false));
        Assert.True(hook.Decide(Insert, ctrl: false, shift: true, alt: false, win: false));
        probe.Answer = PasteDecision.Allow;
        Assert.False(hook.Decide(V, true, false, false, false));
        probe.Answer = PasteDecision.Ignore;
        Assert.False(hook.Decide(V, true, false, false, false));
        Assert.Equal(new uint[] { 10, 10, 10, 10 }, probe.Asked);
    }

    [Fact]
    public void HookDecision_OrdinaryKeys_DoNotEvenReadTheSequence()
    {
        var probe = new HookProbe();
        var hook = probe.Hook();
        foreach (var vk in new uint[] { 0x41, 0x43, 0x0D, 0x20 })
        {
            Assert.False(hook.Decide(vk, true, false, false, false));
        }
        Assert.False(hook.Decide(V, false, false, false, false)); // plain 'v'
        Assert.Equal(0, probe.SequenceReads);
        Assert.Empty(probe.Asked);
    }

    [Fact]
    public void HookDecision_SequenceUnavailable_Allows()
    {
        var probe = new HookProbe { Sequence = 0 }; // GetClipboardSequenceNumber failed
        Assert.False(probe.Hook().Decide(V, true, false, false, false));
        Assert.Empty(probe.Asked);
    }

    [Fact]
    public void HookDecision_AutoRepeat_IsBlockedEveryTime()
    {
        // Holding Ctrl+V repeats the key-down; each must be swallowed (the
        // reporter, not the hook, rate-limits the reports).
        var probe = new HookProbe();
        var hook = probe.Hook();
        for (var i = 0; i < 20; i++)
        {
            Assert.True(hook.Decide(V, true, false, false, false));
        }
        Assert.Equal(20, probe.Asked.Count);
    }

    // ------------------------------------------------------------------
    // The sensors' paste decision: verdict + destination rules
    // ------------------------------------------------------------------

    private static HelperPolicy BlockWith(string mode = ClipboardBlockModes.Everywhere, string[]? allowed = null, string[]? blocked = null) =>
        new(true, true, false, 30, new HelperPastePolicy(mode, (allowed ?? Array.Empty<string>()).ToList(), (blocked ?? Array.Empty<string>()).ToList(), GuardClipboard: false));

    private static void Verdict(Sensors s, uint seq, bool sensitive, bool block)
    {
        s.Instance.Tracker.ObserveChange(seq);
        s.Instance.OnVerdict(new ClipboardVerdict(seq, sensitive, block));
    }

    [Fact]
    public async Task SensorsDecision_NoVerdict_Ignores()
    {
        await using var s = new Sensors();
        s.Instance.Apply(BlockWith());
        Assert.Equal(PasteDecision.Ignore, s.Instance.DecideKeyboardPaste(5, 1234));
    }

    [Fact]
    public async Task SensorsDecision_SensitiveButLogOnly_AllowsAndReports()
    {
        await using var s = new Sensors();
        s.Instance.Apply(BlockWith());
        Verdict(s, 5, sensitive: true, block: false);
        Assert.Equal(PasteDecision.Allow, s.Instance.DecideKeyboardPaste(5, 1234));
        var report = Assert.Single(await Reports(s.Channel, 1));
        Assert.Equal((5u, false, PasteAttempted.Keyboard, "notepad.exe"), (report.Sequence, report.Intercepted, report.Method, report.DestinationProcess));
    }

    [Theory]
    [InlineData(ClipboardBlockModes.Everywhere, null, null, "notepad.exe", PasteDecision.Block)]          // default: block everywhere
    [InlineData(ClipboardBlockModes.Everywhere, "notepad.exe", null, "notepad.exe", PasteDecision.Allow)] // allowed app
    [InlineData(ClipboardBlockModes.Everywhere, "notepad.exe", "notepad.exe", "notepad.exe", PasteDecision.Block)] // blocked beats allowed
    [InlineData(ClipboardBlockModes.ListedAppsOnly, null, null, "notepad.exe", PasteDecision.Allow)]      // only listed apps blocked
    [InlineData(ClipboardBlockModes.ListedAppsOnly, null, "notepad.exe", "notepad.exe", PasteDecision.Block)]
    [InlineData(ClipboardBlockModes.ListedAppsOnly, null, "chrome.exe", "notepad.exe", PasteDecision.Allow)]
    public async Task SensorsDecision_DestinationRules(string mode, string? allowed, string? blocked, string destination, PasteDecision expected)
    {
        await using var s = new Sensors { ProcessName = _ => destination };
        s.Instance.Apply(BlockWith(mode, allowed is null ? null : new[] { allowed }, blocked is null ? null : new[] { blocked }));
        Verdict(s, 5, sensitive: true, block: true);
        Assert.Equal(expected, s.Instance.DecideKeyboardPaste(5, 1234));
        var report = Assert.Single(await Reports(s.Channel, 1));
        Assert.Equal(expected == PasteDecision.Block, report.Intercepted);
    }

    [Fact]
    public async Task SensorsDecision_BlockingOff_NeverBlocks()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Monitor);
        Verdict(s, 5, sensitive: true, block: true); // a stale "block" can't block without InterceptPaste
        Assert.Equal(PasteDecision.Allow, s.Instance.DecideKeyboardPaste(5, 1234));
    }

    [Fact]
    public async Task SensorsDecision_ClipboardChangedSinceTheVerdict_Ignores()
    {
        await using var s = new Sensors();
        s.Instance.Apply(BlockWith());
        Verdict(s, 5, sensitive: true, block: true);
        Assert.Equal(PasteDecision.Ignore, s.Instance.DecideKeyboardPaste(6, 1234));
    }

    [Fact]
    public void Tracker_Alias_FollowsTheGuardsRepublication_AndReportsTheOriginal()
    {
        var t = SensitiveAt(10);
        Assert.True(t.Alias(10, 12));
        Assert.True(t.TryGetNow(12, out var report, out var block));
        Assert.Equal((10u, true), (report, block));
        Assert.False(t.TryGetNow(10, out _, out _)); // the old number is no longer current
        Assert.False(t.Alias(99, 13)); // only the content it knows
        t.ObserveChange(14); // a real new copy
        Assert.False(t.TryGetNow(12, out _, out _));
    }

    // ------------------------------------------------------------------
    // Real hook lifecycle (installs a real low-level hook briefly; with an
    // empty tracker it never blocks anything)
    // ------------------------------------------------------------------

    [Fact]
    public void RealHook_InstallsOnItsOwnThread_AndIsRemovedOnDispose()
    {
        var hook = new PasteKeyHook(() => 1, (_, _) => PasteDecision.Ignore);
        Assert.False(hook.IsInstalled);

        Assert.True(hook.TryStart(out var error), error);
        Assert.True(hook.IsInstalled);

        hook.Dispose();
        Assert.False(hook.IsInstalled);
        hook.Dispose(); // idempotent
    }

    [Fact]
    public void RealHook_DisposeWithoutStart_IsSafe()
    {
        new PasteKeyHook(() => 1, (_, _) => PasteDecision.Ignore).Dispose();
    }

    [Fact]
    public void RealHook_RepeatedInstallRemove_LeavesNothingBehind()
    {
        for (var i = 0; i < 10; i++)
        {
            var hook = new PasteKeyHook(() => 1, (_, _) => PasteDecision.Ignore);
            Assert.True(hook.TryStart(out _));
            hook.Dispose();
            Assert.False(hook.IsInstalled);
        }
    }

    // ------------------------------------------------------------------
    // Sensors: the hook exists while the clipboard is watched (it reports
    // pastes of sensitive content; it blocks only with blocking on)
    // ------------------------------------------------------------------

    private sealed class FakeHook : IPasteHook
    {
        public bool FailStart { get; init; }
        public bool Started { get; private set; }
        public bool Disposed { get; private set; }
        public bool IsInstalled => Started && !Disposed;

        public bool TryStart(out string? error)
        {
            error = FailStart ? "SetWindowsHookEx failed (Win32 error 5)." : null;
            Started = !FailStart;
            return Started;
        }

        public void Dispose() => Disposed = true;
    }

    private sealed class FakeReader : IClipboardReader
    {
        public uint Sequence = 1;
        public uint CurrentSequence() => Sequence;
        public ClipboardSnapshot? Read(IntPtr owner, int maxTextChars) => new(Sequence, ClipboardContent.Text, "x", false);
    }

    private sealed class Sensors : IAsyncDisposable
    {
        public HelperMessageWindow Window { get; } = HelperMessageWindow.TryCreate(out _)!;
        public ClipboardPipelineTests.RecordingChannel Channel { get; } = new();
        public List<FakeHook> Hooks { get; } = new();
        public bool FailHookStart { get; set; }
        public Func<uint, string> ProcessName { get; set; } = _ => "notepad.exe";
        private readonly Lazy<ClipboardHelperSensors> _instance;
        public ClipboardHelperSensors Instance => _instance.Value;

        public Sensors()
        {
            _instance = new(() => new ClipboardHelperSensors(Channel, Window, new FakeReader(), (_, _) =>
            {
                var h = new FakeHook { FailStart = FailHookStart };
                Hooks.Add(h);
                return h;
            }, pid => ProcessName(pid), enableGuard: false));
        }

        public async ValueTask DisposeAsync()
        {
            await Instance.DisposeAsync();
            Window.Dispose();
        }
    }

    private static readonly HelperPolicy Monitor = new(true, false, false, 30);
    private static readonly HelperPolicy Block = new(true, true, false, 30);

    [Fact]
    public async Task Lockdown_InstallsTheHook_WithoutWatching_AndBlocksEveryPaste()
    {
        await using var s = new Sensors();
        var status = s.Instance.Apply(HelperPolicy.AllOff with { PasteLockdown = true });
        Assert.False(status.ClipboardWatching); // nothing is read for a lockdown
        Assert.True(status.PasteHookInstalled);
        // no verdict exists for this content: without the lockdown it would be ignored
        Assert.Equal(PasteDecision.Block, s.Instance.DecideKeyboardPaste(1, 42));
        Assert.Empty(s.Channel.Sent.OfType<PasteAttempted>());
    }

    [Fact]
    public async Task Lockdown_Cleared_RemovesTheHook_AndPastesAreNoLongerBlocked()
    {
        await using var s = new Sensors();
        s.Instance.Apply(HelperPolicy.AllOff with { PasteLockdown = true });
        var status = s.Instance.Apply(HelperPolicy.AllOff);
        Assert.False(status.PasteHookInstalled);
        Assert.True(Assert.Single(s.Hooks).Disposed);
        Assert.Equal(PasteDecision.Ignore, s.Instance.DecideKeyboardPaste(1, 42));
    }

    [Fact]
    public async Task MonitoringOnly_InstallsTheHook_ForReportingPastes()
    {
        await using var s = new Sensors();
        var status = s.Instance.Apply(Monitor);
        Assert.True(status.ClipboardWatching);
        Assert.True(status.PasteHookInstalled);
        Assert.Single(s.Hooks);
    }

    [Fact]
    public async Task NothingWatched_NoHook()
    {
        await using var s = new Sensors();
        var status = s.Instance.Apply(new HelperPolicy(false, false, true, 30)); // screen only
        Assert.False(status.PasteHookInstalled);
        Assert.Empty(s.Hooks);
    }

    [Fact]
    public async Task Blocking_InstallsTheHook_OnceOnly()
    {
        await using var s = new Sensors();
        var status = s.Instance.Apply(Block);
        Assert.True(status.PasteHookInstalled);
        Assert.Null(status.Reason);
        s.Instance.Apply(Block); // unchanged policy re-sent
        Assert.Single(s.Hooks);
    }

    [Fact]
    public async Task MonitoringOff_RemovesTheHook_ThenOnAgain_InstallsAFreshOne()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Block);

        var monitor = s.Instance.Apply(Monitor); // blocking off, still watching: hook stays
        Assert.True(monitor.PasteHookInstalled);
        Assert.Single(s.Hooks);

        var off = s.Instance.Apply(HelperPolicy.AllOff);
        Assert.False(off.PasteHookInstalled);
        Assert.True(s.Hooks[0].Disposed);

        s.Instance.Apply(Block);
        Assert.Equal(2, s.Hooks.Count);
        Assert.False(s.Hooks[1].Disposed);
    }

    [Fact]
    public async Task HelperShutdown_RemovesTheHook()
    {
        var s = new Sensors();
        s.Instance.Apply(Block);
        await s.DisposeAsync();
        Assert.True(s.Hooks.Single().Disposed);
    }

    [Fact]
    public async Task HookInstallFailure_IsReportedHonestly_AndNothingIsLeft()
    {
        await using var s = new Sensors { FailHookStart = true };
        var status = s.Instance.Apply(Block);
        Assert.True(status.ClipboardWatching);
        Assert.False(status.PasteHookInstalled);
        Assert.Contains("Could not install the paste hook", status.Reason);
        Assert.True(s.Hooks.Single().Disposed);
    }

    [Fact]
    public async Task VerdictFromBeforeBlockingWasOn_IsNotEnforced()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Monitor);
        s.Instance.Tracker.ObserveChange(5);
        s.Instance.OnVerdict(new ClipboardVerdict(5, true)); // judged while only monitoring

        s.Instance.Apply(Block);
        Assert.False(s.Instance.Tracker.TryGetNow(5, out _, out _));

        s.Instance.Tracker.ObserveChange(6); // new content in the blocking period
        s.Instance.OnVerdict(new ClipboardVerdict(6, true, Block: true));
        Assert.True(s.Instance.Tracker.IsSensitiveNow(6));
    }

    [Fact]
    public async Task BlockingOffThenOn_StartsWithNoVerdicts()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Block);
        s.Instance.Tracker.ObserveChange(5);
        s.Instance.OnVerdict(new ClipboardVerdict(5, true, Block: true));

        s.Instance.Apply(Monitor); // blocking off, watching continues
        Assert.False(s.Instance.Tracker.TryGetNow(5, out _, out _));
        s.Instance.Apply(Block);
        Assert.False(s.Instance.Tracker.IsSensitiveNow(5));
    }

    [Fact]
    public async Task PolicyOff_ClearsVerdicts()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Block);
        s.Instance.Tracker.ObserveChange(5);
        s.Instance.OnVerdict(new ClipboardVerdict(5, true, Block: true));
        Assert.True(s.Instance.Tracker.IsSensitiveNow(5));

        s.Instance.Apply(HelperPolicy.AllOff);
        Assert.False(s.Instance.Tracker.IsSensitiveNow(5));
    }

    // ------------------------------------------------------------------
    // Reporting blocked pastes (off the hook thread)
    // ------------------------------------------------------------------

    private static async Task<List<PasteAttempted>> Reports(ClipboardPipelineTests.RecordingChannel channel, int atLeast)
    {
        var deadline = DateTime.UtcNow + Wait;
        while (channel.Sent.OfType<PasteAttempted>().Count() < atLeast && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }
        await Task.Delay(200); // let anything extra arrive
        return channel.Sent.OfType<PasteAttempted>().ToList();
    }

    [Fact]
    public async Task BlockedPaste_IsReported_WithSequenceAndExecutableNameOnly()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Block);

        s.Instance.OnPasteBlocked(42, (uint)Environment.ProcessId);

        var report = Assert.Single(await Reports(s.Channel, 1));
        Assert.Equal(42u, report.Sequence);
        Assert.True(report.Intercepted);
        Assert.Equal((Process.GetCurrentProcess().ProcessName + ".exe").ToLowerInvariant(), report.DestinationProcess);
        Assert.Null(report.Validate());

        var body = JsonSerializer.SerializeToElement(report, SessionHelperProtocol.JsonOptions);
        Assert.Equal(new[] { "destination_process", "intercepted", "method", "sequence" },
            body.EnumerateObject().Select(p => p.Name).OrderBy(n => n));
    }

    [Fact]
    public async Task HeldPasteKey_IsReportedOncePerSequence()
    {
        await using var s = new Sensors();
        s.Instance.Apply(Block);

        for (var i = 0; i < 10; i++)
        {
            s.Instance.OnPasteBlocked(7, 0);
        }
        s.Instance.OnPasteBlocked(8, 0);

        var reports = await Reports(s.Channel, 2);
        Assert.Equal(new uint[] { 7, 8 }, reports.Select(r => r.Sequence));
        Assert.All(reports, r => Assert.Equal(ClipboardHelperSensors.UnknownProcess, r.DestinationProcess));
    }

    // A pipe that holds the first send until released, so the hook keeps
    // producing while the reporter is stuck -- the bound must hold.
    private sealed class HeldChannel : ISessionHelperChannel
    {
        public TaskCompletionSource Release { get; } = new();
        public TaskCompletionSource FirstSendStarted { get; } = new();
        public ConcurrentQueue<HelperMessage> Sent { get; } = new();

        public async Task SendAsync(HelperMessage message, CancellationToken ct)
        {
            FirstSendStarted.TrySetResult();
            await Release.Task;
            Sent.Enqueue(message);
        }
    }

    [Fact]
    public async Task BlockFlood_WhileThePipeIsStuck_IsBounded()
    {
        using var window = HelperMessageWindow.TryCreate(out _)!;
        var channel = new HeldChannel();
        await using var sensors = new ClipboardHelperSensors(channel, window, new FakeReader(), (_, _) => new FakeHook(), enableGuard: false);
        sensors.Apply(Block);

        sensors.OnPasteBlocked(1, 0);
        await channel.FirstSendStarted.Task.WaitAsync(Wait); // reporter now stuck in a send
        for (uint seq = 2; seq <= 1000; seq++)
        {
            sensors.OnPasteBlocked(seq, 0);
        }
        channel.Release.SetResult();

        var deadline = DateTime.UtcNow + Wait;
        while (channel.Sent.Count < 1 + ClipboardHelperSensors.MaxPendingReports && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }
        await Task.Delay(300);
        Assert.Equal(1 + ClipboardHelperSensors.MaxPendingReports, channel.Sent.Count);
    }

    [Fact]
    public void ProcessName_UnknownOrGone_IsUnknown()
    {
        Assert.Equal(ClipboardHelperSensors.UnknownProcess, ClipboardHelperSensors.ProcessName(0));
        Assert.Equal(ClipboardHelperSensors.UnknownProcess, ClipboardHelperSensors.ProcessName(uint.MaxValue - 1));
    }
}
