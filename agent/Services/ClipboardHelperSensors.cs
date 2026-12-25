using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Threading.Channels;

namespace EndpointDlp.Agent.Services;

// The helper's sensors: clipboard observation, paste reporting and paste
// blocking that enforces the service's verdicts.
//
//   * Nothing is read until the service's policy says WatchClipboard, and
//     turning it off removes the listener before Apply returns.
//   * Only changes after the listener starts are reported -- not whatever
//     was already on the clipboard -- so a helper restart doesn't re-report.
//   * Each settled change is read once on the window thread
//     (WindowsClipboardReader: text from Unicode/ANSI/HTML/RTF, file base
//     names, image metadata) and handed to the pipe through a small
//     latest-wins queue; a sequence number already sent is never sent
//     again. The helper's own clipboard-guard changes are never reported.
//   * The keyboard paste hook (PasteKeyHook) runs while the clipboard is
//     watched. For content the service found sensitive it reports the paste
//     (allowed); when the verdict says Block and block_sensitive_clipboard
//     is on, the destination rules (blocked apps > allowed apps > block
//     mode, by executable name) decide, and a blocked paste is swallowed.
//     Ctrl+V / Ctrl+Shift+V / Shift+Insert only.
//   * The clipboard guard (ClipboardGuard) additionally protects blocked
//     PLAIN-TEXT content against pastes the hook can't see (menus,
//     app-initiated reads) while blocking and paste.guard_clipboard are on.
//   * Paste reports -- sequence, destination executable name, blocked or
//     not, method -- go to the service off the hook thread, bounded and
//     de-duplicated.
//   * Screen capture is NOT implemented: the status says so.
//   * The helper never logs, stores or interprets clipboard text; it only
//     forwards it over the restricted pipe to the service, which scans it.
//     The one exception is the guard, which must hold blocked plain text in
//     memory to hand it to allowed destinations.
[SupportedOSPlatform("windows")]
public sealed class ClipboardHelperSensors : IHelperSensors
{
    public const string NoScreenCapture = "Screen text capture is not available in this build.";

    internal const int MaxPendingReports = 16;
    internal static readonly TimeSpan SameSequenceReportInterval = TimeSpan.FromSeconds(2);
    internal static readonly TimeSpan ClipboardReadReportInterval = TimeSpan.FromSeconds(30);
    internal const string UnknownProcess = "unknown";

    public static readonly HelperPastePolicy DefaultPastePolicy =
        new(ClipboardBlockModes.Everywhere, new List<string>(), new List<string>(), GuardClipboard: true);

    private readonly ISessionHelperChannel _channel;
    private readonly HelperMessageWindow _window;
    private readonly IClipboardReader _reader;
    private readonly Func<uint, string> _processName;
    private readonly ClipboardSensitivityTracker _tracker = new();
    private readonly ClipboardGuard? _guard;
    private readonly Channel<ClipboardChanged> _outbox = Channel.CreateBounded<ClipboardChanged>(
        new BoundedChannelOptions(4) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _pump;
    private readonly object _lock = new();
    private bool _watching;
    private uint? _lastSent;
    private (uint Sequence, string Text)? _guardCandidate; // plain text awaiting its verdict (guard only)

    private volatile bool _intercept;
    private volatile bool _lockdown; // disable_clipboard: every keyboard paste is refused
    private volatile HelperPastePolicy _paste = DefaultPastePolicy;

    private readonly Func<Func<uint>, Func<uint, uint, PasteDecision>, IPasteHook> _createHook;
    private IPasteHook? _hook; // pipe-loop thread only (Apply / DisposeAsync)
    private readonly ConcurrentQueue<PasteReport> _reports = new();
    private readonly AutoResetEvent _reportSignal = new(false);
    private readonly Task _reporter;
    private int _pendingReports;

    private readonly record struct PasteReport(uint Sequence, uint ProcessId, string? Exe, bool Blocked, string Method);

    public ClipboardHelperSensors(
        ISessionHelperChannel channel, HelperMessageWindow window, IClipboardReader? reader = null,
        Func<Func<uint>, Func<uint, uint, PasteDecision>, IPasteHook>? createHook = null,
        Func<uint, string>? processName = null, bool enableGuard = true)
    {
        _channel = channel;
        _window = window;
        _reader = reader ?? new WindowsClipboardReader();
        _processName = processName ?? ProcessNames.Of;
        _createHook = createHook ?? ((sequence, decide) => new PasteKeyHookAdapter(new PasteKeyHook(sequence, decide)));
        if (enableGuard)
        {
            _guard = new ClipboardGuard(window, _tracker, DecideClipboardRead);
            _window.ClipboardOwner = _guard;
        }
        _window.ClipboardSettled += OnClipboardSettled;
        _pump = Task.Run(PumpAsync);
        _reporter = Task.Factory.StartNew(ReportPastes, TaskCreationOptions.LongRunning);
    }

    internal ClipboardSensitivityTracker Tracker => _tracker;
    internal bool Guarding => _guard?.IsGuarding == true;

    // Called from the pipe loop only (one at a time). The window is never
    // called while _lock is held: SetClipboardListening waits for the window
    // thread, which may itself be waiting for _lock in OnClipboardSettled.
    public HelperStatus Apply(HelperPolicy policy)
    {
        var paste = policy.Paste ?? DefaultPastePolicy;
        var interceptTurnedOn = policy.InterceptPaste && !_intercept;
        var guardOff = !policy.InterceptPaste || !paste.GuardClipboard;
        _paste = paste;
        _intercept = policy.InterceptPaste;
        _lockdown = policy.PasteLockdown;
        if (guardOff || !policy.WatchClipboard)
        {
            ReleaseGuard();
        }
        if (interceptTurnedOn || !policy.InterceptPaste)
        {
            // Verdicts from another blocking period are never enforced (the
            // service would not accept the report either).
            _tracker.Clear();
        }

        bool wasWatching;
        lock (_lock)
        {
            wasWatching = _watching;
            if (!policy.WatchClipboard)
            {
                _watching = false; // settled callbacks bail out from here on
                _guardCandidate = null;
                _tracker.Clear();
            }
        }

        if (policy.WatchClipboard && !wasWatching)
        {
            var listening = _window.SetClipboardListening(true);
            lock (_lock)
            {
                _lastSent = null;
                _watching = listening;
            }
        }
        else if (!policy.WatchClipboard && wasWatching)
        {
            _window.SetClipboardListening(false);
        }

        bool watching;
        lock (_lock)
        {
            watching = _watching;
        }

        // The hook exists while the clipboard is actually watched: it reports
        // pastes of sensitive content, and blocks only with InterceptPaste.
        // A paste lockdown also needs it, watched or not.
        string? hookError = null;
        if (watching || policy.PasteLockdown)
        {
            if (_hook is null)
            {
                var hook = _createHook(_reader.CurrentSequence, DecideKeyboardPaste);
                if (hook.TryStart(out hookError))
                {
                    _hook = hook;
                }
                else
                {
                    hook.Dispose();
                }
            }
        }
        else
        {
            RemoveHook();
        }

        string? reason = null;
        if (policy.WatchClipboard && !watching)
        {
            reason = "Could not register the clipboard listener.";
        }
        else if ((policy.InterceptPaste || policy.PasteLockdown) && _hook is null)
        {
            reason = "Could not install the paste hook" + (hookError is null ? "." : $": {hookError}");
        }
        else if (policy.CaptureScreenText)
        {
            reason = NoScreenCapture;
        }
        return new HelperStatus(ClipboardWatching: watching, PasteHookInstalled: _hook?.IsInstalled == true, ScreenCaptureActive: false, reason);
    }

    private void RemoveHook()
    {
        var hook = _hook;
        if (hook is null)
        {
            return;
        }
        _hook = null;
        hook.Dispose();
        _tracker.Clear(); // a later period starts with no verdicts
    }

    private void ReleaseGuard()
    {
        if (_guard is { IsGuarding: true } guard)
        {
            _window.Invoke(() => guard.Disarm(release: true));
        }
    }

    // Hook thread: must not block -- a lock-free tracker read, one process
    // name query for a sensitive paste, a lock-free enqueue.
    internal PasteDecision DecideKeyboardPaste(uint sequence, uint processId)
    {
        if (_lockdown)
        {
            return PasteDecision.Block; // nothing is read or reported: the remote command's result records the lockdown
        }
        if (!_tracker.TryGetNow(sequence, out var report, out var block))
        {
            return PasteDecision.Ignore;
        }
        var exe = ClipboardApplications.Normalize(_processName(processId));
        var decision = Decide(block, exe);
        Enqueue(new PasteReport(report, processId, exe, decision == PasteDecision.Block, PasteAttempted.Keyboard));
        return decision;
    }

    // Window thread (the guard's WM_RENDERFORMAT).
    internal PasteDecision DecideClipboardRead(uint originalSequence, uint processId, string exe)
    {
        var decision = Decide(block: true, exe);
        Enqueue(new PasteReport(originalSequence, processId, exe, decision == PasteDecision.Block, PasteAttempted.ClipboardRead));
        return decision;
    }

    private PasteDecision Decide(bool block, string exe)
    {
        if (!block || !_intercept)
        {
            return PasteDecision.Allow;
        }
        var paste = _paste;
        return ClipboardApplications.Decide(exe, paste.BlockedApps, paste.AllowedApps, paste.BlockMode).Decision == ClipboardApplications.Decision.Block
            ? PasteDecision.Block
            : PasteDecision.Allow;
    }

    private void Enqueue(PasteReport report)
    {
        if (Interlocked.Increment(ref _pendingReports) > MaxPendingReports)
        {
            Interlocked.Decrement(ref _pendingReports);
            return;
        }
        _reports.Enqueue(report);
        _reportSignal.Set();
    }

    // Kept for tests and the old call shape: a blocked keyboard paste.
    internal void OnPasteBlocked(uint sequence, uint processId) =>
        Enqueue(new PasteReport(sequence, processId, null, true, PasteAttempted.Keyboard));

    // Everything the hook must not do: pipe I/O. One report per
    // (sequence, destination, outcome) per interval -- holding Ctrl+V
    // auto-repeats, and an allowed keyboard paste is followed by the app's
    // own clipboard read.
    private void ReportPastes()
    {
        var lastReported = new Dictionary<(uint, string, bool), DateTime>();
        while (!_cts.IsCancellationRequested)
        {
            _reportSignal.WaitOne(TimeSpan.FromMilliseconds(500));
            while (_reports.TryDequeue(out var item))
            {
                Interlocked.Decrement(ref _pendingReports);
                var exe = item.Exe ?? ProcessName(item.ProcessId);
                var now = DateTime.UtcNow;
                var key = (item.Sequence, exe, item.Blocked);
                var interval = item.Method == PasteAttempted.ClipboardRead ? ClipboardReadReportInterval : SameSequenceReportInterval;
                if (lastReported.TryGetValue(key, out var at) && now - at < interval)
                {
                    continue;
                }
                if (lastReported.Count >= 64)
                {
                    lastReported.Clear();
                }
                lastReported[key] = now;

                try
                {
                    _channel.SendAsync(new PasteAttempted(item.Sequence, exe, Intercepted: item.Blocked, item.Method), _cts.Token)
                        .GetAwaiter().GetResult();
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
                {
                    return; // stopping, or the pipe is gone
                }
            }
        }
    }

    // Executable name only -- never a window title or a path.
    internal static string ProcessName(uint processId)
    {
        var name = ClipboardApplications.Normalize(ProcessNames.Of(processId));
        return name == ClipboardApplications.Unknown ? UnknownProcess : name;
    }

    public void OnVerdict(ClipboardVerdict verdict)
    {
        _tracker.RecordVerdict(verdict.Sequence,
            verdict.Sensitive || verdict.Block ? new ClipboardSensitivity(verdict.Sequence, verdict.Block) : null);

        (uint Sequence, string Text)? candidate;
        lock (_lock)
        {
            candidate = _guardCandidate;
            if (candidate?.Sequence == verdict.Sequence)
            {
                _guardCandidate = null;
            }
        }
        if (_guard is { } guard && verdict.Block && _intercept && _paste.GuardClipboard && candidate is { } c && c.Sequence == verdict.Sequence)
        {
            _window.Invoke(() => guard.Arm(c.Sequence, c.Text));
        }
    }

    // Window thread.
    internal void OnClipboardSettled()
    {
        lock (_lock)
        {
            if (!_watching)
            {
                return;
            }
            if (_lastSent == _reader.CurrentSequence())
            {
                return; // nothing new since the last report
            }
        }
        if (_reader.IsOwnedBy(_window.Handle))
        {
            return; // the guard's own re-publication of content already scanned
        }

        var snapshot = _reader.Read(_window.Handle, SessionHelperProtocol.MaxTextChars);
        if (snapshot is null)
        {
            return; // clipboard busy; the next change gets another chance
        }

        lock (_lock)
        {
            if (!_watching || _lastSent == snapshot.Sequence)
            {
                return;
            }
            _lastSent = snapshot.Sequence;
            _tracker.ObserveChange(snapshot.Sequence);
            _guardCandidate = _guard is not null && _intercept && _paste.GuardClipboard && snapshot.IsPlainTextOnly
                ? (snapshot.Sequence, snapshot.Text!)
                : null;
            _outbox.Writer.TryWrite(new ClipboardChanged(snapshot.Sequence, snapshot.Kind, snapshot.Text, snapshot.TextTruncated,
                snapshot.Files?.ToList(), snapshot.Formats));
        }
    }

    private async Task PumpAsync()
    {
        try
        {
            await foreach (var change in _outbox.Reader.ReadAllAsync(_cts.Token))
            {
                await _channel.SendAsync(change, _cts.Token);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
        {
            // Stopping, or the pipe is gone (the helper is exiting anyway).
        }
    }

    public async ValueTask DisposeAsync()
    {
        RemoveHook(); // first: nothing may be blocked once we're going
        ReleaseGuard(); // a normal stop hands guarded text back
        _window.ClipboardOwner = null;
        _window.ClipboardSettled -= OnClipboardSettled;
        bool wasWatching;
        lock (_lock)
        {
            wasWatching = _watching;
            _watching = false;
            _guardCandidate = null;
            _tracker.Clear();
        }
        if (wasWatching)
        {
            _window.SetClipboardListening(false);
        }
        _outbox.Writer.TryComplete();
        _cts.Cancel();
        _reportSignal.Set();
        try
        {
            await Task.WhenAll(_pump, _reporter);
        }
        catch (Exception)
        {
        }
        _cts.Dispose();
        _reportSignal.Dispose();
    }
}

// What the sensors need from the hook -- a seam so tests can run the sensors
// without installing a real system-wide keyboard hook.
public interface IPasteHook : IDisposable
{
    bool IsInstalled { get; }
    bool TryStart(out string? error);
}

[SupportedOSPlatform("windows")]
internal sealed class PasteKeyHookAdapter : IPasteHook
{
    private readonly PasteKeyHook _hook;
    public PasteKeyHookAdapter(PasteKeyHook hook) => _hook = hook;
    public bool IsInstalled => _hook.IsInstalled;
    public bool TryStart(out string? error) => _hook.TryStart(out error);
    public void Dispose() => _hook.Dispose();
}
