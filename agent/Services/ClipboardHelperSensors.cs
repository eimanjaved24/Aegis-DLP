using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading.Channels;
using EndpointDlp.Agent.Models;

namespace EndpointDlp.Agent.Services;

// What one read of the clipboard found. Text only for plain text the source
// application didn't ask monitors to skip; everything else (files, images,
// excluded content) is reported as Other and never read.
public sealed record ClipboardSnapshot(uint Sequence, string Kind, string? Text, bool TextTruncated);

public interface IClipboardReader
{
    uint CurrentSequence();

    // Null if the clipboard couldn't be opened (another process holds it).
    ClipboardSnapshot? Read(IntPtr owner, int maxTextChars);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsClipboardReader : IClipboardReader
{
    private const uint CF_UNICODETEXT = 13;
    private const int OpenAttempts = 10;

    // Formats a source application puts on the clipboard to ask clipboard
    // monitors not to process the content -- password managers do this for
    // copied passwords. Honoured: such content is never read.
    private static readonly uint ExcludeFromMonitoring = RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing");
    private static readonly uint ClipboardViewerIgnore = RegisterClipboardFormatW("Clipboard Viewer Ignore");

    public uint CurrentSequence() => GetClipboardSequenceNumber();

    public ClipboardSnapshot? Read(IntPtr owner, int maxTextChars)
    {
        var opened = false;
        for (var i = 0; i < OpenAttempts && !(opened = OpenClipboard(owner)); i++)
        {
            Thread.Sleep(20); // the copying application may still hold it
        }
        if (!opened)
        {
            return null;
        }

        try
        {
            var sequence = GetClipboardSequenceNumber();
            if ((ExcludeFromMonitoring != 0 && IsClipboardFormatAvailable(ExcludeFromMonitoring))
                || (ClipboardViewerIgnore != 0 && IsClipboardFormatAvailable(ClipboardViewerIgnore))
                || !IsClipboardFormatAvailable(CF_UNICODETEXT))
            {
                return new ClipboardSnapshot(sequence, ClipboardContent.Other, null, false);
            }

            var handle = GetClipboardData(CF_UNICODETEXT);
            if (handle == IntPtr.Zero)
            {
                return new ClipboardSnapshot(sequence, ClipboardContent.Other, null, false);
            }

            var ptr = GlobalLock(handle);
            if (ptr == IntPtr.Zero)
            {
                return new ClipboardSnapshot(sequence, ClipboardContent.Other, null, false);
            }
            try
            {
                // Bounded by the allocation's real size -- never trust the
                // terminator alone -- and by maxTextChars.
                var available = (long)GlobalSize(handle).ToUInt64() / sizeof(char);
                var limit = (int)Math.Min(available, maxTextChars + 1L);
                var buffer = new char[limit];
                Marshal.Copy(ptr, buffer, 0, limit);
                var length = Array.IndexOf(buffer, '\0');
                if (length < 0)
                {
                    length = limit;
                }
                var truncated = length > maxTextChars;
                var text = new string(buffer, 0, Math.Min(length, maxTextChars));
                Array.Clear(buffer);
                return new ClipboardSnapshot(sequence, ClipboardContent.Text, text, truncated);
            }
            finally
            {
                GlobalUnlock(handle);
            }
        }
        finally
        {
            CloseClipboard();
        }
    }

    [DllImport("user32.dll")]
    private static extern uint GetClipboardSequenceNumber();

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool OpenClipboard(IntPtr owner);

    [DllImport("user32.dll")]
    private static extern bool CloseClipboard();

    [DllImport("user32.dll")]
    private static extern bool IsClipboardFormatAvailable(uint format);

    [DllImport("user32.dll")]
    private static extern IntPtr GetClipboardData(uint format);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterClipboardFormatW(string name);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GlobalLock(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern bool GlobalUnlock(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern UIntPtr GlobalSize(IntPtr handle);
}

// The helper's sensors: clipboard observation, and keyboard-paste blocking
// that enforces the service's verdicts.
//
//   * Nothing is read until the service's policy says WatchClipboard, and
//     turning it off removes the listener before Apply returns.
//   * Only changes after the listener starts are reported -- not whatever
//     was already on the clipboard -- so a helper restart doesn't re-report.
//   * Each settled change is read once on the window thread and handed to
//     the pipe through a small latest-wins queue; a sequence number already
//     sent is never sent again.
//   * Plain text only (see ClipboardSnapshot). Files copied in Explorer are
//     reported as Other: scanning them would mean the SYSTEM service opening
//     paths the helper names, which this phase deliberately doesn't do.
//   * Paste blocking (PasteKeyHook) exists only while the policy asks for
//     both clipboard watching and paste interception (block_sensitive_
//     clipboard), and is removed as soon as either goes off. It blocks only
//     Ctrl+V / Ctrl+Shift+V / Shift+Insert, and only when the clipboard's
//     current sequence has a sensitive verdict from the service. Blocks are
//     reported to the service off the hook thread -- sequence number and
//     destination executable name only -- bounded and rate-limited.
//   * Screen capture is NOT implemented: the status says so.
//   * The helper never logs, stores or interprets clipboard text; it only
//     forwards it over the restricted pipe to the service, which scans it.
[SupportedOSPlatform("windows")]
public sealed class ClipboardHelperSensors : IHelperSensors
{
    public const string NoScreenCapture = "Screen text capture is not available in this build.";

    // Blocked-paste reporting: at most MaxPendingReports waiting (more are
    // dropped in the hook), the same clipboard sequence at most once per
    // SameSequenceReportInterval (holding Ctrl+V auto-repeats).
    internal const int MaxPendingReports = 16;
    internal static readonly TimeSpan SameSequenceReportInterval = TimeSpan.FromSeconds(2);
    internal const string UnknownProcess = "unknown";

    private readonly ISessionHelperChannel _channel;
    private readonly HelperMessageWindow _window;
    private readonly IClipboardReader _reader;
    private readonly ClipboardSensitivityTracker _tracker = new();
    private readonly Channel<ClipboardChanged> _outbox = Channel.CreateBounded<ClipboardChanged>(
        new BoundedChannelOptions(4) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _pump;
    private readonly object _lock = new();
    private bool _watching;
    private uint? _lastSent;

    private readonly Func<ClipboardSensitivityTracker, Func<uint>, Action<uint, uint>, IPasteHook> _createHook;
    private IPasteHook? _hook; // pipe-loop thread only (Apply / DisposeAsync)
    private readonly ConcurrentQueue<(uint Sequence, uint ProcessId)> _blocked = new();
    private readonly AutoResetEvent _blockedSignal = new(false);
    private readonly Task _reporter;
    private int _pendingReports;

    public ClipboardHelperSensors(
        ISessionHelperChannel channel, HelperMessageWindow window, IClipboardReader? reader = null,
        Func<ClipboardSensitivityTracker, Func<uint>, Action<uint, uint>, IPasteHook>? createHook = null)
    {
        _channel = channel;
        _window = window;
        _reader = reader ?? new WindowsClipboardReader();
        _createHook = createHook ?? ((tracker, sequence, onBlocked) => new PasteKeyHookAdapter(new PasteKeyHook(tracker, sequence, onBlocked)));
        _window.ClipboardSettled += OnClipboardSettled;
        _pump = Task.Run(PumpAsync);
        _reporter = Task.Factory.StartNew(ReportBlockedPastes, TaskCreationOptions.LongRunning);
    }

    internal ClipboardSensitivityTracker Tracker => _tracker;

    // Called from the pipe loop only (one at a time). The window is never
    // called while _lock is held: SetClipboardListening waits for the window
    // thread, which may itself be waiting for _lock in OnClipboardSettled.
    public HelperStatus Apply(HelperPolicy policy)
    {
        bool wasWatching;
        lock (_lock)
        {
            wasWatching = _watching;
            if (!policy.WatchClipboard)
            {
                _watching = false; // settled callbacks bail out from here on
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

        // The hook exists only while blocking is asked for AND the clipboard
        // is actually being watched (no watching -> no verdicts to enforce).
        string? hookError = null;
        if (policy.InterceptPaste && watching)
        {
            if (_hook is null)
            {
                // Verdicts from before blocking was switched on are never
                // enforced (the service would not accept the report either).
                _tracker.Clear();
                var hook = _createHook(_tracker, _reader.CurrentSequence, OnPasteBlocked);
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
        else if (policy.InterceptPaste && _hook is null)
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
        _tracker.Clear(); // a later blocking period starts with no verdicts
    }

    // Hook thread: must not block -- a lock-free enqueue and a kernel event
    // set, nothing else.
    internal void OnPasteBlocked(uint sequence, uint processId)
    {
        if (Interlocked.Increment(ref _pendingReports) > MaxPendingReports)
        {
            Interlocked.Decrement(ref _pendingReports);
            return;
        }
        _blocked.Enqueue((sequence, processId));
        _blockedSignal.Set();
    }

    // Everything the hook must not do: process lookup and pipe I/O.
    private void ReportBlockedPastes()
    {
        var lastReported = new Dictionary<uint, DateTime>();
        while (!_cts.IsCancellationRequested)
        {
            _blockedSignal.WaitOne(TimeSpan.FromMilliseconds(500));
            while (_blocked.TryDequeue(out var item))
            {
                Interlocked.Decrement(ref _pendingReports);
                var now = DateTime.UtcNow;
                if (lastReported.TryGetValue(item.Sequence, out var at) && now - at < SameSequenceReportInterval)
                {
                    continue;
                }
                if (lastReported.Count >= 64)
                {
                    lastReported.Clear();
                }
                lastReported[item.Sequence] = now;

                try
                {
                    _channel.SendAsync(new PasteAttempted(item.Sequence, ProcessName(item.ProcessId), Intercepted: true), _cts.Token)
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
        if (processId == 0)
        {
            return UnknownProcess;
        }
        try
        {
            using var process = Process.GetProcessById((int)processId);
            var name = process.ProcessName;
            return string.IsNullOrEmpty(name) ? UnknownProcess : TextLimits.Cap(name + ".exe", SessionHelperProtocol.MaxProcessNameChars)!;
        }
        catch (Exception)
        {
            return UnknownProcess;
        }
    }

    public void OnVerdict(ClipboardVerdict verdict) =>
        _tracker.RecordVerdict(verdict.Sequence,
            verdict.Sensitive ? new ClipboardSensitivity(verdict.Sequence) : null);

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
            _outbox.Writer.TryWrite(new ClipboardChanged(snapshot.Sequence, snapshot.Kind, snapshot.Text, snapshot.TextTruncated, null));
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
        _window.ClipboardSettled -= OnClipboardSettled;
        bool wasWatching;
        lock (_lock)
        {
            wasWatching = _watching;
            _watching = false;
            _tracker.Clear();
        }
        if (wasWatching)
        {
            _window.SetClipboardListening(false);
        }
        _outbox.Writer.TryComplete();
        _cts.Cancel();
        _blockedSignal.Set();
        try
        {
            await Task.WhenAll(_pump, _reporter);
        }
        catch (Exception)
        {
        }
        _cts.Dispose();
        _blockedSignal.Dispose();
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
