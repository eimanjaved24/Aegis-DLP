using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading.Channels;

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

// The helper's sensors for this phase: clipboard observation only.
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
//   * Paste interception and screen capture are NOT implemented: the status
//     says so, whatever the policy asks.
//   * The helper never logs, stores or interprets clipboard text; it only
//     forwards it over the restricted pipe to the service, which scans it.
[SupportedOSPlatform("windows")]
public sealed class ClipboardHelperSensors : IHelperSensors
{
    public const string NoPasteInterception = "Paste interception is not available in this build.";
    public const string NoScreenCapture = "Screen text capture is not available in this build.";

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

    public ClipboardHelperSensors(ISessionHelperChannel channel, HelperMessageWindow window, IClipboardReader? reader = null)
    {
        _channel = channel;
        _window = window;
        _reader = reader ?? new WindowsClipboardReader();
        _window.ClipboardSettled += OnClipboardSettled;
        _pump = Task.Run(PumpAsync);
    }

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

        string? reason = null;
        if (policy.WatchClipboard && !watching)
        {
            reason = "Could not register the clipboard listener.";
        }
        else if (policy.InterceptPaste)
        {
            reason = NoPasteInterception;
        }
        else if (policy.CaptureScreenText)
        {
            reason = NoScreenCapture;
        }
        return new HelperStatus(ClipboardWatching: watching, PasteHookInstalled: false, ScreenCaptureActive: false, reason);
    }

    public void OnVerdict(ClipboardVerdict verdict) =>
        _tracker.RecordVerdict(verdict.Sequence,
            verdict.Sensitive ? new ClipboardSensitivity(verdict.Sequence, verdict.DetectionType!, verdict.MaskedValue!) : null);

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
        try
        {
            await _pump;
        }
        catch (Exception)
        {
        }
        _cts.Dispose();
    }
}
