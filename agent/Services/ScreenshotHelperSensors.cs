using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// Screenshot security inside the per-session helper (Modules 2 and 7, helper
// half). Sensors and one actuator, no decisions about applications, users
// or alerts -- the service makes those:
//
//   * ScreenshotKeyMonitor: a consumer of the helper's ONE shared keyboard
//     hook (SharedKeyboardHook). Recognizes capture shortcuts, swallows the
//     ones the policy blocks, and queues a report. Never injects input.
//   * Clipboard image probe: when an image lands on the clipboard, reads
//     the format, the header dimensions and the owning process -- never the
//     pixels -- and reports it.
//   * Clearing: only on the service's explicit screenshot_clipboard_action
//     for one exact clipboard sequence, and confirmed by re-reading the
//     clipboard afterwards.

public static class ScreenshotKeyRecognizer
{
    public const uint VK_SNAPSHOT = 0x2C;
    public const uint VK_S = 0x53;

    // Which capture shortcut (if any) this key + modifier state is.
    //   PrtScn                 print_screen (Ctrl/Shift variants too)
    //   Alt+PrtScn             alt_print_screen
    //   Win+PrtScn             win_print_screen
    //   Win+Alt+PrtScn         game_bar_print_screen
    //   Win+Shift+S            win_shift_s (not with Ctrl or Alt)
    public static string? Recognize(uint vk, bool ctrl, bool shift, bool alt, bool win)
    {
        if (vk == VK_SNAPSHOT)
        {
            if (win && alt) return ScreenshotShortcuts.GameBarPrintScreen;
            if (win) return ScreenshotShortcuts.WinPrintScreen;
            if (alt) return ScreenshotShortcuts.AltPrintScreen;
            return ScreenshotShortcuts.PrintScreen;
        }
        if (vk == VK_S && win && shift && !ctrl && !alt)
        {
            return ScreenshotShortcuts.WinShiftS;
        }
        return null;
    }
}

public readonly record struct KeyModifiers(bool Ctrl, bool Shift, bool Alt, bool Win);

public sealed record ShortcutReport(string Shortcut, bool Suppressed, bool KeyUpOnly, bool Injected, uint ForegroundProcessId);

// The screenshot consumer of the shared hook. OnKey runs on the hook thread:
// two comparisons for any other key; for a capture key, a modifier read,
// two set lookups, a foreground-window query and a lock-free enqueue.
public sealed class ScreenshotKeyMonitor : IKeyboardHookConsumer
{
    internal const int MaxPendingReports = 32;

    private readonly Func<KeyModifiers> _modifiers;
    private readonly Func<uint> _foregroundProcessId;
    private readonly Action<ShortcutReport> _report;
    private volatile Sets _sets = new(new HashSet<string>(), new HashSet<string>());
    private int _pending;

    // Key state, hook thread only: auto-repeat must neither re-report nor
    // leak a repeat of a swallowed key, and a swallowed key-down's key-up
    // is swallowed too.
    private bool _snapshotDown, _snapshotSuppressed, _sDown, _sSuppressed;

    private sealed record Sets(HashSet<string> Detect, HashSet<string> Block);

    public ScreenshotKeyMonitor(Action<ShortcutReport> report, Func<KeyModifiers> modifiers, Func<uint> foregroundProcessId)
    {
        _report = report;
        _modifiers = modifiers;
        _foregroundProcessId = foregroundProcessId;
    }

    public void Configure(IEnumerable<string> detect, IEnumerable<string> block) =>
        _sets = new Sets(detect.ToHashSet(StringComparer.Ordinal), block.ToHashSet(StringComparer.Ordinal));

    internal void Released() => Volatile.Write(ref _pending, Math.Max(0, Volatile.Read(ref _pending) - 1));

    public bool OnKey(uint vk, bool keyDown, bool injected)
    {
        if (vk != ScreenshotKeyRecognizer.VK_SNAPSHOT && vk != ScreenshotKeyRecognizer.VK_S)
        {
            return false;
        }
        if (vk == ScreenshotKeyRecognizer.VK_S)
        {
            if (!keyDown)
            {
                var swallowUp = _sDown && _sSuppressed;
                _sDown = _sSuppressed = false;
                return swallowUp;
            }
            if (_sDown)
            {
                return _sSuppressed; // auto-repeat
            }
            var m = _modifiers();
            var shortcut = ScreenshotKeyRecognizer.Recognize(vk, m.Ctrl, m.Shift, m.Alt, m.Win);
            if (shortcut is null)
            {
                return false; // an ordinary 's' -- not tracked, never swallowed
            }
            _sDown = true;
            _sSuppressed = Handle(shortcut, keyUpOnly: false, injected);
            return _sSuppressed;
        }

        // PrtScn
        if (keyDown)
        {
            if (_snapshotDown)
            {
                return _snapshotSuppressed; // auto-repeat
            }
            var m = _modifiers();
            _snapshotDown = true;
            _snapshotSuppressed = Handle(ScreenshotKeyRecognizer.Recognize(vk, m.Ctrl, m.Shift, m.Alt, m.Win)!, keyUpOnly: false, injected);
            return _snapshotSuppressed;
        }
        if (!_snapshotDown)
        {
            // Only the release was delivered: report it, it can't be stopped.
            var m = _modifiers();
            Handle(ScreenshotKeyRecognizer.Recognize(vk, m.Ctrl, m.Shift, m.Alt, m.Win)!, keyUpOnly: true, injected);
            return false;
        }
        var swallow = _snapshotSuppressed;
        _snapshotDown = _snapshotSuppressed = false;
        return swallow;
    }

    private bool Handle(string shortcut, bool keyUpOnly, bool injected)
    {
        var sets = _sets;
        if (!sets.Detect.Contains(shortcut))
        {
            return false;
        }
        var suppress = !keyUpOnly && sets.Block.Contains(shortcut);
        if (Interlocked.Increment(ref _pending) <= MaxPendingReports)
        {
            _report(new ShortcutReport(shortcut, suppress, keyUpOnly, injected, _foregroundProcessId()));
        }
        else
        {
            Interlocked.Decrement(ref _pending);
        }
        // Suppression does not depend on the report getting through.
        return suppress;
    }
}

// What the screenshot sensors need from the helper window (a seam for tests).
public interface IScreenshotSensorWindow
{
    IntPtr Handle { get; }
    bool SetClipboardListening(object owner, bool on);
    bool Invoke(Action action);
    event Action? ClipboardSettled;
}

[SupportedOSPlatform("windows")]
internal sealed class HelperMessageWindowAdapter : IScreenshotSensorWindow
{
    private readonly HelperMessageWindow _window;
    public HelperMessageWindowAdapter(HelperMessageWindow window) => _window = window;
    public IntPtr Handle => _window.Handle;
    public bool SetClipboardListening(object owner, bool on) => _window.SetClipboardListening(owner, on);
    public bool Invoke(Action action) => _window.Invoke(action);
    public event Action? ClipboardSettled
    {
        add => _window.ClipboardSettled += value;
        remove => _window.ClipboardSettled -= value;
    }
}

public sealed record ClipboardImageObservation(uint Sequence, string Format, int Width, int Height, int BitsPerPixel, uint OwnerProcessId);

public interface IClipboardImageProbe
{
    // Window thread. Null when there is no image, or the image is the
    // helper's own (its window owns the clipboard).
    ClipboardImageObservation? Probe(IntPtr window);
    // Window thread. Clears the clipboard only if it is still at `sequence`
    // and still holds an image; returns null on confirmed success, else a
    // ScreenshotFailureReasons value.
    string? TryClear(IntPtr window, uint sequence);
}

[SupportedOSPlatform("windows")]
public sealed class WindowsClipboardImageProbe : IClipboardImageProbe
{
    private const uint CF_BITMAP = 2;
    private const uint CF_DIB = 8;
    private const uint CF_DIBV5 = 17;
    private static readonly uint PngFormat = RegisterClipboardFormatW("PNG");

    public ClipboardImageObservation? Probe(IntPtr window)
    {
        if (!HasImage())
        {
            return null;
        }
        var sequence = GetClipboardSequenceNumber();
        var owner = GetClipboardOwner();
        if (owner != IntPtr.Zero && owner == window)
        {
            return null;
        }
        uint pid = 0;
        if (owner != IntPtr.Zero)
        {
            GetWindowThreadProcessId(owner, out pid);
        }

        var format = IsClipboardFormatAvailable(CF_DIBV5) ? "dibv5"
            : IsClipboardFormatAvailable(CF_DIB) ? "dib"
            : PngFormat != 0 && IsClipboardFormatAvailable(PngFormat) ? "png"
            : "bitmap";
        int width = 0, height = 0, bpp = 0;
        if (format is "dibv5" or "dib" && Open(window))
        {
            try
            {
                // Header only: BITMAPINFOHEADER / BITMAPV5HEADER width, height, bit count.
                var data = GetClipboardData(format == "dibv5" ? CF_DIBV5 : CF_DIB);
                var ptr = data == IntPtr.Zero ? IntPtr.Zero : GlobalLock(data);
                if (ptr != IntPtr.Zero)
                {
                    try
                    {
                        if ((long)GlobalSize(data) >= 16)
                        {
                            width = Math.Clamp(Marshal.ReadInt32(ptr, 4), 0, 1_000_000);
                            height = Math.Clamp(Math.Abs(Marshal.ReadInt32(ptr, 8)), 0, 1_000_000);
                            bpp = Math.Clamp((int)(ushort)Marshal.ReadInt16(ptr, 14), 0, 64);
                        }
                    }
                    finally
                    {
                        GlobalUnlock(data);
                    }
                }
            }
            finally
            {
                CloseClipboard();
            }
        }
        return new ClipboardImageObservation(sequence, format, width, height, bpp, pid);
    }

    public string? TryClear(IntPtr window, uint sequence)
    {
        if (GetClipboardSequenceNumber() != sequence || !HasImage())
        {
            return ScreenshotFailureReasons.ClipboardChanged;
        }
        if (!Open(window))
        {
            return ScreenshotFailureReasons.ClipboardBusy;
        }
        try
        {
            if (GetClipboardSequenceNumber() != sequence)
            {
                return ScreenshotFailureReasons.ClipboardChanged;
            }
            if (!EmptyClipboard())
            {
                return ScreenshotFailureReasons.ClearNotConfirmed;
            }
        }
        finally
        {
            CloseClipboard();
        }
        // Confirmation: the clipboard moved on and holds no image.
        return GetClipboardSequenceNumber() != sequence && !HasImage() ? null : ScreenshotFailureReasons.ClearNotConfirmed;
    }

    private static bool HasImage() =>
        IsClipboardFormatAvailable(CF_DIBV5) || IsClipboardFormatAvailable(CF_DIB) || IsClipboardFormatAvailable(CF_BITMAP)
        || (PngFormat != 0 && IsClipboardFormatAvailable(PngFormat));

    private static bool Open(IntPtr window)
    {
        for (var i = 0; i < 4; i++)
        {
            if (OpenClipboard(window)) return true;
            Thread.Sleep(15);
        }
        return false;
    }

    [DllImport("user32.dll")] private static extern bool IsClipboardFormatAvailable(uint format);
    [DllImport("user32.dll")] private static extern uint GetClipboardSequenceNumber();
    [DllImport("user32.dll")] private static extern IntPtr GetClipboardOwner();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool OpenClipboard(IntPtr owner);
    [DllImport("user32.dll")] private static extern bool CloseClipboard();
    [DllImport("user32.dll")] private static extern bool EmptyClipboard();
    [DllImport("user32.dll")] private static extern IntPtr GetClipboardData(uint format);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern uint RegisterClipboardFormatW(string name);
    [DllImport("kernel32.dll")] private static extern IntPtr GlobalLock(IntPtr mem);
    [DllImport("kernel32.dll")] private static extern bool GlobalUnlock(IntPtr mem);
    [DllImport("kernel32.dll")] private static extern UIntPtr GlobalSize(IntPtr mem);
}

// The screenshot sensors of one helper. Apply / OnClipboardAction / Dispose
// are called from the pipe loop; ClipboardSettled from the window thread;
// shortcut reports from the hook thread (queued, sent by the reporter).
public sealed class ScreenshotHelperSensors : IAsyncDisposable
{
    internal const int MaxPendingImages = 4;

    private readonly ISessionHelperChannel _channel;
    private readonly IScreenshotSensorWindow _window;
    private readonly IClipboardImageProbe _probe;
    private readonly IKeyboardHookHost _hookHost;
    private readonly Func<uint, string> _processName;
    private readonly ScreenshotKeyMonitor _keys;
    private readonly ConcurrentQueue<HelperMessage> _outbox = new();
    private readonly AutoResetEvent _signal = new(false);
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _sender;
    private readonly object _listenToken = new();

    private IDisposable? _hookRegistration; // pipe-loop thread only
    private volatile bool _watchImages;
    private bool _listening;
    private uint _lastImageSequence;        // window thread only
    private int _pendingImages;

    public ScreenshotHelperSensors(ISessionHelperChannel channel, IScreenshotSensorWindow window, IClipboardImageProbe probe,
        IKeyboardHookHost hookHost, Func<KeyModifiers> modifiers, Func<uint> foregroundProcessId, Func<uint, string> processName)
    {
        _channel = channel;
        _window = window;
        _probe = probe;
        _hookHost = hookHost;
        _processName = processName;
        _keys = new ScreenshotKeyMonitor(OnShortcut, modifiers, foregroundProcessId);
        _window.ClipboardSettled += OnClipboardSettled;
        _sender = Task.Factory.StartNew(SendLoop, TaskCreationOptions.LongRunning);
    }

    [SupportedOSPlatform("windows")]
    public ScreenshotHelperSensors(ISessionHelperChannel channel, HelperMessageWindow window)
        : this(channel, new HelperMessageWindowAdapter(window), new WindowsClipboardImageProbe(), SharedKeyboardHook.Instance,
            () => new KeyModifiers(SharedKeyboardHook.IsDown(0x11), SharedKeyboardHook.IsDown(0x10), SharedKeyboardHook.IsDown(0x12),
                SharedKeyboardHook.IsDown(0x5B) || SharedKeyboardHook.IsDown(0x5C)),
            PasteKeyHook.ForegroundProcessId,
            ClipboardHelperSensors.ProcessName)
    {
    }

    internal ScreenshotKeyMonitor Keys => _keys;
    public bool HookInstalled => _hookRegistration is not null && _hookHost.IsInstalled;
    public bool WatchingImages => _watchImages;

    // Returns (hook installed, clipboard images watched, reason) -- all null
    // when no screenshot policy applies.
    public (bool? Hook, bool? Clipboard, string? Reason) Apply(HelperScreenshotPolicy? policy)
    {
        if (policy is null)
        {
            StopHook();
            SetImageWatching(false);
            return (null, null, null);
        }

        _keys.Configure(policy.DetectShortcuts, policy.BlockShortcuts);
        string? reason = null;
        if (policy.DetectShortcuts.Count > 0)
        {
            if (_hookRegistration is null)
            {
                _hookRegistration = _hookHost.Register(_keys, out var error);
                if (_hookRegistration is null)
                {
                    reason = "Could not install the screenshot shortcut hook" + (error is null ? "." : $": {error}");
                }
            }
        }
        else
        {
            StopHook();
        }

        var imagesOk = SetImageWatching(policy.WatchClipboardImages);
        if (policy.WatchClipboardImages && !imagesOk)
        {
            reason = (reason is null ? "" : reason + " ") + "Could not register the clipboard listener for screenshot images.";
        }
        return (HookInstalled, _watchImages, reason);
    }

    private void StopHook()
    {
        Interlocked.Exchange(ref _hookRegistration, null)?.Dispose();
    }

    private bool SetImageWatching(bool on)
    {
        if (on && !_listening)
        {
            _listening = _window.SetClipboardListening(_listenToken, true);
        }
        else if (!on && _listening)
        {
            _window.SetClipboardListening(_listenToken, false);
            _listening = false;
        }
        _watchImages = on && _listening;
        return !on || _listening;
    }

    // Hook thread.
    private void OnShortcut(ShortcutReport report)
    {
        _outbox.Enqueue(new PendingShortcut(report));
        _signal.Set();
    }

    // Window thread.
    internal void OnClipboardSettled()
    {
        if (!_watchImages)
        {
            return;
        }
        ClipboardImageObservation? image;
        try
        {
            image = _probe.Probe(_window.Handle);
        }
        catch (Exception)
        {
            return;
        }
        if (image is null || image.Sequence == _lastImageSequence)
        {
            return;
        }
        _lastImageSequence = image.Sequence;
        if (Interlocked.Increment(ref _pendingImages) > MaxPendingImages)
        {
            Interlocked.Decrement(ref _pendingImages);
            return;
        }
        _outbox.Enqueue(new PendingImage(image));
        _signal.Set();
    }

    // Pipe loop. The service decides; the helper only checks the sequence.
    public void OnClipboardAction(ScreenshotClipboardAction action)
    {
        string? failure = ScreenshotFailureReasons.ClearNotConfirmed;
        if (!_window.Invoke(() => failure = _probe.TryClear(_window.Handle, action.Sequence)))
        {
            failure = ScreenshotFailureReasons.ClearNotConfirmed;
        }
        _outbox.Enqueue(new ScreenshotClipboardCleared(action.Sequence, failure is null, failure));
        _signal.Set();
    }

    private sealed record PendingShortcut(ShortcutReport Report) : HelperMessage
    {
        public override string Type => "pending";
        public override string? Validate() => null;
    }

    private sealed record PendingImage(ClipboardImageObservation Image) : HelperMessage
    {
        public override string Type => "pending";
        public override string? Validate() => null;
    }

    // Everything the hook and window threads must not do: name lookups and pipe I/O.
    private void SendLoop()
    {
        while (!_cts.IsCancellationRequested)
        {
            _signal.WaitOne(TimeSpan.FromMilliseconds(500));
            while (_outbox.TryDequeue(out var item))
            {
                HelperMessage message;
                switch (item)
                {
                    case PendingShortcut s:
                        _keys.Released();
                        message = new ScreenshotShortcutObserved(s.Report.Shortcut, s.Report.Suppressed, s.Report.KeyUpOnly, s.Report.Injected,
                            s.Report.ForegroundProcessId == 0 ? null : _processName(s.Report.ForegroundProcessId));
                        break;
                    case PendingImage i:
                        Interlocked.Decrement(ref _pendingImages);
                        message = new ScreenshotClipboardImage(i.Image.Sequence, i.Image.Format, i.Image.Width, i.Image.Height,
                            i.Image.BitsPerPixel, i.Image.OwnerProcessId,
                            i.Image.OwnerProcessId == 0 ? ClipboardHelperSensors.UnknownProcess : _processName(i.Image.OwnerProcessId));
                        break;
                    default:
                        message = item;
                        break;
                }
                try
                {
                    _channel.SendAsync(message, _cts.Token).GetAwaiter().GetResult();
                }
                catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
                {
                    return;
                }
                catch (SessionHelperProtocolException)
                {
                    // An out-of-range value is dropped, never sent.
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        StopHook(); // first: nothing may be swallowed once we're going
        _window.ClipboardSettled -= OnClipboardSettled;
        SetImageWatching(false);
        _cts.Cancel();
        _signal.Set();
        try
        {
            await _sender;
        }
        catch (Exception)
        {
        }
        _cts.Dispose();
        _signal.Dispose();
    }
}

// The helper's sensors: clipboard security and screenshot security, side by
// side and independent. One status reports both.
public sealed class CompositeHelperSensors : IHelperSensors
{
    private readonly IHelperSensors _clipboard;
    private readonly ScreenshotHelperSensors _screenshot;
    private readonly UserActivityHelperSensors? _userActivity;
    private readonly BrowserHelperSensors? _browser;
    private readonly WebcamHelperSensors? _webcam;

    public CompositeHelperSensors(IHelperSensors clipboard, ScreenshotHelperSensors screenshot, UserActivityHelperSensors? userActivity = null,
        BrowserHelperSensors? browser = null, WebcamHelperSensors? webcam = null)
    {
        _webcam = webcam;
        _browser = browser;
        _clipboard = clipboard;
        _screenshot = screenshot;
        _userActivity = userActivity;
    }

    public HelperStatus Apply(HelperPolicy policy)
    {
        var clipboard = _clipboard.Apply(policy);
        _userActivity?.Apply(policy.UserActivity);
        _webcam?.Apply(policy.Webcam);
        var (hook, images, reason) = _screenshot.Apply(policy.Screenshot);
        var (dialogs, browserReason) = _browser?.Apply(policy.Browser) ?? (null, null);
        var reasons = new[] { clipboard.Reason, reason, browserReason }.Where(r => r is not null).ToArray();
        var combined = reasons.Length == 0 ? null : string.Join(" ", reasons);
        if (combined is not null && combined.Length > SessionHelperProtocol.MaxReasonChars)
        {
            combined = combined[..SessionHelperProtocol.MaxReasonChars];
        }
        return clipboard with { Reason = combined, ScreenshotHookInstalled = hook, ScreenshotClipboardWatching = images, FileDialogWatching = dialogs };
    }

    public void OnVerdict(ClipboardVerdict verdict) => _clipboard.OnVerdict(verdict);

    public void OnScreenshotClipboardAction(ScreenshotClipboardAction action) => _screenshot.OnClipboardAction(action);

    public async ValueTask DisposeAsync()
    {
        if (_webcam is not null) await _webcam.DisposeAsync();
        if (_browser is not null) await _browser.DisposeAsync();
        if (_userActivity is not null) await _userActivity.DisposeAsync();
        await _screenshot.DisposeAsync();
        await _clipboard.DisposeAsync();
    }
}
