using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// The helper's hidden window and the thread that pumps its messages. Windows
// announces a logoff/shutdown to a process by sending WM_QUERYENDSESSION /
// WM_ENDSESSION to its top-level windows -- a windowless (or message-only,
// HWND_MESSAGE) process isn't asked, and once user32 is loaded the console
// CTRL_LOGOFF_EVENT isn't delivered either. So the helper keeps one hidden,
// top-level, never-shown window whose only job here is to notice that.
//
// The same window is the clipboard listener while clipboard monitoring is
// on (AddClipboardFormatListener). Clipboard updates are debounced on the
// window thread: a burst of changes settles into one ClipboardSettled
// callback, raised on this thread, after ClipboardSettleDelay of quiet.
// The window itself never reads the clipboard -- ClipboardSettled's
// handler decides that.
//
// It is also the clipboard owner while the clipboard guard (ClipboardGuard)
// protects sensitive content with delayed rendering: WM_RENDERFORMAT /
// WM_RENDERALLFORMATS / WM_DESTROYCLIPBOARD and the guard's timer are
// forwarded to ClipboardOwner, on this thread. Invoke runs guard actions
// here too, so every clipboard-ownership operation is single-threaded.
//
// Never shown, never activated, no taskbar entry (WS_EX_TOOLWINDOW).
[SupportedOSPlatform("windows")]
public sealed class HelperMessageWindow : IDisposable
{
    private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(5);

    private readonly TaskCompletionSource _sessionEnding = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<IntPtr> _created = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Thread _thread;
    private readonly WndProcDelegate _wndProc; // kept alive for as long as the window exists
    private IntPtr _hwnd;
    private bool _listening; // window thread only

    private HelperMessageWindow()
    {
        _wndProc = WndProc;
        _thread = new Thread(Pump) { IsBackground = true, Name = "helper-window" };
        _thread.SetApartmentState(ApartmentState.STA);
    }

    public static readonly TimeSpan ClipboardSettleDelay = TimeSpan.FromMilliseconds(150);

    // Completes once when Windows says the session is ending.
    public Task SessionEnding => _sessionEnding.Task;

    // Raised on the window thread once the clipboard has stopped changing.
    // A handler may open the clipboard with this window as owner (Handle).
    public event Action? ClipboardSettled;

    internal IntPtr Handle => _hwnd;

    // Receives clipboard-owner messages (window thread). Null: none.
    public IClipboardOwnerHandler? ClipboardOwner { get; set; }

    // Runs action on the window thread and waits for it. False if the
    // window is gone. Exceptions from action are swallowed (the pump must
    // survive) and reported as false.
    public bool Invoke(Action action)
    {
        if (_hwnd == IntPtr.Zero)
        {
            return false;
        }
        var handle = GCHandle.Alloc(action);
        try
        {
            return SendMessageW(_hwnd, WM_APP_INVOKE, GCHandle.ToIntPtr(handle), IntPtr.Zero) != IntPtr.Zero;
        }
        finally
        {
            handle.Free();
        }
    }

    // Window thread only (from Invoke or an owner callback).
    public void ScheduleGuardTimer(TimeSpan delay) =>
        SetTimer(_hwnd, GuardTimerId, (uint)Math.Clamp(delay.TotalMilliseconds, 10, 60_000), IntPtr.Zero);

    // Null (with the reason) if the window can't be created; the helper then
    // still works, it just can't announce a logoff.
    public static HelperMessageWindow? TryCreate(out string? error)
    {
        var window = new HelperMessageWindow();
        window._thread.Start();
        try
        {
            if (!window._created.Task.Wait(StartTimeout))
            {
                error = "The helper window thread did not start in time.";
                return null;
            }
            window._hwnd = window._created.Task.Result;
            error = null;
            return window;
        }
        catch (AggregateException ex) when (ex.InnerException is Win32Exception w)
        {
            error = $"Could not create the helper window (Win32 error {w.NativeErrorCode}).";
            return null;
        }
    }

    // Turns the clipboard listener on or off (on the window thread).
    // Returns false if Windows refused to register it. Reference-counted per
    // owner: clipboard security and screenshot security each hold their own
    // claim, and the listener runs while anyone holds one. Every owner gets
    // every ClipboardSettled and checks its own on/off state.
    public bool SetClipboardListening(bool on) => SetClipboardListening(DefaultListener, on);

    public bool SetClipboardListening(object owner, bool on)
    {
        ArgumentNullException.ThrowIfNull(owner);
        lock (_listenLock) // never taken on the window thread, so SendMessage under it can't deadlock
        {
            if (on)
            {
                _listeners.Add(owner);
                var ok = SendListening(true);
                if (!ok)
                {
                    _listeners.Remove(owner);
                }
                return ok;
            }
            _listeners.Remove(owner);
            return _listeners.Count > 0 || SendListening(false);
        }
    }

    private bool SendListening(bool on) =>
        _hwnd != IntPtr.Zero && SendMessageW(_hwnd, WM_APP_SET_LISTENING, new IntPtr(on ? 1 : 0), IntPtr.Zero) != IntPtr.Zero;

    private static readonly object DefaultListener = new();
    private readonly object _listenLock = new();
    private readonly HashSet<object> _listeners = new(ReferenceEqualityComparer.Instance);

    public void Dispose()
    {
        if (_hwnd != IntPtr.Zero)
        {
            PostMessageW(_hwnd, WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
        }
        _thread.Join(StopTimeout);
    }

    private void Pump()
    {
        var className = "AegisDlpSessionHelper." + Guid.NewGuid().ToString("N");
        var wc = new WNDCLASSEXW
        {
            cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
            lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProc),
            hInstance = GetModuleHandleW(null),
            lpszClassName = className,
        };
        if (RegisterClassExW(ref wc) == 0)
        {
            _created.TrySetException(new Win32Exception(Marshal.GetLastWin32Error()));
            return;
        }

        // Top-level (no parent) so it receives the end-session broadcast;
        // no WS_VISIBLE, so it is never shown.
        var hwnd = CreateWindowExW(WS_EX_TOOLWINDOW, className, "", WS_POPUP, 0, 0, 0, 0,
            IntPtr.Zero, IntPtr.Zero, wc.hInstance, IntPtr.Zero);
        if (hwnd == IntPtr.Zero)
        {
            _created.TrySetException(new Win32Exception(Marshal.GetLastWin32Error()));
            UnregisterClassW(className, wc.hInstance);
            return;
        }
        _created.TrySetResult(hwnd);

        while (GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref msg);
            DispatchMessageW(ref msg);
        }
        UnregisterClassW(className, wc.hInstance);
    }

    private IntPtr WndProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        switch (msg)
        {
            case WM_QUERYENDSESSION:
                _sessionEnding.TrySetResult();
                return new IntPtr(1); // never block the logoff
            case WM_ENDSESSION:
                if (wParam != IntPtr.Zero)
                {
                    _sessionEnding.TrySetResult();
                }
                return IntPtr.Zero;
            case WM_APP_SET_LISTENING:
                if (wParam != IntPtr.Zero)
                {
                    return new IntPtr(_listening || (_listening = AddClipboardFormatListener(hwnd)) ? 1 : 0);
                }
                if (_listening)
                {
                    RemoveClipboardFormatListener(hwnd);
                    _listening = false;
                }
                KillTimer(hwnd, ClipboardTimerId);
                return new IntPtr(1);
            case WM_CLIPBOARDUPDATE:
                if (_listening)
                {
                    // (Re)start the quiet period: only the last change of a burst is read.
                    SetTimer(hwnd, ClipboardTimerId, (uint)ClipboardSettleDelay.TotalMilliseconds, IntPtr.Zero);
                }
                return IntPtr.Zero;
            case WM_TIMER when wParam == ClipboardTimerId:
                KillTimer(hwnd, ClipboardTimerId);
                if (_listening)
                {
                    try
                    {
                        ClipboardSettled?.Invoke();
                    }
                    catch (Exception)
                    {
                        // A handler failure must not take down the message pump.
                    }
                }
                return IntPtr.Zero;
            case WM_TIMER when wParam == GuardTimerId:
                KillTimer(hwnd, GuardTimerId);
                SafeOwner(o => o.OnGuardTimer());
                return IntPtr.Zero;
            case WM_RENDERFORMAT:
                SafeOwner(o => o.OnRenderFormat((uint)wParam.ToInt64()));
                return IntPtr.Zero;
            case WM_RENDERALLFORMATS:
                SafeOwner(o => o.OnRenderAllFormats());
                return IntPtr.Zero;
            case WM_DESTROYCLIPBOARD:
                SafeOwner(o => o.OnDestroyClipboard());
                return IntPtr.Zero;
            case WM_APP_INVOKE:
                try
                {
                    ((Action)GCHandle.FromIntPtr(wParam).Target!)();
                    return new IntPtr(1);
                }
                catch (Exception)
                {
                    return IntPtr.Zero;
                }
            case WM_CLOSE:
                if (_listening)
                {
                    RemoveClipboardFormatListener(hwnd);
                    _listening = false;
                }
                DestroyWindow(hwnd);
                return IntPtr.Zero;
            case WM_DESTROY:
                PostQuitMessage(0);
                return IntPtr.Zero;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    internal const uint WM_DESTROY = 0x0002;
    internal const uint WM_CLOSE = 0x0010;
    internal const uint WM_QUERYENDSESSION = 0x0011;
    internal const uint WM_ENDSESSION = 0x0016;
    internal const uint WM_TIMER = 0x0113;
    internal const uint WM_CLIPBOARDUPDATE = 0x031D;
    internal const uint WM_RENDERFORMAT = 0x0305;
    internal const uint WM_RENDERALLFORMATS = 0x0306;
    internal const uint WM_DESTROYCLIPBOARD = 0x0307;
    private const uint WM_APP_SET_LISTENING = 0x8001;
    private const uint WM_APP_INVOKE = 0x8002;
    private static readonly IntPtr ClipboardTimerId = new(1);
    private static readonly IntPtr GuardTimerId = new(2);

    private void SafeOwner(Action<IClipboardOwnerHandler> call)
    {
        var owner = ClipboardOwner;
        if (owner is null) return;
        try
        {
            call(owner);
        }
        catch (Exception)
        {
            // A guard failure must not take down the message pump.
        }
    }
    private const uint WS_POPUP = 0x80000000;
    private const uint WS_EX_TOOLWINDOW = 0x00000080;

    private delegate IntPtr WndProcDelegate(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WNDCLASSEXW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern ushort RegisterClassExW(ref WNDCLASSEXW wc);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool UnregisterClassW(string className, IntPtr hInstance);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateWindowExW(uint exStyle, string className, string windowName, uint style,
        int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr param);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern IntPtr DefWindowProcW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out MSG msg, IntPtr hwnd, uint min, uint max);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG msg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessageW(ref MSG msg);

    [DllImport("user32.dll")]
    private static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    internal static extern IntPtr SendMessageW(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int exitCode);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool AddClipboardFormatListener(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool RemoveClipboardFormatListener(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern IntPtr SetTimer(IntPtr hwnd, IntPtr id, uint elapseMs, IntPtr timerProc);

    [DllImport("user32.dll")]
    private static extern bool KillTimer(IntPtr hwnd, IntPtr id);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? moduleName);
}

// Clipboard-owner callbacks, raised on the helper window's thread.
public interface IClipboardOwnerHandler
{
    void OnRenderFormat(uint format);
    void OnRenderAllFormats();
    void OnDestroyClipboard();
    void OnGuardTimer();
}
