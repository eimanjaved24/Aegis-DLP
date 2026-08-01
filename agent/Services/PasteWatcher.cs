using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace EndpointDlp.Agent.Services;

public record PasteDestination(string ProcessName, string WindowTitle);

// Why this needs its own OS thread with a real Win32 message loop, unlike
// every other worker in this agent: a WH_KEYBOARD_LL hook is dispatched by
// Windows sending messages to the thread that installed it -- if that
// thread is just an async BackgroundService (thread-pool, no GetMessage
// loop), the hook simply never fires. So PasteWatcher spins up a plain
// Thread, installs the hook there, and pumps messages on it for as long
// as the agent runs. This is the same pattern global-hotkey libraries use.
//
// Clipboard *content* changes are visible to any thread (see
// NativeClipboard); a *paste* keystroke is not a clipboard event at all,
// so this is the only way to see it.
//
// Scope: only Ctrl+V is watched (the paste shortcut used by every
// mainstream Windows app, including WhatsApp Desktop and browsers). It
// does not catch a paste done purely via a right-click context menu with
// no keyboard involved -- that would need UI Automation hooks per
// process, a much bigger addition than this milestone calls for.
//
// Enforcement (block_sensitive_clipboard): a WH_KEYBOARD_LL hook can not
// only observe a keystroke but *swallow* it -- returning a non-zero value
// instead of calling CallNextHookEx means Windows never delivers the
// keystroke to the foreground app at all. That's the same mechanism
// global hotkey blockers use, and it's what makes this a real block
// rather than "detect after the fact and hope you cleared the clipboard
// in time": the target application never receives a paste event, full
// stop. The one honest limitation: this only works for whatever
// ClipboardSensitivityTracker already knows is pending, which itself
// depends on ClipboardMonitorWorker's poll interval having already run
// since the copy happened (see AgentOptions.ClipboardScanIntervalSeconds)
// -- a copy-then-immediately-paste within that same window can still slip
// through once, same caveat WindowsUsbStorageEnforcer documents for an
// already-plugged-in USB drive.
public sealed class PasteWatcher : IDisposable
{
    private const int WH_KEYBOARD_LL = 13;
    private const int WM_KEYDOWN = 0x0100;
    private const int WM_SYSKEYDOWN = 0x0104;
    private const int VK_CONTROL = 0x11;
    private const int VK_V = 0x56;

    // Keeping the delegate as a field (not a local) is required, not
    // stylistic -- if it's only reachable via the unmanaged function
    // pointer passed to SetWindowsHookEx, the GC can collect it and the
    // hook callback becomes a call into freed memory.
    private readonly LowLevelKeyboardProc _hookProc;
    private readonly ClipboardSensitivityTracker _sensitivityTracker;
    private readonly ClipboardEnforcementState _enforcementState;
    private readonly ILogger<PasteWatcher> _logger;

    private Thread? _thread;
    private volatile int _threadId;
    private IntPtr _hookHandle = IntPtr.Zero;
    private readonly ManualResetEventSlim _ready = new(false);

    public event Action<PasteDestination>? PasteDetected;

    // Raised instead of PasteDetected when the keystroke was actually
    // swallowed -- consumers must not treat this as "a paste happened",
    // since the whole point is that it didn't.
    public event Action<PasteDestination, PendingSensitiveClip>? PasteBlocked;

    public PasteWatcher(
        ClipboardSensitivityTracker sensitivityTracker,
        ClipboardEnforcementState enforcementState,
        ILogger<PasteWatcher> logger)
    {
        _sensitivityTracker = sensitivityTracker;
        _enforcementState = enforcementState;
        _logger = logger;
        _hookProc = HookCallback; // pinned for the lifetime of this instance
    }

    public void Start()
    {
        if (_thread is not null)
        {
            return; // already running
        }

        _thread = new Thread(RunMessageLoop)
        {
            IsBackground = true,
            Name = "ClipboardPasteWatcher",
        };
        _thread.Start();
        _ready.Wait(TimeSpan.FromSeconds(5));
    }

    public void Stop()
    {
        if (_thread is null || _threadId == 0)
        {
            return;
        }

        PostThreadMessage(_threadId, WM_QUIT_MESSAGE, IntPtr.Zero, IntPtr.Zero);
        _thread.Join(TimeSpan.FromSeconds(2));
        _thread = null;
    }

    private void RunMessageLoop()
    {
        _threadId = GetCurrentThreadId();

        using var module = Process.GetCurrentProcess().MainModule;
        var moduleHandle = GetModuleHandle(module?.ModuleName);
        _hookHandle = SetWindowsHookEx(WH_KEYBOARD_LL, _hookProc, moduleHandle, 0);

        _ready.Set();

        // Standard GetMessage loop -- required for the hook to receive
        // callbacks (see class comment). Blocks until PostThreadMessage
        // delivers the WM_QUIT-equivalent sentinel from Stop().
        while (GetMessage(out var msg, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref msg);
            DispatchMessage(ref msg);
        }

        if (_hookHandle != IntPtr.Zero)
        {
            UnhookWindowsHookEx(_hookHandle);
            _hookHandle = IntPtr.Zero;
        }
    }

    private IntPtr HookCallback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        var message = wParam.ToInt32();
        if (nCode >= 0
            && (message == WM_KEYDOWN || message == WM_SYSKEYDOWN)
            && Marshal.ReadInt32(lParam) == VK_V
            && (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0)
        {
            // This whole block runs synchronously, on this hook thread,
            // before CallNextHookEx below -- that's what makes suppression
            // possible at all. Anything slow here (I/O, locks held a
            // while) would stall Ctrl+V system-wide, so this only ever
            // does an in-memory check.
            if (_enforcementState.BlockEnabled && _sensitivityTracker.TryGetActive() is { } pending)
            {
                var destination = TryGetForegroundWindowInfo();
                if (destination is not null)
                {
                    _logger.LogWarning(
                        "[CLIPBOARD] Blocked a paste of {Type} ({Masked}) into {Process} -- keystroke suppressed.",
                        pending.DetectionType, pending.MaskedValue, destination.ProcessName);
                    PasteBlocked?.Invoke(destination, pending);
                }

                return (IntPtr)1; // swallow -- Windows never delivers this keystroke to the foreground app
            }

            var normalDestination = TryGetForegroundWindowInfo();
            if (normalDestination is not null)
            {
                PasteDetected?.Invoke(normalDestination);
            }
        }

        return CallNextHookEx(_hookHandle, nCode, wParam, lParam);
    }

    private static PasteDestination? TryGetForegroundWindowInfo()
    {
        var hwnd = GetForegroundWindow();
        if (hwnd == IntPtr.Zero)
        {
            return null;
        }

        var titleBuilder = new StringBuilder(256);
        GetWindowText(hwnd, titleBuilder, titleBuilder.Capacity);

        GetWindowThreadProcessId(hwnd, out var pid);
        string processName;
        try
        {
            using var process = Process.GetProcessById((int)pid);
            processName = process.ProcessName;
        }
        catch (ArgumentException)
        {
            processName = "unknown"; // process exited between the keystroke and this lookup
        }

        return new PasteDestination(processName, titleBuilder.ToString());
    }

    public void Dispose() => Stop();

    // WM_QUIT. Posting it to the hook thread is the standard way to make
    // its GetMessage loop return 0 and exit cleanly.
    private const uint WM_QUIT_MESSAGE = 0x0012;

    private delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);

    [DllImport("user32.dll")]
    private static extern bool UnhookWindowsHookEx(IntPtr hhk);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandle(string? lpModuleName);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vKey);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("kernel32.dll")]
    private static extern int GetCurrentThreadId();

    [DllImport("user32.dll")]
    private static extern bool PostThreadMessage(int idThread, uint msg, IntPtr wParam, IntPtr lParam);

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

    [DllImport("user32.dll")]
    private static extern int GetMessage(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessage(ref MSG lpMsg);
}