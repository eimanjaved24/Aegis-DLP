using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// What the helper does with one paste attempt: Ignore (nothing sensitive on
// the clipboard), Allow (sensitive, but allowed -- reported), Block.
public enum PasteDecision { Ignore, Allow, Block }

// Which keystrokes count as a paste. Keyboard paste only -- the only paste
// mechanism a low-level keyboard hook can see:
//   * Ctrl+V, and Ctrl+Shift+V (terminals, "paste as plain text")
//   * Shift+Insert
// Not Ctrl+Alt+V: Ctrl+Alt is AltGr, which types characters on some
// layouts. Not with the Windows key held. Context-menu/Edit-menu/toolbar
// paste, drag-and-drop and remote-session paste produce no such keystroke
// and are not seen by the hook (the clipboard guard, ClipboardGuard,
// covers menu/toolbar/app-initiated reads of plain text).
public static class PasteKeystroke
{
    public const uint VK_V = 0x56;
    public const uint VK_INSERT = 0x2D;

    public static bool IsPaste(uint vk, bool ctrl, bool shift, bool alt, bool win) =>
        !alt && !win && (
            (vk == VK_V && ctrl) ||
            (vk == VK_INSERT && shift && !ctrl));

    // The whole blocking decision: a paste keystroke while the clipboard's
    // current sequence has a sensitive verdict from the service. No verdict,
    // a pending one, a non-sensitive one, or one for other content -> allow.
    public static bool ShouldBlock(bool isPaste, uint currentSequence, ClipboardSensitivityTracker tracker) =>
        isPaste && tracker.IsSensitiveNow(currentSequence);
}

// The helper's low-level keyboard hook (WH_KEYBOARD_LL) on its own thread
// with its own message loop -- never the clipboard window's thread, which
// opens the clipboard with retries: Windows silently removes a low-level
// hook that keeps exceeding LowLevelHooksTimeout.
//
// The callback stays trivial: read the key and modifier state, read the
// clipboard sequence number, a lock-free tracker read, and on a block a
// lock-free enqueue + event signal. No clipboard access, pipe I/O, logging,
// locks, waits or cross-thread calls. Any exception -> the key passes.
//
// Removed by Stop/Dispose; if the helper process exits or crashes, Windows
// removes it with the process.
[SupportedOSPlatform("windows")]
public sealed class PasteKeyHook : IDisposable
{
    private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(5);

    private readonly Func<uint> _currentSequence;
    private readonly Func<uint, uint, PasteDecision> _decide; // (sequence, foreground pid); must not block
    private readonly HookProc _proc; // kept alive while installed
    private readonly ManualResetEventSlim _started = new();
    private Thread? _thread;
    private uint _threadId;          // Volatile: written by the hook thread
    private int _stopRequested;      // set once by Dispose
    private int _installError;
    private volatile bool _installed;

    public PasteKeyHook(Func<uint> currentSequence, Func<uint, uint, PasteDecision> decide)
    {
        _currentSequence = currentSequence;
        _decide = decide;
        _proc = Callback;
    }

    public bool IsInstalled => _installed;

    // Installs the hook on a new thread. False (with the reason) if Windows
    // refused it; nothing is left running then.
    public bool TryStart(out string? error)
    {
        if (_thread is not null)
        {
            error = _installed ? null : "The paste hook already failed to start.";
            return _installed;
        }

        _thread = new Thread(Run) { IsBackground = true, Name = "paste-hook" };
        _thread.Start();
        if (!_started.Wait(StartTimeout))
        {
            error = "The paste hook thread did not start in time.";
            return false;
        }
        error = _installed ? null : $"SetWindowsHookEx failed (Win32 error {_installError}).";
        return _installed;
    }

    // Removes the hook. Safe whatever state the thread is in: the stop flag
    // is set before the thread id is read, and the thread checks the flag
    // after publishing its id and installing -- so either the quit message
    // reaches its loop or it never enters the loop.
    public void Dispose()
    {
        if (_thread is null || Interlocked.Exchange(ref _stopRequested, 1) == 1)
        {
            return;
        }
        var threadId = Volatile.Read(ref _threadId);
        if (threadId != 0)
        {
            PostThreadMessageW(threadId, WM_QUIT, IntPtr.Zero, IntPtr.Zero);
        }
        if (_thread.Join(StopTimeout))
        {
            _started.Dispose(); // only once the thread can no longer touch it
        }
    }

    private void Run()
    {
        PeekMessageW(out _, IntPtr.Zero, 0, 0, PM_NOREMOVE); // create the queue before anyone can post to it
        Volatile.Write(ref _threadId, GetCurrentThreadId());

        var hook = SetWindowsHookExW(WH_KEYBOARD_LL, _proc, GetModuleHandleW(null), 0);
        if (hook == IntPtr.Zero)
        {
            _installError = Marshal.GetLastWin32Error();
            _started.Set();
            return;
        }
        _installed = true;
        _started.Set();

        try
        {
            while (Volatile.Read(ref _stopRequested) == 0 && GetMessageW(out var msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }
        }
        finally
        {
            _installed = false;
            UnhookWindowsHookEx(hook);
        }
    }

    private IntPtr Callback(int nCode, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (nCode == HC_ACTION && (wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN)
                && Decide((uint)Marshal.ReadInt32(lParam)))
            {
                return new IntPtr(1); // swallow the keystroke: the paste never reaches the app
            }
        }
        catch (Exception)
        {
            // Never block on our own failure.
        }
        return CallNextHookEx(IntPtr.Zero, nCode, wParam, lParam);
    }

    // The callback's decision, separated so tests can drive it without
    // real keystrokes. Modifier state comes from GetAsyncKeyState, which in
    // a low-level hook reflects every key pressed before this one.
    internal bool Decide(uint vk) => Decide(vk, Down(VK_CONTROL), Down(VK_SHIFT), Down(VK_MENU), Down(VK_LWIN) || Down(VK_RWIN));

    internal bool Decide(uint vk, bool ctrl, bool shift, bool alt, bool win)
    {
        if (vk != PasteKeystroke.VK_V && vk != PasteKeystroke.VK_INSERT)
        {
            return false; // the common case: one comparison and out
        }
        if (!PasteKeystroke.IsPaste(vk, ctrl, shift, alt, win))
        {
            return false;
        }
        var sequence = _currentSequence();
        if (sequence == 0)
        {
            return false; // GetClipboardSequenceNumber failed: no basis to block
        }
        return _decide(sequence, ForegroundProcessId()) == PasteDecision.Block;
    }

    private static bool Down(int vk) => (GetAsyncKeyState(vk) & 0x8000) != 0;

    internal static uint ForegroundProcessId()
    {
        var window = GetForegroundWindow();
        return window == IntPtr.Zero ? 0 : GetWindowThreadProcessId(window, out var pid) == 0 ? 0 : pid;
    }

    private const int WH_KEYBOARD_LL = 13;
    private const int HC_ACTION = 0;
    private static readonly IntPtr WM_KEYDOWN = new(0x0100);
    private static readonly IntPtr WM_SYSKEYDOWN = new(0x0104);
    private const uint WM_QUIT = 0x0012;
    private const uint PM_NOREMOVE = 0;
    private const int VK_SHIFT = 0x10;
    private const int VK_CONTROL = 0x11;
    private const int VK_MENU = 0x12;
    private const int VK_LWIN = 0x5B;
    private const int VK_RWIN = 0x5C;

    private delegate IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam);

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

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWindowsHookExW(int idHook, HookProc proc, IntPtr hMod, uint threadId);

    [DllImport("user32.dll")]
    private static extern bool UnhookWindowsHookEx(IntPtr hook);

    [DllImport("user32.dll")]
    private static extern IntPtr CallNextHookEx(IntPtr hook, int nCode, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int vk);

    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out MSG msg, IntPtr hwnd, uint min, uint max);

    [DllImport("user32.dll")]
    private static extern bool PeekMessageW(out MSG msg, IntPtr hwnd, uint min, uint max, uint remove);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage(ref MSG msg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessageW(ref MSG msg);

    [DllImport("user32.dll")]
    private static extern bool PostThreadMessageW(uint threadId, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? moduleName);
}
