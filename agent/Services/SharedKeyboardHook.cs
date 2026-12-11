using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace EndpointDlp.Agent.Services;

// One consumer of the helper's keyboard hook (paste interception, screenshot
// shortcuts). Runs ON THE HOOK THREAD: must return within microseconds --
// no locks, waits, pipe I/O, logging or clipboard access. Returns true to
// swallow the keystroke. Exceptions are caught and the key passes.
public interface IKeyboardHookConsumer
{
    bool OnKey(uint vk, bool keyDown, bool injected);
}

public interface IKeyboardHookHost
{
    bool IsInstalled { get; }
    // Null (with the reason) when the hook could not be installed.
    IDisposable? Register(IKeyboardHookConsumer consumer, out string? error);
}

// The helper process's single low-level keyboard hook (WH_KEYBOARD_LL),
// shared by every consumer so features never install competing hooks.
// Installed on its own thread with its own message loop when the first
// consumer registers, removed when the last one leaves; if the helper
// process exits or crashes, Windows removes it with the process.
//
// The callback is trivial: read vk/flags, ask each consumer (each does one
// comparison for keys it does not care about), swallow if any says so.
// Windows silently removes a hook that keeps exceeding
// LowLevelHooksTimeout, which is why nothing slow may run here.
//
// Not seen by this hook (Windows): keystrokes delivered to windows of a
// higher integrity level (elevated apps -- UIPI), the secure desktop (UAC,
// Ctrl+Alt+Del, lock screen) and Win+L.
[SupportedOSPlatform("windows")]
public sealed class SharedKeyboardHook : IKeyboardHookHost
{
    public static SharedKeyboardHook Instance { get; } = new();

    private readonly object _lock = new();
    private IKeyboardHookConsumer[] _consumers = Array.Empty<IKeyboardHookConsumer>();
    private HookThread? _thread;

    public bool IsInstalled => Volatile.Read(ref _thread)?.Installed == true;

    internal int ConsumerCount => Volatile.Read(ref _consumers).Length;

    public IDisposable? Register(IKeyboardHookConsumer consumer, out string? error)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        lock (_lock)
        {
            if (_thread is null)
            {
                var thread = new HookThread(Dispatch);
                if (!thread.TryStart(out error))
                {
                    thread.Dispose();
                    return null;
                }
                Volatile.Write(ref _thread, thread);
            }
            Volatile.Write(ref _consumers, _consumers.Where(c => !ReferenceEquals(c, consumer)).Append(consumer).ToArray());
            error = null;
            return new Registration(this, consumer);
        }
    }

    private void Unregister(IKeyboardHookConsumer consumer)
    {
        HookThread? stop = null;
        lock (_lock)
        {
            Volatile.Write(ref _consumers, _consumers.Where(c => !ReferenceEquals(c, consumer)).ToArray());
            if (_consumers.Length == 0 && _thread is not null)
            {
                stop = _thread;
                Volatile.Write(ref _thread, null);
            }
        }
        stop?.Dispose();
    }

    // Hook thread. Every consumer sees every key (one may observe what
    // another swallows); the key is swallowed if any consumer asks.
    internal bool Dispatch(uint vk, bool keyDown, bool injected) => DispatchTo(Volatile.Read(ref _consumers), vk, keyDown, injected);

    internal static bool DispatchTo(IKeyboardHookConsumer[] consumers, uint vk, bool keyDown, bool injected)
    {
        var swallow = false;
        foreach (var c in consumers)
        {
            try
            {
                swallow |= c.OnKey(vk, keyDown, injected);
            }
            catch (Exception)
            {
                // Never block on our own failure.
            }
        }
        return swallow;
    }

    // Modifier state as of the key being processed: in a low-level hook,
    // GetAsyncKeyState reflects every key pressed before this one.
    public static bool IsDown(int vk) => (GetAsyncKeyState(vk) & 0x8000) != 0;

    private sealed class Registration : IDisposable
    {
        private SharedKeyboardHook? _host;
        private readonly IKeyboardHookConsumer _consumer;
        public Registration(SharedKeyboardHook host, IKeyboardHookConsumer consumer) => (_host, _consumer) = (host, consumer);
        public void Dispose() => Interlocked.Exchange(ref _host, null)?.Unregister(_consumer);
    }

    // The hook's thread and message loop (moved unchanged from PasteKeyHook).
    private sealed class HookThread : IDisposable
    {
        private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(5);

        private readonly Func<uint, bool, bool, bool> _dispatch;
        private readonly HookProc _proc; // kept alive while installed
        private readonly ManualResetEventSlim _started = new();
        private Thread? _thread;
        private uint _threadId;
        private int _stopRequested;
        private int _installError;
        private volatile bool _installed;

        public HookThread(Func<uint, bool, bool, bool> dispatch)
        {
            _dispatch = dispatch;
            _proc = Callback;
        }

        public bool Installed => _installed;

        public bool TryStart(out string? error)
        {
            _thread = new Thread(Run) { IsBackground = true, Name = "keyboard-hook" };
            _thread.Start();
            if (!_started.Wait(StartTimeout))
            {
                error = "The keyboard hook thread did not start in time.";
                return false;
            }
            error = _installed ? null : $"SetWindowsHookEx failed (Win32 error {_installError}).";
            return _installed;
        }

        // Safe whatever state the thread is in: the stop flag is set before
        // the thread id is read, and the thread checks the flag after
        // publishing its id and installing.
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
                _started.Dispose();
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
                if (nCode == HC_ACTION)
                {
                    var down = wParam == WM_KEYDOWN || wParam == WM_SYSKEYDOWN;
                    var up = wParam == WM_KEYUP || wParam == WM_SYSKEYUP;
                    if (down || up)
                    {
                        var vk = (uint)Marshal.ReadInt32(lParam);              // KBDLLHOOKSTRUCT.vkCode
                        var flags = (uint)Marshal.ReadInt32(lParam, 8);        // KBDLLHOOKSTRUCT.flags
                        if (_dispatch(vk, down, (flags & LLKHF_INJECTED) != 0))
                        {
                            return new IntPtr(1); // swallow: the key never reaches the system or the app
                        }
                    }
                }
            }
            catch (Exception)
            {
            }
            return CallNextHookEx(IntPtr.Zero, nCode, wParam, lParam);
        }
    }

    private const int WH_KEYBOARD_LL = 13;
    private const int HC_ACTION = 0;
    private const uint LLKHF_INJECTED = 0x10;
    private static readonly IntPtr WM_KEYDOWN = new(0x0100);
    private static readonly IntPtr WM_KEYUP = new(0x0101);
    private static readonly IntPtr WM_SYSKEYDOWN = new(0x0104);
    private static readonly IntPtr WM_SYSKEYUP = new(0x0105);
    private const uint WM_QUIT = 0x0012;
    private const uint PM_NOREMOVE = 0;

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
